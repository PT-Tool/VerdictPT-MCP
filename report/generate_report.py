#!/usr/bin/env python3
"""Generate the HTML security assessment report from findings.json.

Reads ~/tools/verdict/findings.json (shared schema) and renders it into
the report_template.html format (cover page, 1.0 Executive Summary, 2.0
Scope & Methodology, 3.0 Detailed Findings, footer + copyToClipboard).

RULES — these are the whole point, do not weaken them:
  * ONLY findings with poc_status=validated appear in Section 3.
  * Unvalidated findings are NEVER deleted and NEVER silently dropped.
    Every candidate with poc_status=unvalidated, inconclusive, or
    failed_to_validate appears in full in Section 4.0 "Unvalidated
    Candidates — Requires Manual Review", with its evidence, payload,
    and WHY it was not validated. The Executive Summary shows the
    validated total AND the unvalidated candidate total separately —
    never merged, never hidden.
  * A finding is NEVER marked false-positive on one failed validation
    attempt. One failed PoC = inconclusive, not false. Only a human,
    after manual review, can mark a finding false-positive
    (--mark-false-positive, with reviewer + reason), and that decision
    is logged in approvals.log with who/when/why.
  * A per-target revalidation_queue_<target>.json is written alongside
    every report (one file per target -- the old single
    revalidation_queue.json was overwritten by every report, wiping
    other targets' unvalidated candidates),
    listing every unvalidated/inconclusive candidate with a suggested
    second pass (console-driven re-validation with a different
    deterministic tool, console white-box review if source available,
    human manual PoC). The pipeline runner
    must not close a run while the queue is non-empty without a human
    approval prompt listing the queue.
  * Recall caveat (stated in the report methodology): automated
    validation has lower recall than a human/console review in
    independent Ethiack testing (108 ground-truth vulns, Claude Code
    +18.83% recall vs Strix), so a failed validation attempt does not
    prove a finding is false — that is exactly why Section 4.0 exists.
    (Strix itself cannot run here — no per-tool model by decision
    2026-11-27 — so validation is console-driven.)
  * Counts are computed from the data and MUST add up:
    total = critical + high + medium + low + info.
    (The uploaded template's own counts were inconsistent — 14 total vs
    4+2+5+2+0=13 — that bug is NOT copied.)
  * Overall risk rating = the highest validated severity.
    critical->CRITICAL, high->HIGH, medium->MEDIUM, low->LOW,
    info->INFORMATIONAL, none->NO VALIDATED FINDINGS.
  * Remediation estimate formula (documented, deterministic):
    Critical 5.0d + High 3.0d + Medium 2.0d + Low 0.5d + Info 0d.
  * Vulnerability ID: pt-vuln-id-<6 digits>, deterministic:
    int(sha256(target|title|parameter).hexdigest()[:6], 16) % 900000 + 100000.
  * CVSS: taken from the finding's `cvss` / `cvss_vector` field if
    present, else "N/A". A CVSS score is NEVER invented.
  * Headers/cookies in PoC scripts and raw evidence come ONLY from the
    finding's evidence. If the evidence has no cookies, no cookies are
    shown. Nothing is invented.
  * Everything from findings.json is HTML-escaped.
  * This script only READS findings.json. It never writes it — except
    in --mark-false-positive mode, which is the human-only path for
    marking a finding false-positive after manual review.

Finding fields (see FINDINGS_SCHEMA.md):
  Required: stage, tool, target, finding (title), severity, poc_status.
  poc_status: validated | unvalidated | inconclusive |
    failed_to_validate | false_positive (human-only, after manual review).
  Optional: cve, cwe, cvss / cvss_vector, port, parameter, payload,
    category, resources_affected, impact, recommendations, evidence,
    validation_attempts (int), validation_error (string),
    source_stage / source_tool (same as stage/tool — which stage and
    tool produced the candidate).
  `evidence` may be a string (a recorded note / report path) or a dict:
    {"steps": [{"description": ..., "command": ...}, ...],
     "request": {"method":, "url":, "headers": {...}, "cookies": {...},
                 "body": ...},
     "response": {"status_line":, "headers": {...}, "body": ...}}
  §4.0 candidates show their recorded reproducible PoC, labeled
  UNVALIDATED — NOT CONFIRMED; §3 and validated totals are
  validated-only. The PoC box (bash + python scripts) is built ONLY
  from the proof recorded on the finding: a recorded request
  (evidence.request) gives the standard scripts; recorded poc.commands
  give scripts from those exact commands; otherwise the recorded probe
  (parameter, payload, surface, evidence) is shown as the reproduction
  record. Nothing is invented: a finding with no recorded proof at all
  renders "No reproducible proof recorded — see evidence" in the box.
  Unvalidated findings stay OUT of §3 and OUT of the validated totals
  — they get PoC boxes in §4.0, labeled unvalidated, never promoted.

Usage:
  python3 generate_report.py [--findings F] [--out-dir D]
                             [--target T] [--date YYYY-MM-DD]
                             [--template report_template.html]
  python3 generate_report.py --mark-false-positive <vuln-id-or-title>
                             --reviewer <name> --reason <text>
                             [--findings F]
  Prints a JSON summary as the last line (REPORT_JSON:{...}) for the
  MCP tool to parse. Exit 0 on success.
"""
import argparse
import hashlib
import html
import json
import re
import shlex
import sys
from datetime import date
from pathlib import Path
from string import Template
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
PIPELINE_DIR = HERE.parent
DEFAULT_FINDINGS = PIPELINE_DIR / "findings.json"
DEFAULT_TEMPLATE = HERE / "report_template.html"
DEFAULT_OUT_DIR = PIPELINE_DIR / "reports"

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
# poc_status values. validated -> Section 3. unvalidated / inconclusive /
# failed_to_validate -> Section 4.0 (never deleted, never silently
# dropped). false_positive -> human-only, after manual review (see
# --mark-false-positive); never set by any tool on its own, and never
# on the basis of one failed validation attempt (that is inconclusive).
VALIDATED_STATUS = "validated"
PENDING_STATUSES = {"unvalidated", "inconclusive", "failed_to_validate"}
FALSE_POSITIVE_STATUS = "false_positive"
SEV_CLASS = {
    "critical": "sev-critical", "high": "sev-high", "medium": "sev-medium",
    "low": "sev-low", "info": "sev-info", "unknown": "sev-info",
}
REMEDIATION_DAYS = {"critical": 5.0, "high": 3.0, "medium": 2.0,
                    "low": 0.5, "info": 0.0, "unknown": 0.0}
RISK_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
              "low": "LOW", "info": "INFORMATIONAL"}

TOOL_INFO = {
    # tool key in findings.json -> (display name, purpose, configuration)
    "redamon": ("RedAmon", "Reconnaissance, CVE triage & remediation",
                "<code>./redamon.sh</code> (Nuclei + GVM)"),
    "deep-eye": ("Deep Eye", "Web/API vulnerability scanning",
                 "<code>CLI, 50+ checks</code>"),
    "pentagi": ("PentAGI", "Supervised generalist sweep",
                "<code>Unavailable (no model) — console-driven sweep</code>"),
    "shannon": ("Shannon", "White-box source analysis",
                "<code>Unavailable (no model credentials) — console reads code directly</code>"),
    "strix": ("Strix", "PoC validation",
              "<code>Unavailable (no model) — console-driven validation</code>"),
    "console": ("Console", "PoC validation (deterministic tools)",
                "<code>import_validated_findings</code>"),
    "hexstrike": ("HexStrike", "MCP tool layer (nmap, nuclei, sqlmap)",
                  "<code>MCP server 127.0.0.1:8888</code>"),
    "nuclei": ("Nuclei", "Vulnerability scanning", "<code>Default</code>"),
    "gvm": ("GVM (Greenbone/OpenVAS)", "Network/service scanning",
            "<code>170k+ checks, solo step</code>"),
}
TOOL_ORDER = ["redamon", "deep-eye", "pentagi", "shannon", "strix",
              "console", "hexstrike", "nuclei", "gvm"]


def esc(value):
    """HTML-escape a value from findings.json. None -> ''."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def norm_severity(finding):
    sev = str(finding.get("severity", "unknown")).strip().lower()
    return sev if sev in SEVERITY_ORDER else "unknown"


def vuln_id(target, title, parameter):
    digest = hashlib.sha256(
        f"{target}|{title}|{parameter or ''}".encode()).hexdigest()
    return f"pt-vuln-id-{int(digest[:6], 16) % 900000 + 100000}"


def port_of(finding, target):
    if finding.get("port"):
        return str(finding["port"])
    try:
        port = urlparse(target).port
        return str(port) if port else "N/A"
    except Exception:
        return "N/A"


def build_curl(request):
    """Deterministic curl from recorded request data. No invented headers."""
    method = (request.get("method") or "GET").upper()
    url = request.get("url") or ""
    headers = request.get("headers") or {}
    body = request.get("body") or ""
    parts = ["curl", "-sS", "-i", "-k"]
    if method != "GET":
        parts += ["-X", method]
    for key, value in headers.items():
        parts += ["-H", shlex.quote(f"{key}: {value}")]
    if body:
        parts += ["--data-raw", shlex.quote(str(body))]
    parts.append(shlex.quote(url))
    return " ".join(parts)


def build_bash_poc(finding, vuln, request):
    lines = [
        "#!/bin/bash",
        f"# Pentest Pipeline Automated PoC - {finding['finding']}",
        f"# Target: {finding['target']}",
        "",
        "echo '[*] Executing Step'",
        build_curl(request),
        "",
    ]
    return "\n".join(lines)


def build_python_poc(finding, vuln, request):
    method = (request.get("method") or "GET").upper()
    url = request.get("url") or ""
    headers = request.get("headers") or {}
    cookies = request.get("cookies") or {}
    body = request.get("body") or ""
    lines = [
        "import httpx",
        "import asyncio",
        "",
        f"# Pentest Pipeline Automated PoC - {finding['finding']}",
        f"# Target: {finding['target']}",
        "",
        "async def run_poc():",
        "    async with httpx.AsyncClient(verify=False, follow_redirects=False) as client:",
        "        print('[*] Executing Step...')",
        f"        headers = {headers!r}",
    ]
    args = [f"method='{method}'", f"url='{url}'", "headers=headers"]
    if cookies:
        lines.append(f"        cookies = {cookies!r}")
        args.append("cookies=cookies")
    if body:
        lines.append(f"        content = {str(body)!r}")
        args.append("content=content")
    lines.append(f"        res = await client.request({', '.join(args)})")
    lines += [
        "        print(f'Status: {res.status_code}')",
        "        print('Response Body Preview:')",
        "        print(res.text[:500])",
        "",
        "if __name__ == '__main__':",
        "    asyncio.run(run_poc())",
    ]
    return "\n".join(lines)


def render_evidence_steps(finding):
    """Testing Process and Evidence block. Returns HTML."""
    evidence = finding.get("evidence")
    parts = ['<div class="evidence-steps">',
             "<h4>Testing Process and Evidence</h4>"]
    if isinstance(evidence, dict):
        steps = evidence.get("steps") or []
        if not steps and evidence.get("request"):
            steps = [{"description":
                      "Reproduce the vulnerability by executing the following exact network request:",
                      "command": build_curl(evidence["request"])}]
        for step in steps:
            desc = step.get("description") or ""
            cmd = step.get("command") or ""
            if desc:
                parts.append(
                    '<div style="margin-bottom: 5px; margin-top: 15px; font-weight: 500; '
                    f'font-size: 1.1rem; text-align: center;">{esc(desc)}</div>')
            if cmd:
                parts.append(f'<div class="tech-step">{esc(cmd)}</div>')
        if not steps:
            parts.append(
                '<div style="margin-bottom: 5px; margin-top: 15px; font-weight: 500; '
                'font-size: 1.1rem; text-align: center;">Review the recorded '
                "evidence to verify the exploit was successful.</div>")
    else:
        # Plain-string evidence: a recorded note, not a command.
        parts.append(
            '<div style="margin-bottom: 5px; margin-top: 15px; font-weight: 500; '
            f'font-size: 1.1rem; text-align: center;">{esc(evidence or "Evidence recorded by the validating tool.")}</div>')
    parts.append("</div>")
    return "\n".join(parts)


def _poc_banner_html():
    """UNVALIDATED — NOT CONFIRMED banner for Section 4.0 PoC boxes."""
    return ('<p style="margin: 0 0 15px 0; color: #991B1B; font-size: 0.95rem; '
            'font-weight: bold;">UNVALIDATED — NOT CONFIRMED: this probe was '
            'recorded by a scanner and has not been proven with a working '
            'proof-of-concept. Reproduce it by hand before treating it as '
            'a confirmed vulnerability.</p>')


def _poc_box_shell(finding, vuln, bash, python, unvalidated, intro=None,
                   note=""):
    """Shared PoC box shell: same green box + Copy buttons as Section 3.
    bash/python are the script texts (either may be '' — then only the
    other half renders). unvalidated adds the NOT CONFIRMED banner.
    intro overrides the default script text; note is shown instead of
    scripts when both are empty (no recorded proof at all)."""
    copy_btn = ('<button class="copy-btn" onclick="copyToClipboard(this)" '
                'style="background-color: #e2e8f0; border: none; padding: 4px 10px; '
                'border-radius: 4px; cursor: pointer; font-size: 0.8rem; '
                'font-weight: bold; color: #334155;">Copy</button>')
    banner = _poc_banner_html() if unvalidated else ""
    if bash or python:
        intro_html = intro or (
            '<p style="margin: 0 0 15px 0; color: #15803D; font-size: 0.95rem;">'
            'Automated exploit scripts have been generated for this vulnerability. '
            'Run these scripts to deterministically verify the finding without '
            'manually reconstructing the request.</p>')
    else:
        intro_html = (
            '<p style="margin: 0 0 15px 0; color: #15803D; font-size: 0.95rem;">'
            f'{esc(note)}</p>') if note else ""
    bash_half = ""
    if bash:
        bash_half = f"""
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 5px;">
                    <strong style="color: #14532D; font-size: 0.9rem;">Bash Script ({esc(vuln)}.sh):</strong>
                    {copy_btn}
                </div>
                <div class="code-snippet" style="background-color: #F8FAFC; border-color: #CBD5E1; margin-bottom: 15px;">{esc(bash)}</div>"""
    python_half = ""
    if python:
        python_half = f"""
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 5px;">
                    <strong style="color: #14532D; font-size: 0.9rem;">Python Script ({esc(vuln)}.py):</strong>
                    {copy_btn}
                </div>
                <div class="code-snippet" style="background-color: #F8FAFC; border-color: #CBD5E1; margin-bottom: 15px;">{esc(python)}</div>"""
    return f"""
            <div style="margin-top: 20px; padding: 15px; background-color: #F0FDF4; border-left: 4px solid #16A34A;">
                <h4 style="margin: 0 0 10px 0; color: #166534;">1-Click Reproducible PoC</h4>
                {banner}
                {intro_html}
                {bash_half}{python_half}
            </div>
"""


def build_commands_bash_poc(finding, vuln, commands, output):
    """Bash script from the exact recorded poc.commands. No invention:
    the script runs only the commands recorded on the finding."""
    lines = [
        "#!/bin/bash",
        f"# Pentest Pipeline Recorded PoC - {finding['finding']}",
        f"# Target: {finding['target']}",
        "# Commands below are the exact commands recorded for this finding.",
        "",
    ]
    lines += [str(c) for c in commands]
    if (output or "").strip():
        lines += ["", "# Recorded output:"]
        lines += ["# " + line for line in str(output).strip().splitlines()]
    return "\n".join(lines)


def build_commands_python_poc(finding, vuln, commands, output):
    """Python script that runs the exact recorded poc.commands via
    subprocess. Faithful reproduction of the recorded probe, nothing
    invented."""
    lines = [
        "import subprocess",
        "",
        f"# Pentest Pipeline Recorded PoC - {finding['finding']}",
        f"# Target: {finding['target']}",
        "# Runs the exact commands recorded for this finding.",
        "",
        "COMMANDS = [",
    ]
    for c in commands:
        lines.append(f"    {str(c)!r},")
    lines += [
        "]",
        "",
        "for cmd in COMMANDS:",
        "    print(f\"$ {cmd}\")",
        "    subprocess.run(cmd, shell=True)",
        "",
    ]
    if (output or "").strip():
        lines += ["# Recorded output:"]
        lines += ["# " + line for line in str(output).strip().splitlines()]
    return "\n".join(lines)


def build_probe_bash_poc(finding, vuln):
    """Bash record of a probe whose complete request was NOT captured.
    Only recorded values (parameter, payload, surface, url, evidence);
    the script documents the probe so it can be reproduced by hand."""
    lines = [
        "#!/bin/bash",
        f"# Pentest Pipeline Recorded Probe - {finding['finding']}",
        f"# Target: {finding['target']}",
        "# UNVALIDATED — NOT CONFIRMED. No complete request was captured;",
        "# reproduce by hand from the recorded probe below.",
        "",
    ]
    url = finding.get("url") or finding.get("target", "")
    if url:
        lines.append(f"URL={shlex.quote(str(url))}")
    if finding.get("parameter"):
        lines.append(f"PARAMETER={shlex.quote(str(finding['parameter']))}")
    if finding.get("payload"):
        lines.append(f"PAYLOAD={shlex.quote(str(finding['payload']))}")
    if finding.get("surface"):
        lines.append(f"SURFACE={shlex.quote(str(finding['surface']))}")
    evidence = finding.get("evidence")
    if isinstance(evidence, str) and evidence.strip():
        lines.append(f"EVIDENCE={shlex.quote(evidence.strip())}")
    lines.append('echo "URL: $URL"')
    if finding.get("parameter"):
        lines.append('echo "Parameter: $PARAMETER"')
    if finding.get("payload"):
        lines.append('echo "Payload: $PAYLOAD"')
    if finding.get("surface"):
        lines.append('echo "Surface: $SURFACE"')
    if isinstance(evidence, str) and evidence.strip():
        lines.append('echo "Evidence: $EVIDENCE"')
    return "\n".join(lines)


def build_probe_python_poc(finding, vuln):
    """Python record of a probe whose complete request was NOT captured.
    Same recorded values as the bash probe record, nothing invented."""
    lines = [
        f"# Pentest Pipeline Recorded Probe - {finding['finding']}",
        f"# Target: {finding['target']}",
        "# UNVALIDATED — NOT CONFIRMED. No complete request was captured;",
        "# reproduce by hand from the recorded probe below.",
        "",
    ]
    url = finding.get("url") or finding.get("target", "")
    if url:
        lines.append(f"URL = {str(url)!r}")
    if finding.get("parameter"):
        lines.append(f"PARAMETER = {str(finding['parameter'])!r}")
    if finding.get("payload"):
        lines.append(f"PAYLOAD = {str(finding['payload'])!r}")
    if finding.get("surface"):
        lines.append(f"SURFACE = {str(finding['surface'])!r}")
    evidence = finding.get("evidence")
    if isinstance(evidence, str) and evidence.strip():
        lines.append(f"EVIDENCE = {evidence.strip()!r}")
    lines.append('print(f"URL: {URL}")')
    if finding.get("parameter"):
        lines.append('print(f"Parameter: {PARAMETER}")')
    if finding.get("payload"):
        lines.append('print(f"Payload: {PAYLOAD}")')
    if finding.get("surface"):
        lines.append('print(f"Surface: {SURFACE}")')
    if isinstance(evidence, str) and evidence.strip():
        lines.append('print(f"Evidence: {EVIDENCE}")')
    return "\n".join(lines)


def render_poc_box(finding, vuln, request, unvalidated=False):
    """1-Click Reproducible PoC green box. Only when request data exists.

    unvalidated=True adds the UNVALIDATED — NOT CONFIRMED banner used
    for Section 4.0 candidates: same box, same scripts, clearly labeled.
    """
    return _poc_box_shell(
        finding, vuln,
        build_bash_poc(finding, vuln, request),
        build_python_poc(finding, vuln, request),
        unvalidated)


def render_proof_poc_box(finding, vuln, request, unvalidated):
    """PoC box from whatever proof the finding records. Tiers, in order:
    1. recorded request (evidence.request) -> standard bash+python scripts;
    2. recorded poc.commands -> scripts from those exact commands;
    3. recorded probe (parameter/payload/surface/evidence) -> probe-record
       scripts (reproduce by hand; no complete request was captured);
    4. no proof at all -> the box states so plainly.
    Section 3 calls this only for tiers 1-2 (a validated finding's proof
    is a request or commands; anything weaker must not be presented as a
    Section 3 PoC). Section 4.0 calls it for all tiers, always labeled
    UNVALIDATED — NOT CONFIRMED. Nothing is ever invented.
    """
    if request:
        return render_poc_box(finding, vuln, request, unvalidated=unvalidated)
    poc = finding.get("poc") or {}
    commands = poc.get("commands") or []
    if commands:
        return _poc_box_shell(
            finding, vuln,
            build_commands_bash_poc(finding, vuln, commands,
                                    poc.get("output", "")),
            build_commands_python_poc(finding, vuln, commands,
                                      poc.get("output", "")),
            unvalidated)
    if not unvalidated:
        return ""
    probe_intro = (
        '<p style="margin: 0 0 15px 0; color: #15803D; font-size: 0.95rem;">'
        'Recorded probe for this candidate. No complete request was captured '
        '— reproduce it by hand from the recorded probe below; do not treat '
        'it as a confirmed vulnerability.</p>')
    has_probe = bool(finding.get("parameter") or finding.get("payload")
                     or finding.get("surface")
                     or (isinstance(finding.get("evidence"), str)
                         and finding.get("evidence").strip()))
    if has_probe:
        return _poc_box_shell(
            finding, vuln,
            build_probe_bash_poc(finding, vuln),
            build_probe_python_poc(finding, vuln),
            unvalidated, intro=probe_intro)
    return _poc_box_shell(
        finding, vuln, "", "", unvalidated,
        note="No reproducible proof recorded — see evidence")


def render_raw_evidence(finding):
    """Raw Network Evidence block. Headers/cookies only from evidence."""
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        req = evidence.get("request") or {}
        resp = evidence.get("response") or {}
        method = (req.get("method") or "GET").upper()
        url = req.get("url") or finding.get("target", "")
        req_lines = [f"{method} {url} HTTP/1.1"]
        for key, value in (req.get("headers") or {}).items():
            req_lines.append(f"{key}: {value}")
        req_lines.append("")
        req_lines.append(str(req.get("body") or "None"))
        resp_lines = [str(resp.get("status_line") or "No response status recorded.")]
        for key, value in (resp.get("headers") or {}).items():
            resp_lines.append(f"{key}: {value}")
        resp_lines.append("")
        resp_lines.append(str(resp.get("body") or "No response body recorded."))
        req_text, resp_text = "\n".join(req_lines), "\n".join(resp_lines)
    else:
        req_text = ("Recorded evidence (no raw request captured):\n\n"
                    f"{evidence or 'No evidence recorded.'}")
        resp_text = "Not recorded."
    return f"""
            <h4 style="margin-top: 30px;">Raw Network Evidence</h4>
            <div class="code-snippet">

<strong>Request:</strong>
{esc(req_text)}


<strong>Response Extract:</strong>
{esc(resp_text)}
            </div>
"""


def validation_status_text(finding):
    """WHY this candidate was not validated — shown in Section 4.0.

    Always states, explicitly: the poc_status, the validation attempts
    count (0 when none was ever attempted), and WHY it was not
    validated. Never a blank or missing reason — a missing
    validation_error means "no error recorded", not "no reason".
    """
    attempts = finding.get("validation_attempts", 0)
    try:
        attempts = int(attempts)
    except Exception:
        attempts = 0
    error = (finding.get("validation_error") or "").strip()
    status = str(finding.get("poc_status", "unvalidated")).strip().lower()
    if error:
        why = f"Why not validated: {error}"
    elif attempts:
        why = "Why not validated: no error recorded for the failed attempt(s)."
    else:
        why = "Why not validated: no validation attempt recorded yet."
    return f"{status} — {attempts} validation attempt(s); {why}"


def render_finding(finding, index, section="3"):
    """One finding-container, same structure as the template.

    section "3": validated findings — header FINDING 3.1.N.
    section "4": unvalidated candidates — header
      FINDING 4.1.N — UNVALIDATED — NOT CONFIRMED, severity shown as
      CLAIMED not confirmed, plus a Validation Status row stating why
      it was not validated.
    """
    target = finding.get("target", "")
    title = finding.get("finding", "Finding")
    sev = norm_severity(finding)
    parameter = finding.get("parameter") or "N/A"
    vuln = vuln_id(target, title, parameter if parameter != "N/A" else "")
    cvss = finding.get("cvss") or finding.get("cvss_vector") or "N/A"
    cwe = finding.get("cwe") or "CWE-N/A"
    cve = finding.get("cve") or ""
    title_line = esc(title) + (f" ({esc(cve)})" if cve else "")
    impact = finding.get("impact") or (
        "No impact statement was recorded for this finding by the "
        "validating tool; treat it according to its severity rating.")
    recommendations = finding.get("recommendations") or (
        "Follow the remediation guidance for this vulnerability class "
        "and re-test after fixing.")
    evidence = finding.get("evidence")
    request = evidence.get("request") if isinstance(evidence, dict) else None
    # PoC box policy (2026-11-27, §4.0 PoC fix): the box is built from
    # whatever proof the finding records (request, poc.commands, or the
    # recorded probe) — see render_proof_poc_box. Section 3 shows it
    # only from a recorded request or recorded commands (a validated
    # finding's proof). Section 4.0 shows the SAME box for every
    # candidate, always labeled UNVALIDATED — NOT CONFIRMED, never
    # promoted to Section 3 or the validated totals. Nothing is invented.
    poc_box = render_proof_poc_box(finding, vuln, request,
                                   unvalidated=(section == "4"))
    if section == "4":
        header = (f"FINDING 4.1.{index} — UNVALIDATED — NOT CONFIRMED")
        severity_label = f"{sev.capitalize()} (claimed, not confirmed)"
        # Explicit rows, always present: WHY it was not validated, HOW
        # MANY attempts were made, and the full validation status line.
        # verify_report.py checks for the error text, the attempts count
        # and the payload inside Section 4.0 — they must be visible here,
        # not only in findings.json / revalidation_queue.json.
        attempts = finding.get("validation_attempts", 0)
        try:
            attempts = int(attempts)
        except Exception:
            attempts = 0
        why = (finding.get("validation_error") or "").strip() or (
            "No validation attempt recorded yet — no error recorded.")
        validation_row = f"""
            <tr>
                <th>Validation Status</th>
                <td>{esc(validation_status_text(finding))}</td>
            </tr>
            <tr>
                <th>Why Not Validated</th>
                <td>{esc(why)}</td>
            </tr>
            <tr>
                <th>Validation Attempts</th>
                <td>{attempts} validation attempt(s)</td>
            </tr>"""
    else:
        header = f"FINDING 3.1.{index}"
        severity_label = sev.capitalize()
        validation_row = ""
    return f"""
    <div class="finding-container">
        <div class="finding-id-header">{header}</div>
        <table class="finding-table">
            <tr>
                <th>Vulnerability ID</th>
                <td>{esc(vuln)}</td>
            </tr>
            <tr>
                <th>Title</th>
                <td>{title_line}</td>
            </tr>
            <tr>
                <th>Affected Port</th>
                <td>{esc(port_of(finding, target))}</td>
            </tr>
            <tr>
                <th>CWE ID</th>
                <td>{esc(cwe)}</td>
            </tr>
            <tr>
                <th>CVSS Base Score</th>
                <td>{esc(cvss)}</td>
            </tr>
            <tr>
                <th>Resources Affected</th>
                <td>{esc(finding.get("resources_affected") or "N/A")}</td>
            </tr>
            <tr>
                <th>Parameter</th>
                <td>{esc(parameter)}</td>
            </tr>
            <tr>
                <th>Payload</th>
                <td style="word-break: break-all; font-family: monospace; background-color: #f1f5f9; font-weight: bold;">{esc(finding.get("payload") or "Not recorded")}</td>
            </tr>
            <tr>
                <th>Category</th>
                <td>{esc(finding.get("category") or "A00:2021-General")}</td>
            </tr>
            <tr>
                <th>Severity</th>
                <td class="{SEV_CLASS[sev]}">{severity_label}</td>
            </tr>{validation_row}
        </table>

        <div class="info-block">
            <table class="finding-table" style="margin-top: -1px; margin-bottom: 0;">
                <tr>
                    <th style="width: 25%;">Impact</th>
                    <td style="text-align: left; vertical-align: top;">{esc(impact)}</td>
                </tr>
                <tr>
                    <th style="width: 25%;">Recommendations</th>
                    <td style="text-align: left; vertical-align: top;">{esc(recommendations)}</td>
                </tr>
            </table>

            {render_evidence_steps(finding)}
{poc_box}
{render_raw_evidence(finding)}
        </div>
    </div>
"""


def render_unvalidated_section(unvalidated, false_positive_count):
    """Section 4.0 — full finding containers for every candidate that
    was NOT validated. Never deleted, never silently dropped. A finding
    is never marked false-positive on one failed validation attempt: one
    failed PoC is inconclusive, not false. Only a human, after manual
    review, can mark it false-positive (see --mark-false-positive)."""
    intro = """
    <div class="section-header">4.0 Unvalidated Candidates — Requires Manual Review</div>
    <p>
        The following candidates were reported by scanners but were <strong>NOT</strong> validated
        with a working proof-of-concept. They are listed here in full — with their evidence,
        payload, and why they were not validated — and each candidate also shows its recorded
        reproducible PoC, labeled UNVALIDATED — NOT CONFIRMED, so the probe is visible instead
        of hidden — because a failed validation attempt does not prove a
        finding is false. Automated validation has lower recall than a human/console review in
        independent Ethiack testing (108 ground-truth vulns, Claude Code +18.83% recall vs Strix), so
        a candidate no validation attempt could prove may still be real. <strong>Do not treat these
        as confirmed vulnerabilities, and do not delete them.</strong> A finding is never
        marked false-positive on one failed validation attempt: one failed PoC is
        <strong>inconclusive</strong>, not false. Only a human, after manual review, can mark a
        finding false-positive, and that decision is logged in approvals.log.
    </p>"""
    if not unvalidated:
        return intro + """
    <p><strong>No unvalidated candidates.</strong> Every candidate reported in this run
    was either validated (Section 3) or reviewed by a human.</p>"""
    if false_positive_count:
        intro += f"""
    <p>Human-reviewed false positives excluded from this section: {false_positive_count}
    (decisions logged in approvals.log with reviewer, date, and reason).</p>"""
    bodies = "\n".join(
        render_finding(f, i + 1, section="4")
        for i, f in enumerate(sorted(
            unvalidated,
            key=lambda x: (SEVERITY_ORDER.index(norm_severity(x)),
                           str(x.get("finding", ""))))))
    return intro + "\n" + bodies


def build_revalidation_queue(unvalidated, target, report_path):
    """One entry per candidate that still needs a second pass."""
    queue = []
    for f in unvalidated:
        title = f.get("finding", "Finding")
        parameter = f.get("parameter") or ""
        queue.append({
            "vuln_id": vuln_id(f.get("target", target), title,
                               parameter if parameter != "N/A" else ""),
            "title": title,
            "target": f.get("target", target),
            "severity_claimed": norm_severity(f),
            "poc_status": str(f.get("poc_status", "unvalidated")),
            "tool": f.get("tool", ""),
            "stage": f.get("stage", ""),
            "source_stage": f.get("source_stage", f.get("stage", "")),
            "source_tool": f.get("source_tool", f.get("tool", "")),
            "validation_attempts": f.get("validation_attempts", 0),
            "validation_error": f.get("validation_error", ""),
            "reason_not_validated": validation_status_text(f),
            "suggested_second_pass": [
                {"action": "console_revalidate",
                 "description": "Console-driven re-validation with a different deterministic tool (nuclei template, sqlmap, dalfox, Chrome headless)",
                 "condition": "always"},
                {"action": "console_whitebox",
                 "description": "Console white-box review of the affected code (read the source directly)",
                 "condition": "source code available"},
                {"action": "human_manual_poc",
                 "description": "Human manual PoC — reproduce by hand from the recorded evidence",
                 "condition": "always"},
            ],
        })
    return {"generated_at": date.today().isoformat(),
            "target": target,
            "report_path": str(report_path),
            "queue": queue}


def mark_false_positive(findings_path, vuln_id_or_title, reviewer, reason):
    """Human-only path: mark a finding false-positive after manual review.
    Logs the decision to approvals.log with who/when/why. Never called
    by any tool on its own, and never on one failed validation attempt."""
    from datetime import datetime, timezone
    path = Path(findings_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    match = None
    for f in findings:
        parameter = f.get("parameter") or ""
        vid = vuln_id(f.get("target", ""), f.get("finding", ""),
                      parameter if parameter != "N/A" else "")
        if (vuln_id_or_title == vid
                or vuln_id_or_title == str(f.get("finding", ""))):
            match = f
            break
    if match is None:
        print(f"REPORT_JSON:{json.dumps({'status': 'failed', 'reason': f'no finding matches {vuln_id_or_title!r}'})}")
        return 1
    if str(match.get("poc_status", "")).strip().lower() == VALIDATED_STATUS:
        print(f"REPORT_JSON:{json.dumps({'status': 'failed', 'reason': 'cannot mark a validated finding false-positive'})}")
        return 1
    match["poc_status"] = FALSE_POSITIVE_STATUS
    match["false_positive_review"] = {
        "reviewer": reviewer, "reason": reason,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    # approvals.log sits next to the findings file being modified — in
    # production that is ~/tools/verdict/approvals.log; in tests it is
    # the test directory's log, never the real one.
    approvals = path.parent / "approvals.log"
    with open(approvals, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "ts": datetime.now(timezone.utc).isoformat(),
            "stage": "R", "tool": "generate_report",
            "target": match.get("target", ""),
            "command": "mark-false-positive",
            "decision": "FALSE_POSITIVE",
            "note": (f"reviewer={reviewer} reason={reason} "
                     f"finding={match.get('finding', '')}"),
        }) + "\n")
    print(f"REPORT_JSON:{json.dumps({'status': 'ok', 'marked_false_positive': match.get('finding', ''), 'reviewer': reviewer})}")
    return 0


def render_tools_rows(validated, runs):
    """Tools Used table: ONLY tools actually used in this run."""
    used = []
    for f in validated:
        tool = str(f.get("tool", "")).strip().lower()
        if tool in TOOL_INFO and tool not in used:
            used.append(tool)
    for run in runs or []:
        tool = str(run.get("tool", "")).strip().lower()
        if tool in TOOL_INFO and tool not in used:
            used.append(tool)
    used.sort(key=lambda t: TOOL_ORDER.index(t) if t in TOOL_ORDER else 99)
    rows = []
    for tool in used:
        name, purpose, config = TOOL_INFO[tool]
        rows.append(
            f'            <tr>\n'
            f'                <td><strong>{esc(name)}</strong></td>\n'
            f'                <td>{esc(purpose)}</td>\n'
            f'                <td>{config}</td>\n'
            f'            </tr>')
    if not rows:
        rows.append(
            '            <tr>\n'
            '                <td><strong>No tools recorded</strong></td>\n'
            '                <td>No validated findings were produced in this run</td>\n'
            '                <td><code>N/A</code></td>\n'
            '            </tr>')
    return "\n".join(rows)


def sanitize_filename(target):
    name = re.sub(r"^https?://", "", target or "target")
    name = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_")
    return name or "target"


def target_host(target):
    """Host part of a target, for matching findings recorded as a bare
    IP ("203.0.113.10") or a URL ("http://192.0.2.82")."""
    t = re.sub(r"^https?://", "", str(target or "")).strip().lower()
    return t.split("/")[0].split(":")[0]


def matches_target(finding_target, target):
    """True when a finding belongs to the report's target (host match;
    an empty report target matches everything, preserving the old
    unfiltered behaviour)."""
    if not target:
        return True
    return target_host(finding_target) == target_host(target)


def main():
    parser = argparse.ArgumentParser(
        description="Generate the HTML security assessment report from findings.json")
    parser.add_argument("--findings", default=str(DEFAULT_FINDINGS))
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    parser.add_argument("--target", default="")
    parser.add_argument("--date", default="")
    parser.add_argument("--template", default=str(DEFAULT_TEMPLATE))
    parser.add_argument("--mark-false-positive", default="",
                        help="Vulnerability ID (pt-vuln-id-XXXXXX) or exact "
                             "finding title to mark false-positive. HUMAN "
                             "ONLY, after manual review. Requires --reviewer "
                             "and --reason; logs to approvals.log.")
    parser.add_argument("--reviewer", default="")
    parser.add_argument("--reason", default="")
    args = parser.parse_args()

    if args.mark_false_positive:
        if not args.reviewer or not args.reason:
            print("ERROR: --mark-false-positive requires --reviewer and "
                  "--reason (who/when/why are logged).", file=sys.stderr)
            return 2
        return mark_false_positive(args.findings, args.mark_false_positive,
                                   args.reviewer, args.reason)

    data = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    findings = data.get("findings", []) if isinstance(data, dict) else []
    runs = data.get("runs", []) if isinstance(data, dict) else []

    # --target filters the report to ONE target (2026-11-28 fix). The
    # MCP tool used to pass --target, but this script ignored it for
    # filtering -- it only used it as the report label -- so the
    # console had to run the generator on a filtered copy of
    # findings.json. Now the filter happens here.
    if args.target:
        findings = [f for f in findings
                    if matches_target(f.get("target", ""), args.target)]
        runs = [r for r in runs
                if not r.get("target")
                or matches_target(r.get("target", ""), args.target)]

    def status_of(f):
        return str(f.get("poc_status", "")).strip().lower()

    validated = [f for f in findings if status_of(f) == VALIDATED_STATUS]
    # Unvalidated candidates are NEVER deleted and NEVER silently dropped:
    # every one of them appears in full in Section 4.0.
    unvalidated = [f for f in findings if status_of(f) in PENDING_STATUSES]
    false_positives = [f for f in findings
                       if status_of(f) == FALSE_POSITIVE_STATUS]
    rank = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}
    validated.sort(key=lambda f: (rank[norm_severity(f)],
                                  str(f.get("finding", ""))))

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in validated:
        counts[norm_severity(f)] += 1
    total = len(validated)
    crit, high, med = counts["critical"], counts["high"], counts["medium"]
    low, info = counts["low"], counts["info"] + counts["unknown"]
    crit_high, low_info = crit + high, low + info
    remediation = (crit * REMEDIATION_DAYS["critical"]
                   + high * REMEDIATION_DAYS["high"]
                   + med * REMEDIATION_DAYS["medium"]
                   + low * REMEDIATION_DAYS["low"])
    if validated:
        top = min(rank[norm_severity(f)] for f in validated)
        top_sev = SEVERITY_ORDER[top]
        risk, risk_class = RISK_LABEL[top_sev], SEV_CLASS[top_sev]
    else:
        risk, risk_class = "NO VALIDATED FINDINGS", "sev-info"

    target = (args.target or data.get("target") or
              (validated[0].get("target") if validated else "") or "N/A")
    report_date = date.fromisoformat(args.date) if args.date else date.today()
    date_long = report_date.strftime("%B %d, %Y")
    date_iso = report_date.isoformat()

    findings_html = "\n".join(
        render_finding(f, i + 1) for i, f in enumerate(validated))
    if not validated:
        findings_html = (
            "    <p><strong>No validated findings.</strong> No finding in "
            "this run was proven with a working proof-of-concept, so "
            "Section 3 contains no confirmed vulnerabilities. See "
            "Section 4.0 for unvalidated candidates.</p>")

    unvalidated_section = render_unvalidated_section(
        unvalidated, len(false_positives))

    template = Template(Path(args.template).read_text(encoding="utf-8"))
    html_out = template.substitute(
        PAGE_TITLE=esc(target),
        COVER_TARGET=esc(target),
        REPORT_DATE_LONG=esc(date_long),
        REPORT_DATE_ISO=esc(date_iso),
        TOTAL=total,
        CRIT_HIGH=crit_high,
        MEDIUM=med,
        LOW_INFO=low_info,
        REMEDIATION_DAYS=f"{remediation:.1f}",
        RISK_RATING=risk,
        RISK_CLASS=risk_class,
        CRITICAL_COUNT=crit,
        HIGH_COUNT=high,
        MEDIUM_COUNT=med,
        LOW_COUNT=low,
        INFO_COUNT=info,
        IMMEDIATE_COUNT=crit_high,
        UNVALIDATED_COUNT=len(unvalidated),
        UNVALIDATED_SECTION=unvalidated_section,
        TARGET=esc(target),
        ASSESSMENT_DATE=esc(date_long),
        TOOLS_ROWS=render_tools_rows(validated, runs),
        FINDINGS_HTML=findings_html,
    )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = (out_dir / f"report_{sanitize_filename(target)}_"
                f"{report_date.strftime('%Y%m%d')}.html")
    out_path.write_text(html_out, encoding="utf-8")

    # Re-validation queue, written alongside the report. The pipeline
    # runner must not close a run while this queue is non-empty without
    # a human approval prompt listing the queue.
    # Per-target queue (2026-11-28 fix): the old single
    # revalidation_queue.json was overwritten by every report, wiping
    # other targets' unvalidated candidates. One file per target now.
    queue_path = (out_dir /
                  f"revalidation_queue_{sanitize_filename(target)}.json")
    queue_data = build_revalidation_queue(unvalidated, target, out_path)
    queue_path.write_text(json.dumps(queue_data, indent=2),
                          encoding="utf-8")
    summary = {
        "status": "ok", "report_path": str(out_path),
        "revalidation_queue": str(queue_path),
        "target": target, "report_date": date_iso,
        "validated": total, "unvalidated": len(unvalidated),
        "false_positive_human_reviewed": len(false_positives),
        "counts": {"critical": crit, "high": high, "medium": med,
                   "low": low, "info": info},
        "risk_rating": risk, "remediation_days": round(remediation, 1),
    }
    print(f"REPORT_JSON:{json.dumps(summary)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
