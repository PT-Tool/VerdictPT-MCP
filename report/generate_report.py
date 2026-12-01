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


# ------------------------------------------------- honest coverage (Phase 5)
# Mirrors fixloop_reporting.coverage_report / coverage_note /
# coverage_html (the generator is a standalone script -- it cannot
# import the MCP module, so the logic lives here too; keep the two
# in sync). A stage that never ran must say NEVER EVALUATED, never
# imply a clean result.
COVERAGE_STAGE_NAMES = {
    "A": "Recon (RedAmon)", "B": "Vuln discovery (Deep Eye)",
    "C": "Generalist sweep (PentAGI / console-driven)",
    "D": "White-box (Shannon)",
    "E": "Validation (Strix / console-driven)",
    "F": "Triage / dedupe", "G": "Reporting / fix draft",
}
COVERAGE_STAGES = ["A", "B", "C", "D", "E", "F", "G"]
ABNORMAL_RUN_STATES = ("stalled", "failed", "complete-at-budget",
                       "complete-partial", "stopped", "degraded",
                       "paused", "waiting-for-input")


# P5/H2 (2026-11-29): the shared degraded recorder lives in the MCP tree.
# The generator is also run standalone, so a missing tree is tolerated.
_MCP_DIR = Path(__file__).resolve().parent.parent / "unified-mcp"
if _MCP_DIR.is_dir() and str(_MCP_DIR) not in sys.path:
    sys.path.insert(0, str(_MCP_DIR))
try:
    import degraded as _degraded
except Exception:  # standalone copy without the MCP tree
    _degraded = None
# WS-FIX (2026-11-29): the coverage rules, the count check and the Phase 5
# sections live in fixloop_reporting -- one source of truth. A standalone
# copy without the MCP tree falls back to the local copies below.
try:
    import fixloop_reporting as _fx
except Exception:
    _fx = None
# Reference-style report sections (cover extras, architecture, risk matrix,
# register, attack paths, controls, CVE review, roadmap, conclusion,
# appendices, screenshots). Same directory; ensure it is importable even
# when this file is loaded via importlib (not just run as a script).
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
try:
    import report_sections as RS
except Exception:
    RS = None


def _read_json_file(path, default):
    """Unreadable input loads as `default`, and the failure is recorded in
    runs/degraded.json (H2) -- never silently treated as empty."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        if _degraded is not None:
            _degraded.note("generate_report", exc,
                           detail=Path(path).name)
        return default


def banner_html(state):
    """Top-of-findings banner for a run that is not complete (H9/P3). Empty
    for a complete run. A partial or incomplete report must say so before any
    count is read."""
    if state == "complete":
        return ""
    text = {
        "partial": ("a stage ended abnormally or is not confirmed complete; "
                    "counts may be missing or provisional"),
        "incomplete": ("a stage never ran; a zero-finding count here means "
                       "'never evaluated', not 'found nothing'"),
        "unknown": ("stage state was not supplied, so run completion could "
                    "not be established"),
    }.get(state, "run state could not be established")
    return ("    <p class=\"run-state\"><strong>RUN NOT COMPLETE (%s).</strong> "
            "%s. See Section 2.4 Coverage.</p>\n" % (esc(state), esc(text)))


def coverage_report(stage_state):
    if _fx is not None:
        return _fx.coverage_report(stage_state)
    """Honest coverage from a stage-state dict: which stages actually ran
    (evaluated), which never ran, which were explicitly not applicable, which
    ended abnormally, and which the gate marked done without a confirmed
    complete run. Pure function of the state dict (unit-testable)."""
    stages = (stage_state or {}).get("stages", {}) or {}
    out = {"target": (stage_state or {}).get("target", ""),
           "stages": {}, "never_evaluated": [], "not_applicable": [],
           "abnormal": [], "incomplete": [], "coverage_complete": True}
    for s in COVERAGE_STAGES:
        entry = stages.get(s) or {}
        status = entry.get("status", "pending")
        run = entry.get("run_status")
        if run is None:
            run = ("complete" if status == "done"
                   else "not-established")
        # P3 (2026-11-29): only a FULL completion counts as evaluated. A stage
        # that ended at budget / partway is PARTIAL, never "Evaluated".
        evaluated = status == "done" and run == "complete"
        abnormal = run in ABNORMAL_RUN_STATES
        na = status == "na"
        out["stages"][s] = {
            "name": COVERAGE_STAGE_NAMES.get(s, s), "status": status,
            "run_status": run, "evaluated": evaluated,
            "never_evaluated": status not in ("done", "na"),
            "not_applicable": na,
            "reason": entry.get("reason") or "",
            "abnormal": abnormal}
        # A stage that is not done/na (pending, failed, running...) never
        # ran to a finish: it is never evaluated, whatever its run says.
        if status not in ("done", "na"):
            out["never_evaluated"].append(s)
        if na:
            out["not_applicable"].append(s)
        if abnormal:
            out["abnormal"].append("%s (%s)" % (s, run))
        # Gate says done, run is neither complete nor a known abnormal end
        # (e.g. still running or unknown): not confirmed complete.
        if status == "done" and not evaluated and not abnormal:
            out["incomplete"].append(s)
        # H12/P3: coverage is complete ONLY when every stage is evaluated or
        # explicitly not applicable. Anything else is not a clean result.
        if not (evaluated or na):
            out["coverage_complete"] = False
    return out


def run_state(stage_state, findings=None) -> str:
    if _fx is not None:
        return _fx.run_state(stage_state, findings)
    """The run's terminal state as ONE word, computed BEFORE any report is
    written (H9). 'unknown' = no stage state supplied; 'partial' = a stage
    ended abnormally or is not confirmed complete; 'incomplete' = a stage
    never ran; 'complete' = every stage evaluated or not applicable."""
    if stage_state is None:
        return "unknown"
    cov = coverage_report(stage_state)
    if cov["abnormal"] or cov["incomplete"]:
        return "partial"
    if cov["never_evaluated"]:
        return "incomplete"
    return "complete"


def coverage_note(stage_state):
    if _fx is not None:
        return _fx.coverage_note(stage_state)
    """One-line honesty note for the report's empty sections."""
    cov = coverage_report(stage_state)
    if cov["coverage_complete"] and not cov["abnormal"]:
        if cov["not_applicable"]:
            return ("All stages evaluated except %s (explicitly not "
                    "applicable) -- a zero-finding result here means "
                    "'found nothing'."
                    % ", ".join(cov["not_applicable"]))
        return ("All stages A-G evaluated -- a zero-finding result "
                "here means 'found nothing'.")
    bits = []
    if cov["never_evaluated"]:
        bits.append("stage(s) %s never ran"
                    % ", ".join(cov["never_evaluated"]))
    if cov["incomplete"]:
        bits.append("stage(s) %s not confirmed complete (gate done, run "
                    "not finished)" % ", ".join(cov["incomplete"]))
    if cov["abnormal"]:
        bits.append("stage(s) %s ended abnormally"
                    % ", ".join(cov["abnormal"]))
    return ("NOT a clean result: %s -- a zero-finding count here "
            "means 'never evaluated', not 'found nothing'."
            % "; ".join(bits))


def coverage_html(stage_state):
    """Section 2.4 Coverage HTML (after 2.3 Tools Used). When stage_state is
    None the coverage was not supplied to this run -- the section says so
    honestly instead of inventing a clean result."""
    if stage_state is None:
        return """
    <h3>2.4 Coverage — Evaluated vs Never Evaluated</h3>
    <p>
        <strong>Coverage data was not supplied to this report run</strong>
        (generate with --stage-state for the coverage section), so
        stage evaluation status could not be established. Do not read
        a zero-finding count in this report as a clean result.
    </p>"""
    cov = coverage_report(stage_state)
    rows = []
    for s in COVERAGE_STAGES:
        e = cov["stages"][s]
        if e["evaluated"]:
            state = "Evaluated"
        elif e["not_applicable"]:
            state = "Not applicable" + (
                " (%s)" % esc(e["reason"]) if e["reason"] else "")
        elif e["abnormal"]:
            state = "PARTIAL -- did not complete"
        elif s in cov["incomplete"]:
            state = "NOT CONFIRMED COMPLETE"
        else:
            state = "NEVER EVALUATED"
        if e["abnormal"] or s in cov["incomplete"]:
            state += " -- run state: %s" % esc(e["run_status"])
        rows.append(
            "            <tr><th>%s — %s</th><td>%s</td></tr>"
            % (esc(s), esc(e["name"]), state))
    return """
    <h3>2.4 Coverage — Evaluated vs Never Evaluated</h3>
    <p>
        A report with zero findings is only a clean result when every
        stage actually ran. A stage that never ran is listed as
        <strong>NEVER EVALUATED</strong> below — it means “never
        evaluated”, not “found nothing”. Do not read a zero-finding
        count as a clean bill of health unless all stages show
        Evaluated.
    </p>
    <table class="std-table">
        <tbody>
%s
        </tbody>
    </table>
    <p><strong>Coverage:</strong> %s</p>""" % (
        "\n".join(rows), esc(coverage_note(stage_state)))


def validation_record_for(finding, records):
    """The Phase 4 validation record for a finding (keyed by the
    same vuln key as the validation registry: stored vuln_id, else
    the deterministic pt-vuln-id). None when no record exists."""
    if not isinstance(records, dict):
        return None
    key = str(finding.get("vuln_id") or "").strip().lower()
    if not key:
        param = finding.get("parameter") or ""
        if param == "N/A":
            param = ""
        key = vuln_id(finding.get("target", ""),
                      finding.get("finding", ""), param)
    return records.get(key)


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


_SHELL_TOOLS = ("curl", "openssl", "nuclei", "dig", "bash", "sqlmap",
                "dalfox", "nmap", "python3", "wget", "nc", "ffuf", "nikto")
_PROBE_LINE = re.compile(r"^deterministic_probe\s+(GET|HEAD|POST)\s+(\S+)")


def _host_base(target):
    """scheme://host[:port] of a recorded target (no path)."""
    p = urlparse(str(target or ""))
    return "%s://%s" % (p.scheme or "https", p.netloc) if p.netloc else ""


def _runnable_line(command, target):
    """2026-11-30 fix (generic): turn one recorded command into a runnable
    shell line, or into an explicit comment. Recorded probes are tool-call
    text ("deterministic_probe GET /path ..."); a GET with a plain path is
    rewritten as a curl request against $HOST. Shell tools are kept as they
    are. Anything else (a 'not run' test, a raw-socket step, a body that was
    not recorded) is NOT invented into a command: it is kept as a comment
    that says a human must perform it."""
    s = str(command).strip()
    if not s:
        return ""
    if "(not run)" in s or s.lower().startswith("blocked"):
        return "# NOT RUN (manual test, not executed by the pipeline): " + s
    m = _PROBE_LINE.match(s)
    if m:
        method, path = m.group(1), m.group(2)
        if method != "GET" or not path.startswith("/"):
            return ("# NOT RUNNABLE AS RECORDED (body or headers not captured): "
                    + s)
        return ("curl -sk -o /dev/null -w '%{http_code} %{redirect_url}\\n' "
                '"$HOST"' + shlex.quote(path))
    if s.split()[0] in _SHELL_TOOLS:
        return s
    return ("# NOT A SHELL COMMAND (recorded tool-call text; translate by hand): "
            + s)


def build_commands_bash_poc(finding, vuln, commands, output):
    """Bash script from the recorded poc.commands. Each recorded command is
    turned into a runnable line where it can be (see _runnable_line); the rest
    is kept as an explicit comment, never as a fake command."""
    base = _host_base(finding.get("target"))
    lines = [
        "#!/bin/bash",
        f"# Pentest Pipeline Recorded PoC - {finding['finding']}",
        f"# Target: {finding['target']}",
        "# Lines marked NOT RUN, NOT RUNNABLE or NOT A SHELL COMMAND are",
        "# descriptions of what was recorded. A human must perform them.",
        f'HOST="${{HOST:-{base}}}"',
        "",
    ]
    lines += [_runnable_line(c, finding.get("target")) for c in commands]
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
    # Tier 0 (2026-11-29): reproduction steps the console RECORDED on an
    # unvalidated candidate (record_reproduction). Shown only in Section 4.0,
    # always labelled as not confirmed; the disposition is shown verbatim.
    rep = finding.get("reproduction") or {}
    if rep.get("commands") and unvalidated:
        _disp = esc(str(rep.get("disposition", "recorded")))
        _rep_intro = (
            '<p style="margin: 0 0 15px 0; color: #15803D; font-size: 0.95rem;">'
            'Reproduction recorded by the console (disposition: <b>%s</b>). '
            'The commands are exact; the output is what was observed when they '
            'were run. This is NOT a confirmed vulnerability.</p>' % _disp)
        return _poc_box_shell(
            finding, vuln,
            build_commands_bash_poc(finding, vuln, rep["commands"],
                                    rep.get("output", "")),
            build_commands_python_poc(finding, vuln, rep["commands"],
                                      rep.get("output", "")),
            unvalidated, intro=_rep_intro)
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
    rep = finding.get("reproduction") or {}
    disp = str(rep.get("disposition") or "").strip()
    if error:
        why = f"Why not validated: {error}"
    elif attempts:
        why = "Why not validated: no error recorded for the failed attempt(s)."
    elif disp:
        # 2026-11-30 fix: a console reproduction was recorded, so the candidate
        # was examined even though no validation attempt (PoC run) was made.
        # Say both, so a reviewer does not read it as "never looked at".
        why = ("Why not validated: a console reproduction was recorded "
               f"(disposition: {disp}), but no validation attempt (PoC) was "
               "run for it.")
    else:
        why = "Why not validated: no validation attempt recorded yet."
    return f"{status} — {attempts} validation attempt(s); {why}"


def _validation_row(record):
    """One extra table row from the Phase 4 validation registry:
    validation status + confidence + prove evidence level +
    deterministic result. Empty when no record exists -- nothing
    is invented."""
    if not isinstance(record, dict) or not record:
        return ""
    status = record.get("validation_status", "not validated yet")
    conf = record.get("confidence", "not-established")
    prove = record.get("prove") or {}
    level = prove.get("evidence_level", "") \
        if isinstance(prove, dict) else ""
    det = record.get("deterministic") or {}
    det_result = det.get("result", "") if isinstance(det, dict) else ""
    detail = "%s — confidence %s" % (status, conf)
    if level:
        detail += " — prove evidence: %s" % level
    if det_result:
        detail += " — deterministic: %s" % det_result
    return """
            <tr>
                <th>Validation (Phase 4)</th>
                <td>%s</td>
            </tr>""" % esc(detail)


def revalidation_record_for(finding, records):
    """The Phase 5 revalidation record for a finding -- keyed exactly
    like the validation registry (stored vuln_id, else the
    deterministic pt-vuln-id). None when no record exists."""
    return validation_record_for(finding, records)


def _revalidation_row(record):
    """One extra table row from the Phase 5 revalidation registry:
    the finding's LATEST revalidation outcome (Active / Resolved /
    inconclusive), whether it is closed, and the latest attempt.
    Empty when no record exists -- nothing is invented. A Resolved
    finding is shown as fixed on re-test, NOT as a live validated
    finding: the reader of the report alone must not think a fixed
    vulnerability is still exploitable."""
    if not isinstance(record, dict) or not record:
        return ""
    status = str(record.get("status", "inconclusive") or "inconclusive")
    latest = record.get("latest") or {}
    attempt = latest.get("attempt", len(record.get("history", []) or []))
    reason = str(latest.get("reason", "") or "").strip()
    closed = bool(record.get("closed"))
    label = {"active": "Active — still reproduces on re-test",
             "resolved": "Resolved — could NOT be reproduced on re-test",
             "inconclusive": "Inconclusive — the re-test could not decide",
             }.get(status.lower(), status)
    detail = "Revalidation: %s (attempt %s" % (label, attempt)
    if latest.get("ts"):
        detail += ", %s" % latest["ts"]
    detail += ")"
    if closed:
        detail += " — CLOSED (%s)" % (
            record.get("closed_reason") or "closed after a conclusive "
            "Resolved revalidation")
    if reason:
        detail += " — %s" % reason
    if _fx is not None:
        _fs = _fx.fix_declared_status(record)
        detail += " — Fix status: %s (%s)" % (_fs["label"], _fs["why"])
    return """
            <tr>
                <th>Revalidation (Phase 5)</th>
                <td>%s</td>
            </tr>""" % esc(detail)


def render_finding(finding, index, section="3", validation_record=None,
                   revalidation_record=None, ctx=None):
    """One reference-style finding card.

    section "3": validated finding — header FINDING 3.1.N.
    section "4": unvalidated candidate — header
      FINDING 4.1.N — UNVALIDATED — NOT CONFIRMED, with the claimed
      severity and an explicit why-not-validated block.

    The card carries the reference layout: severity/CVSS/confidence/status
    badges, a field table, description, screenshot figures, raw request and
    response, numbered reproduction, an executable PoC, impact, detection,
    remediation, retest and references.
    """
    if RS is None:
        raise RuntimeError("report_sections.py is required to generate reports")
    ctx = ctx or {}
    target = finding.get("target", "")
    title = finding.get("finding", "Finding")
    sev = norm_severity(finding)
    parameter = finding.get("parameter") or "N/A"
    vuln = vuln_id(target, title, parameter if parameter != "N/A" else "")
    cvss = RS.cvss_text(finding)
    cwe = RS.cwe_text(finding)
    cve = RS.cve_text(finding)
    endpoint = RS.endpoint_text(finding, target)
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
                </tr>{_validation_row(validation_record)}{_revalidation_row(revalidation_record)}"""
    else:
        header = f"FINDING 3.1.{index}"
        severity_label = sev.capitalize()
        # Phase 5: validated findings show their Phase 4 validation
        # data (status / confidence / prove evidence) when the
        # registry was supplied -- the report carries the
        # validation story, not just the verdict. A6: plus the
        # latest revalidation outcome, so a Resolved finding is
        # not presented as still live.
        validation_row = (_validation_row(validation_record)
                          + _revalidation_row(revalidation_record))
    validated = section != "4"
    fid = (ctx.get("find_id_by_vuln") or {}).get(vuln, "")
    fid_html = (f'<div class="finding-fid">{esc(fid)}</div>' if fid else "")
    confidence = RS.confidence_text(finding, validated)
    status_label = RS.status_text(validated)
    figures = RS.figures_for_finding(finding, ctx) if ctx else ""
    sev_class = SEV_CLASS[sev]
    return f"""
    <div class="finding-card" id="{esc(vuln)}">
        <div class="finding-head">
            <div class="finding-num">{header}</div>
            {fid_html}
        </div>
        <div class="finding-body">
            <h3 class="finding-title">{title_line}</h3>
            <div class="badges">
                <span class="badge {sev_class}">{esc(severity_label)}</span>
                <span class="badge">CVSS {esc(cvss)}</span>
                <span class="badge">Confidence {esc(confidence)}</span>
                <span class="badge">{esc(status_label)}</span>
            </div>
            <table class="field-table">
                <tr><th>Vulnerability ID</th><td>{esc(vuln)}</td></tr>
                <tr><th>Affected asset</th><td>{esc(endpoint)}</td></tr>
                <tr><th>Endpoint</th><td>{esc(endpoint)}</td></tr>
                <tr><th>Affected Port</th><td>{esc(port_of(finding, target))}</td></tr>
                <tr><th>Parameter</th><td>{esc(parameter)}</td></tr>
                <tr><th>Prerequisite</th><td>{esc(RS.prereq_for(finding))}</td></tr>
                <tr><th>Payload</th><td class="mono" style="word-break:break-all;">{esc(finding.get("payload") or "Not recorded")}</td></tr>
                <tr><th>CWE ID</th><td>{esc(cwe)}</td></tr>
                <tr><th>CVSS Base Score</th><td>{esc(cvss)}</td></tr>
                <tr><th>Resources Affected</th><td>{esc(finding.get("resources_affected") or "N/A")}</td></tr>
                <tr><th>Severity</th><td class="{sev_class}">{esc(severity_label)}</td></tr>
                <tr><th>Confidence</th><td>{esc(confidence)}</td></tr>{validation_row}
            </table>

            <h4>Description</h4>
            <p>{esc(impact)}</p>

            {figures}

            <h4>Evidence</h4>
            {render_raw_evidence(finding)}
            {render_evidence_steps(finding)}

            <h4>Reproduction &amp; proof of concept</h4>
            {poc_box}

            <h4>Impact</h4>
            <p>{esc(impact)}</p>

            <h4>Detection</h4>
            <p>{esc(RS.detection_for(finding))}</p>

            <h4>Remediation</h4>
            <p>{esc(recommendations)}</p>

            <h4>Retest</h4>
            <p>{esc(RS.retest_for(finding))}</p>

            <h4>References</h4>
            <p>{esc(RS.refs_for(finding))}</p>
        </div>
    </div>
"""


def render_unvalidated_section(unvalidated, false_positive_count,
                               coverage_state=None,
                               validation_records=None,
                               revalidation_records=None,
                               unrecognised=None, ctx=None):
    """Section 4.0 — full finding containers for every candidate that
    was NOT validated. Never deleted, never silently dropped. A finding
    is never marked false-positive on one failed validation attempt: one
    failed PoC is inconclusive, not false. Only a human, after manual
    review, can mark it false-positive (see --mark-false-positive).
    The empty message is coverage-aware (Phase 5): 'no unvalidated
    candidates' is only a clean statement when every stage actually
    ran -- otherwise it says the stages never ran."""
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
    if not unvalidated and not unrecognised:
        if coverage_state is None:
            note = ("Coverage data was not supplied to this report "
                    "run, so stage evaluation status could not be "
                    "established -- do not read this as a clean "
                    "result.")
            return intro + """
    <p><strong>No unvalidated candidates.</strong> %s</p>""" % esc(note)
        cov = coverage_report(coverage_state)
        if cov["coverage_complete"] and not cov["abnormal"]:
            return intro + """
    <p><strong>No unvalidated candidates.</strong> Every candidate reported in this run
    was either validated (Section 3) or reviewed by a human. %s</p>""" % esc(
                coverage_note(coverage_state))
        return intro + """
    <p><strong>No unvalidated candidates recorded.</strong> %s</p>""" % esc(
            coverage_note(coverage_state))
    if false_positive_count:
        intro += f"""
    <p>Human-reviewed false positives excluded from this section: {false_positive_count}
    (decisions logged in approvals.log with reviewer, date, and reason).</p>"""
    bodies = "\n".join(
        render_finding(f, i + 1, section="4",
                       validation_record=validation_record_for(
                           f, validation_records),
                       revalidation_record=revalidation_record_for(
                           f, revalidation_records or {}), ctx=ctx)
        for i, f in enumerate(sorted(
            unvalidated,
            key=lambda x: (SEVERITY_ORDER.index(norm_severity(x)),
                           str(x.get("finding", ""))))))
    # BUG-R1 (2026-11-29): a finding whose poc_status the report does not know
    # is shown in full under its own label, never silently dropped.
    odd_html = ""
    if unrecognised:
        odd_html = (
            "\n    <p><strong>Unrecognised status &mdash; %d finding(s).</strong> "
            "These findings carry a poc_status this report does not recognise. "
            "They are shown in full here, never dropped. Triage them and set a "
            "known status." % len(unrecognised)) + "\n".join(
            render_finding(f, i + 1, section="4",
                           validation_record=validation_record_for(
                               f, validation_records),
                           revalidation_record=revalidation_record_for(
                               f, revalidation_records or {}), ctx=ctx)
            for i, f in enumerate(unrecognised))
    return intro + "\n" + bodies + odd_html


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


def tools_used_info(validated, runs):
    """Tools actually used, as {name, purpose} for the appendices."""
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
    return [{"name": TOOL_INFO[t][0], "purpose": TOOL_INFO[t][1]} for t in used]


def sanitize_filename(target):
    name = re.sub(r"^https?://", "", target or "target")
    name = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_")
    return name or "target"


def target_host(target):
    """Host part of a target, for matching findings recorded as a bare
    IP ("203.0.113.30") or a URL ("http://203.0.113.10")."""
    t = re.sub(r"^https?://", "", str(target or "")).strip().lower()
    return t.split("/")[0].split(":")[0]


def matches_target(finding_target, target):
    """True when a finding belongs to the report's target (host match;
    an empty report target matches everything, preserving the old
    unfiltered behaviour)."""
    if not target:
        return True
    return target_host(finding_target) == target_host(target)


def _read_scope_items(pipeline_dir):
    """Scope items from scope.txt (comments and blank lines skipped)."""
    try:
        text = (Path(pipeline_dir) / "scope.txt").read_text(encoding="utf-8")
    except Exception as exc:
        if _degraded is not None:
            _degraded.note("generate_report", exc, detail="scope.txt")
        return []
    return [ln.strip() for ln in text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def _table(headers, rows):
    head = "".join("<th>%s</th>" % esc(h) for h in headers)
    body = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % c for c in r)
                   for r in rows) or (
        '<tr><td colspan="%d">none</td></tr>' % len(headers))
    return ("<table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>"
            % (head, body))


def fix_sections_html(args, stage_state, findings, runs, target,
                      reval_records):
    """WS-FIX Phase 5 sections: count reconciliation (R15), per-scope-item
    coverage (#25), the fix queue with the 'why' line, replication (R16) and
    the declared-fixed status (#21), the shareable audit trail, and leftovers
    (R17). Each block says what was NOT supplied instead of inventing a result."""
    if _fx is None:
        return ('<div class="section-header">Phase 5 sections</div>'
                '<p><strong>Not rendered:</strong> the fix-loop module could '
                'not be loaded, so count reconciliation, the fix queue, the '
                'audit trail and leftovers are unavailable for this report.</p>\n')
    pdir = Path(args.pipeline_dir)
    reval_records = reval_records or {}
    parts = []

    # R15: findings-in-triage == findings-emitted.
    parts.append('<div class="section-header">2.5 Count reconciliation</div>')
    if stage_state is None:
        parts.append("<p>Stage state was not supplied, so count reconciliation "
                     "was not performed.</p>")
    else:
        cnt = _fx.count_check(stage_state, findings)
        if cnt["reconciled"]:
            parts.append("<p>Counts reconcile: %d emitted = %d triaged. "
                         "Statuses: %s.</p>" % (
                             cnt["emitted"], cnt["triaged"],
                             esc(", ".join("%s %d" % (k, v) for k, v in
                                           cnt["by_status"].items() if v)
                                 or "none")))
        else:
            parts.append("<p><strong>COUNTS DO NOT RECONCILE:</strong> %s. "
                         "Findings may be missing from the counts above.</p>"
                         % esc("; ".join(cnt["reasons"])))

    # #25: per scope item, tested vs never evaluated.
    scope_items = _read_scope_items(pdir) or [target]
    na_stages = [s for s, e in ((stage_state or {}).get("stages", {}) or {}).items()
                 if isinstance(e, dict) and e.get("status") == "na"]
    parts.append('<div class="section-header">2.6 Scope-item coverage</div>')
    parts.append(_table(["Scope item", "Stages tested", "Stages not tested",
                         "Verdict"],
                        [[esc(r["scope_item"]),
                          esc(", ".join(r["tested_stages"]) or "none"),
                          esc(", ".join(r["not_tested_stages"]) or "none"),
                          esc(r["verdict"])]
                         for r in _fx.scope_coverage(
                             scope_items, runs, na_stages)]))

    # Fix queue with why, declared-fixed status and replication (R16).
    shields = _fx.load_shields(pdir).get("shields", [])
    queue = _fx.fix_queue(findings, reval_records, shields, target)
    by_key = {_fx._dv._vuln_key(f): f for f in findings
              if isinstance(f, dict)}
    stage_runs = {}
    for r in runs or []:
        if isinstance(r, dict):
            s = _stage_of_run_for_report(r)
            stage_runs[s] = stage_runs.get(s, 0) + 1
    qrows = []
    for e in queue:
        rec = reval_records.get(e["vuln_id"]) or {}
        fx_status = _fx.fix_declared_status(rec) if rec else {
            "label": "never revalidated", "why": "no revalidation attempt"}
        f = by_key.get(e["vuln_id"], {})
        rep = _fx.replication_label(
            f, stage_runs.get(str(f.get("stage", "")).upper(), 0))
        qrows.append([str(e["rank"]), esc(e["finding"]), esc(e["severity"]),
                      esc(fx_status["label"]),
                      "yes" if e["shielded"] else "no",
                      esc(rep["label"]), esc(e["why"])])
    parts.append('<div class="section-header">3.9 Fix queue (why '
                 'prioritised)</div>')
    parts.append("<p>Validated findings only. A shield is not a fix; "
                 "&#8220;fixed&#8221; requires a Resolved revalidation, a "
                 "closed record and a passing benign regression check.</p>")
    parts.append(_table(["Rank", "Finding", "Severity", "Fix status", "Shielded",
                         "Replication", "Why prioritised"], qrows))

    # Shareable audit trail (WS-CONTEXT writes it; this only verifies it).
    audit_path = (Path(args.audit_trail) if args.audit_trail
                  else pdir / "runs" / "session-record.jsonl")
    aud = _fx.verify_audit_chain(audit_path)
    parts.append('<div class="section-header">4.1 Audit trail</div>')
    parts.append("<p>State: <strong>%s</strong> -- %s. Entries: %d.%s</p>" % (
        esc(aud["state"]), esc(aud["reason"]), aud["length"],
        (" Head: <code>%s</code>." % esc(aud["head"][:16] + "...")
         if aud.get("head") else "")))

    # R17: leftovers are listed, never silently left behind.
    lo = _fx.leftovers_summary(pdir)
    parts.append('<div class="section-header">4.2 Leftovers</div>')
    if lo["count"]:
        parts.append("<p><strong>%d leftover item(s).</strong> %s</p>" % (
            lo["count"], esc(lo["warning"])))
        parts.append(_table(["Path", "Kind", "Bytes"],
                            [[esc(i.get("path", "")), esc(i.get("kind", "")),
                              esc(str(i.get("size_bytes", "")))]
                             for i in lo["items"]]))
    else:
        parts.append("<p>No leftover temp files were found.</p>")

    # #23: usage tied to outcomes (measured counts only).
    uo = _fx.usage_outcomes(pdir, target)
    parts.append('<div class="section-header">4.3 Usage and outcomes</div>')
    parts.append("<p>Findings: %d; validated: %d; requests measured: %s; "
                 "requests per validated finding: %s. Zero spend by design "
                 "-- no money amount is reported.</p>" % (
                     uo["findings"], uo["validated"],
                     esc(str(uo["requests_used"] or "not recorded")),
                     esc(str(uo["requests_per_validated"]))))
    return "\n".join(parts) + "\n"


def _stage_of_run_for_report(r):
    s = str(r.get("serving_stage") or r.get("stage", "") or "").upper()
    return "C" if s == "HEX" else s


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
    # Phase 5 (2026-11-29): honest coverage. --stage-state feeds
    # §2.4 Coverage (evaluated vs never evaluated); --validation-
    # registry feeds the per-finding Phase 4 validation rows. Both
    # are optional: without them the report says coverage /
    # validation data was not supplied, never a clean result.
    parser.add_argument("--stage-state", default="",
                        help="path to stages_state.json (for §2.4 "
                             "Coverage)")
    parser.add_argument("--validation-registry", default="",
                        help="path to registries/validation-<slug>.json "
                             "(for per-finding validation rows)")
    # A6 (2026-11-29 dry-run fix): the revalidation registry feeds
    # the per-finding Revalidation row (Active / Resolved /
    # inconclusive / closed). findings.json is intentionally
    # untouched by revalidation, so without this the report would
    # present a fixed vulnerability as still live.
    parser.add_argument("--revalidation-registry", default="",
                        help="path to registries/revalidation-<slug>.json "
                             "(for per-finding revalidation rows)")
    parser.add_argument("--require-terminal", action="store_true",
                        help="refuse (exit 3, write NOTHING) unless every "
                             "stage in --stage-state is terminal and "
                             "complete (H9: the terminal check runs before "
                             "the report is written)")
    parser.add_argument("--pipeline-dir", default=str(PIPELINE_DIR),
                        help="verdict directory: scope.txt, runs/, registries/")
    parser.add_argument("--audit-trail", default="",
                        help="session audit trail (JSONL hash chain written by WS-CONTEXT); default runs/session-record.jsonl")
    # Reference-style report extras (2026-12-01). Screenshots are opt-in so
    # offline tests never touch the network; the MCP passes --screenshots for
    # live reports.
    parser.add_argument("--screenshots", action="store_true",
                        help="capture a headless-Chrome screenshot of the target "
                             "and each validated finding URL, embedded in the report")
    parser.add_argument("--screenshot-timeout", type=int, default=45,
                        help="per-screenshot timeout in seconds (default 45)")
    parser.add_argument("--client", default="",
                        help="client / assessment owner shown on the cover")
    parser.add_argument("--report-version", default="1.0",
                        help="report version shown on the cover (default 1.0)")
    parser.add_argument("--classification", default="OFFICIAL — CONFIDENTIAL",
                        help="classification shown on the cover")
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
    # BUG-R1: every finding must land in a section. Anything with a status
    # outside the known set goes to Section 4.0 under 'unrecognised status'.
    _known = {VALIDATED_STATUS, FALSE_POSITIVE_STATUS} | PENDING_STATUSES
    unrecognised = [f for f in findings if status_of(f) not in _known]
    _accounted = (len(validated) + len(unvalidated) + len(false_positives)
                  + len(unrecognised))
    if _accounted != len(findings):
        print("REPORT_JSON:" + json.dumps({
            "status": "refused",
            "reason": ("finding count does not reconcile with the report "
                       "sections (%d placed of %d) -- no report written"
                       % (_accounted, len(findings)))}))
        return 4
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

    # Phase 5 inputs: stage state (None = not supplied at all) and
    # the validation registry records ({} = none supplied / empty).
    # A missing/unreadable stage-state file loads as {} -- every
    # stage then reads pending (never evaluated), which is the honest
    # answer for an unknown state.
    stage_state = (_read_json_file(args.stage_state, {})
                   if args.stage_state else None)
    # H9 (2026-11-29): the terminal state is decided HERE, before any file is
    # written. --require-terminal refuses (exit 3) with nothing written.
    state = run_state(stage_state, findings if stage_state is not None else None)
    if args.require_terminal and state != "complete":
        print("REPORT_JSON:" + json.dumps({
            "status": "refused", "run_state": state,
            "target": args.target or data.get("target") or "N/A",
            "reason": ("run is not terminal-complete (%s); no report "
                       "written" % state)}))
        return 3
    validation_records = {}
    if args.validation_registry:
        _reg = _read_json_file(args.validation_registry, {})
        if isinstance(_reg, dict):
            validation_records = _reg.get("records", {}) or {}
    # A6: the revalidation registry (records keyed by vuln id, same
    # key as the validation registry). Missing/unreadable = no
    # revalidation data -- the report says nothing about it, never
    # invents an outcome.
    revalidation_records = {}
    if args.revalidation_registry:
        _rreg = _read_json_file(args.revalidation_registry, {})
        if isinstance(_rreg, dict):
            revalidation_records = _rreg.get("records", {}) or {}

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Stable display ids (FIND-001 …) shared by the finding cards, the
    # register, the roadmap and the attack paths.
    find_id_by_vuln = {}
    for _i, _f in enumerate(validated):
        _param = _f.get("parameter") or ""
        if _param == "N/A":
            _param = ""
        find_id_by_vuln[vuln_id(_f.get("target", ""), _f.get("finding", ""),
                                _param)] = "FIND-%03d" % (_i + 1)

    ctx = {
        "target": target,
        "date_long": date_long,
        "date_iso": date_iso,
        "report_version": args.report_version,
        "client": args.client,
        "classification": args.classification,
        "validated": validated,
        "unvalidated": unvalidated,
        "counts": {"critical": crit, "high": high, "medium": med,
                   "low": low, "info": info,
                   "unknown": counts.get("unknown", 0)},
        "total": total,
        "risk": risk,
        "stage_state": stage_state,
        "runs": runs,
        "coverage": (coverage_report(stage_state)
                     if stage_state is not None else {}),
        "tools_used": tools_used_info(validated, runs),
        "find_id_by_vuln": find_id_by_vuln,
        "out_dir": str(out_dir),
        "pipeline_dir": args.pipeline_dir,
        "figure_no": 0,
        "figures": [],
        "screenshots": {},
    }
    if args.screenshots and RS is not None:
        _urls = [target] + [RS.endpoint_text(f, target) for f in validated]
        ctx["screenshots"] = RS.capture_screenshots(
            _urls, out_dir / "assets" / sanitize_filename(target),
            timeout=args.screenshot_timeout)

    # Figures 1–2 are the architecture and the risk matrix; finding
    # screenshots continue the sequence.
    architecture_html = RS.architecture(ctx) if RS else ""
    risk_overview_html = RS.risk_overview(ctx) if RS else ""

    findings_html = "\n".join(
        render_finding(f, i + 1,
                       validation_record=validation_record_for(
                           f, validation_records),
                       revalidation_record=revalidation_record_for(
                           f, revalidation_records), ctx=ctx)
        for i, f in enumerate(validated))
    if not validated:
        # Phase 5: "no validated findings" must say whether the
        # stages actually ran -- "found nothing" only when every
        # stage was evaluated; otherwise "never evaluated".
        if stage_state is None:
            empty_note = ("Coverage data was not supplied to this "
                          "report run, so stage evaluation status "
                          "could not be established.")
        else:
            empty_note = coverage_note(stage_state)
        findings_html = (
            "    <p><strong>No validated findings.</strong> No finding in "
            "this run was proven with a working proof-of-concept, so "
            "Section 3 contains no confirmed vulnerabilities. %s See "
            "Section 4.0 for unvalidated candidates.</p>"
            % esc(empty_note))

    # H9/P3: a non-complete run carries a banner in Section 3 before any count.
    findings_html = banner_html(state) + findings_html
    unvalidated_section = render_unvalidated_section(
        unvalidated, len(false_positives), stage_state,
        validation_records, revalidation_records,
        unrecognised=unrecognised, ctx=ctx)

    doc_control_html = RS.doc_control(ctx) if RS else ""
    exec_extra_html = RS.exec_extra(ctx) if RS else ""
    attack_paths_html = RS.attack_paths(ctx) if RS else ""
    controls_html_new = RS.controls(ctx) if RS else ""
    cve_review_html = RS.cve_review(ctx) if RS else ""
    roadmap_html = RS.roadmap(ctx) if RS else ""
    conclusion_html = RS.conclusion(ctx) if RS else ""
    appendix_html = RS.appendices(ctx) if RS else ""
    contents_html = RS.contents(ctx) if RS else ""
    figures_html = RS.figures(ctx) if RS else ""
    meta = (RS.report_meta(ctx) if RS else {
        "COVER_CLASSIFICATION": esc(args.classification),
        "REPORT_VERSION": esc(args.report_version),
        "CLIENT_NAME": esc(args.client or "Verdict automated assessment")})

    template = Template(Path(args.template).read_text(encoding="utf-8"))
    html_out = template.substitute(
        PAGE_TITLE=esc(target_host(target) or target),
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
        COVERAGE_HTML=coverage_html(stage_state),
        FIX_SECTIONS_HTML=fix_sections_html(args, stage_state, findings,
                                            runs, target,
                                            revalidation_records),
        COVER_CLASSIFICATION=meta["COVER_CLASSIFICATION"],
        REPORT_VERSION=meta["REPORT_VERSION"],
        CLIENT_NAME=meta["CLIENT_NAME"],
        DOC_CONTROL_HTML=doc_control_html,
        CONTENTS_HTML=contents_html,
        FIGURES_HTML=figures_html,
        EXEC_EXTRA_HTML=exec_extra_html,
        ARCHITECTURE_HTML=architecture_html,
        RISK_OVERVIEW_HTML=risk_overview_html,
        ATTACK_PATHS_HTML=attack_paths_html,
        CONTROLS_HTML=controls_html_new,
        CVE_REVIEW_HTML=cve_review_html,
        ROADMAP_HTML=roadmap_html,
        CONCLUSION_HTML=conclusion_html,
        APPENDIX_HTML=appendix_html,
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
    # Phase 5: honest coverage in the summary -- a consumer of the
    # JSON must be able to tell "found nothing" from "never
    # evaluated" without parsing the HTML.
    if stage_state is None:
        coverage_summary = {"supplied": False,
                            "coverage_complete": False}
    else:
        _cov = coverage_report(stage_state)
        coverage_summary = dict(_cov)
        coverage_summary["supplied"] = True
    # A6: revalidation outcomes in the machine-readable summary,
    # so the MCP count check (and any consumer) can see the fix
    # loop's result without parsing the HTML.
    _reval_counts = {"active": 0, "resolved": 0, "inconclusive": 0,
                     "closed": 0, "records": len(revalidation_records)}
    for _rec in (revalidation_records or {}).values():
        if not isinstance(_rec, dict):
            continue
        _st = str(_rec.get("status", "") or "").lower()
        if _st in _reval_counts:
            _reval_counts[_st] += 1
        if _rec.get("closed"):
            _reval_counts["closed"] += 1
    summary = {
        "status": "ok", "report_path": str(out_path),
        "revalidation_queue": str(queue_path),
        "target": target, "report_date": date_iso,
        "validated": total, "unvalidated": len(unvalidated),
        "unrecognised": len(unrecognised),
        "false_positive_human_reviewed": len(false_positives),
        "revalidation": _reval_counts,
        "counts": {"critical": crit, "high": high, "medium": med,
                   "low": low, "info": info},
        "risk_rating": risk, "remediation_days": round(remediation, 1),
        "coverage": coverage_summary,
        "coverage_complete": coverage_summary.get(
            "coverage_complete", False),
        # H9/P3: the terminal state the report was written under. A consumer
        # must read this, not the generic "ok" status above.
        "run_state": state,
        "terminal": state == "complete",
    }
    print(f"REPORT_JSON:{json.dumps(summary)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
