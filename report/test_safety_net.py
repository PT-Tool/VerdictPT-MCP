#!/usr/bin/env python3
"""Safety-net test, run ON the VM in /tmp only.

Sample: 2 validated + 1 unvalidated (same shape as the original report
test). Verifies: Section 4.0, separate counts, revalidation_queue.json,
--mark-false-positive (human-only, logged), and the run_pipeline.py
queue gate (n keeps the run open, y closes it). Cleans up after itself.
The real findings.json is never written; its sha256 is checked before
and after.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HOME = Path.home()
PIPE = HOME / "tools" / "pipeline"
REPORT = PIPE / "report"
TESTDIR = Path("/tmp/safety-test")
FPHOME = Path("/tmp/fptest-home")
FAIL = []

SAMPLE = {
    "version": 1,
    "target": "https://example.com",
    "scope": ["example.com"],
    "findings": [
        {
            "stage": "E", "tool": "strix", "target": "https://example.com",
            "finding": "SQL Injection in /api/login",
            "severity": "critical", "cve": "", "cwe": "CWE-89",
            "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            "port": "443", "parameter": "username",
            "payload": "' OR 1=1 --", "category": "A03:2021-Injection",
            "resources_affected": "https://example.com/api/login",
            "impact": "Authentication bypass: the injected query returned all user rows.",
            "recommendations": "Use parameterised queries and least-privilege DB credentials.",
            "poc_status": "validated",
            "evidence": {
                "steps": [
                    {"description": "Send login request with injected username",
                     "command": "curl -sS -i -k -X POST https://example.com/api/login -H 'Content-Type: application/json' -d '{\"username\": \"'\"'\"' OR 1=1 --\"}'"},
                ],
                "request": {
                    "method": "POST", "url": "https://example.com/api/login",
                    "headers": {"Content-Type": "application/json",
                                "User-Agent": "deep-eye-test"},
                    "cookies": {"session": "TESTONLY123"},
                    "body": "{\"username\": \"' OR 1=1 --\", \"password\": \"x\"}",
                },
                "response": {
                    "status_line": "HTTP/1.1 200 OK",
                    "headers": {"Content-Type": "application/json"},
                    "body": "{\"users\": [{\"id\": 1, \"name\": \"admin\"}]}",
                },
            },
        },
        {
            "stage": "B", "tool": "deep-eye", "target": "https://example.com",
            "finding": "Exposed Backup Configuration File",
            "severity": "medium", "cve": "", "cwe": "CWE-200",
            "port": "443", "parameter": "N/A",
            "payload": "Automated Probe", "category": "A01:2021-Broken Access Control",
            "resources_affected": "https://example.com/config.php.bak",
            "impact": "A backup configuration file is publicly downloadable.",
            "recommendations": "Remove backup files from the web root.",
            "poc_status": "validated",
            "evidence": {
                "steps": [
                    {"description": "Request the backup file directly",
                     "command": "curl -sS -i -k https://example.com/config.php.bak"},
                ],
                "request": {
                    "method": "GET", "url": "https://example.com/config.php.bak",
                    "headers": {"User-Agent": "deep-eye-test"},
                    "cookies": {}, "body": "",
                },
                "response": {
                    "status_line": "HTTP/1.1 200 OK",
                    "headers": {"Content-Type": "text/plain"},
                    "body": "DB_PASSWORD=redacted-in-test",
                },
            },
        },
        {
            "stage": "B", "tool": "deep-eye", "target": "https://example.com",
            "finding": "Reflected XSS Candidate in /search",
            "severity": "high", "cve": "", "cwe": "CWE-79",
            "port": "443", "parameter": "q",
            "payload": "<script>alert(1)</script>", "category": "A03:2021-Injection",
            "resources_affected": "https://example.com/search?q=<script>alert(1)</script>",
            "impact": "Scanner reports the payload reflected in the response; not proven exploitable.",
            "recommendations": "Output-encode the q parameter and re-test by hand.",
            "poc_status": "unvalidated",
            "validation_attempts": 1,
            "validation_error": "Strix sandbox pull failed (usestrix/strix-sandbox:1.4.1 access denied); PoC not attempted.",
            "evidence": {
                "steps": [
                    {"description": "Send search request with XSS probe",
                     "command": "curl -sS -i -k 'https://example.com/search?q=%3Cscript%3Ealert(1)%3C/script%3E'"},
                ],
                "request": {
                    "method": "GET",
                    "url": "https://example.com/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
                    "headers": {"User-Agent": "deep-eye-test"},
                    "cookies": {}, "body": "",
                },
                "response": {
                    "status_line": "HTTP/1.1 200 OK",
                    "headers": {"Content-Type": "text/html"},
                    "body": "<html>...<script>alert(1)</script>...</html>",
                },
            },
        },
    ],
    "runs": [
        {"tool": "deep-eye", "stage": "B", "status": "ok"},
        {"tool": "strix", "stage": "E", "status": "ok"},
    ],
}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def run(cmd, env=None, inp=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    r = subprocess.run(cmd, capture_output=True, text=True, env=e,
                       input=inp, timeout=300)
    return r


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name} {detail}")
    if not ok:
        FAIL.append(name)


def main():
    findings_before = sha(PIPE / "findings.json")
    shutil.rmtree(TESTDIR, ignore_errors=True)
    shutil.rmtree(FPHOME, ignore_errors=True)
    TESTDIR.mkdir(parents=True)
    (TESTDIR / "findings.json").write_text(json.dumps(SAMPLE, indent=2))

    gen = REPORT / "generate_report.py"
    outdir = TESTDIR / "reports"
    r = run(["python3", str(gen), "--findings", str(TESTDIR / "findings.json"),
             "--out-dir", str(outdir), "--date", "2026-11-27"])
    print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr)
    check("generator exit 0", r.returncode == 0, r.stderr[-500:])
    summary = json.loads(r.stdout.strip().splitlines()[-1].split("REPORT_JSON:", 1)[1])
    check("REPORT_JSON: validated 2, unvalidated 1",
          summary.get("validated") == 2 and summary.get("unvalidated") == 1,
          str(summary))
    check("REPORT_JSON: false_positive_human_reviewed 0",
          summary.get("false_positive_human_reviewed") == 0)
    report = Path(summary["report_path"])
    queue_path = Path(summary["revalidation_queue"])

    # --- verify_report.py on the real output ---
    v = run(["python3", str(REPORT / "verify_report.py"), str(report),
             str(queue_path)])
    print(v.stdout)
    check("verify_report.py all pass", v.returncode == 0, v.stderr[-300:])

    # --- --mark-false-positive: human-only path ---
    fp_findings = TESTDIR / "fp-findings.json"
    shutil.copy(TESTDIR / "findings.json", fp_findings)
    # vuln id of the XSS candidate (same deterministic hash as the generator)
    import hashlib as _h
    vid = "pt-vuln-id-" + str(
        int(_h.sha256("https://example.com|Reflected XSS Candidate in /search|q"
                      .encode()).hexdigest()[:6], 16) % 900000 + 100000)
    env = {"HOME": str(FPHOME)}
    r = run(["python3", str(gen), "--findings", str(fp_findings),
             "--mark-false-positive", vid, "--reviewer", "test-reviewer",
             "--reason", "manual review: payload is escaped by the framework"],
            env=env)
    check("mark-false-positive exit 0", r.returncode == 0, r.stderr[-300:] + r.stdout[-300:])
    fp_data = json.loads(fp_findings.read_text())
    xss = [f for f in fp_data["findings"]
           if f["finding"] == "Reflected XSS Candidate in /search"][0]
    check("finding now false_positive with review record",
          xss["poc_status"] == "false_positive"
          and xss["false_positive_review"]["reviewer"] == "test-reviewer")
    log = TESTDIR / "approvals.log"
    check("approvals.log has FALSE_POSITIVE with who/when/why",
          log.exists() and "FALSE_POSITIVE" in log.read_text()
          and "test-reviewer" in log.read_text()
          and "manual review: payload is escaped" in log.read_text())
    # regenerate from the FP-marked copy: XSS must leave Section 4.0
    outdir2 = TESTDIR / "reports-fp"
    r = run(["python3", str(gen), "--findings", str(fp_findings),
             "--out-dir", str(outdir2), "--date", "2026-11-27"])
    s2 = json.loads(r.stdout.strip().splitlines()[-1].split("REPORT_JSON:", 1)[1])
    html2 = Path(s2["report_path"]).read_text()
    check("after FP marking: XSS absent from Section 4.0",
          "Reflected XSS Candidate" not in html2.split("4.0 Unvalidated Candidates")[1]
          if "4.0 Unvalidated Candidates" in html2 else False)
    check("after FP marking: summary counts FP separately",
          s2.get("false_positive_human_reviewed") == 1 and s2.get("unvalidated") == 0,
          str(s2))
    check("after FP marking: queue is empty",
          json.loads(Path(s2["revalidation_queue"]).read_text())["queue"] == [])

    # --- --mark-false-positive requires reviewer + reason ---
    r = run(["python3", str(gen), "--findings", str(fp_findings),
             "--mark-false-positive", vid], env=env)
    check("mark-false-positive without reviewer/reason is refused",
          r.returncode == 2)

    # --- run_pipeline.py queue gate ---
    gate_home = FPHOME / "tools" / "pipeline"
    (gate_home / "reports").mkdir(parents=True, exist_ok=True)
    shutil.copy(queue_path, gate_home / "reports" / "revalidation_queue.json")
    gate_script = FPHOME / "gate_test.py"
    gate_script.write_text(
        "import sys\n"
        "sys.path.insert(0, '" + str(PIPE) + "')\n"
        "import run_pipeline\n"
        "print('GATE_RESULT:', run_pipeline.check_revalidation_queue('https://example.com'))\n")
    r = run(["python3", str(gate_script)], env=env, inp="n\n")
    check("queue gate: human says no -> run stays open (False)",
          "GATE_RESULT: False" in r.stdout, r.stdout[-400:] + r.stderr[-200:])
    r = run(["python3", str(gate_script)], env=env, inp="y\n")
    check("queue gate: human says yes -> run may close (True)",
          "GATE_RESULT: True" in r.stdout, r.stdout[-400:] + r.stderr[-200:])
    log_text = (gate_home / "approvals.log").read_text()
    check("queue gate decisions logged (DENIED then APPROVED)",
          "DENIED" in log_text and "APPROVED" in log_text)

    # --- real findings.json untouched ---
    check("real findings.json unchanged",
          sha(PIPE / "findings.json") == findings_before)
    check("real approvals.log untouched by test (no FP entries)",
          "test-reviewer" not in (PIPE / "approvals.log").read_text()
          if (PIPE / "approvals.log").exists() else True)

    shutil.rmtree(TESTDIR, ignore_errors=True)
    shutil.rmtree(FPHOME, ignore_errors=True)
    print(f"\n{len(FAIL)} failure(s): {FAIL}" if FAIL else "\nSAFETY-NET TEST: ALL PASSED")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
