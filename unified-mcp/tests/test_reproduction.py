#!/usr/bin/env python3
"""Reproduction records, the stage-E completion rule, report reproduction boxes,
triage host matching, and identical-title draft resolution (2026-11-29).

Runs in a TEMP PIPELINE_DIR, offline. Usage: <hexstrike venv python> tests/test_reproduction.py
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
VERDICT = UNIFIED_MCP.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-repro-"))
TARGET = "http://192.0.2.50/login"
(TMP / "scope.txt").write_text("# scope\n" + TARGET + "\n")
(TMP / "runs").mkdir()
os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(UNIFIED_MCP))

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name} :: {extra}")


def write_findings(rows):
    (TMP / "findings.json").write_text(json.dumps({"version": 1, "target": "", "scope": [],
                                                  "findings": rows, "runs": []}))


def row(fp, title, status="unvalidated", target=TARGET, **extra):
    r = {"stage": "B", "tool": "deepeye", "target": target, "finding": title,
         "severity": "medium", "fingerprint": fp, "poc_status": status,
         "evidence": "", "url": "http://192.0.2.50/x"}
    r.update(extra)
    return r


def set_stages(done, na=()):
    st = S._default_stage_state(TARGET)
    for s in done:
        st["stages"][s]["status"] = "done"
    for s in na:
        st["stages"][s]["status"] = "na"
    S.save_stage_state(st)


def load_report_module():
    spec = importlib.util.spec_from_file_location("gr_repro", VERDICT / "report" / "generate_report.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run():
    global S
    import server as S  # noqa: E402

    write_findings([
        row("fp-a", "Hidden path discovered: /admin (status 200)"),
        row("fp-b", "Validated thing", status="validated"),
        row("fp-c", "Same title", fingerprint="fp-c1"),
        row("fp-d", "Same title", fingerprint="fp-c2"),
    ])
    set_stages(["A", "B", "C"], na=["D"])

    # 1. Bad disposition / bad commands are refused.
    r = S.record_reproduction(TARGET, fingerprint="fp-a", disposition="proven",
                              commands=json.dumps(["x"]), approved=True)
    check("refuses an unknown disposition", r.get("status") == "refused", str(r)[:160])
    r = S.record_reproduction(TARGET, fingerprint="fp-a", disposition="observed",
                              commands="not json", approved=True)
    check("refuses commands that are not a JSON list", r.get("status") == "refused")
    r = S.record_reproduction(TARGET, fingerprint="fp-a", disposition="observed",
                              commands=json.dumps([]), approved=True)
    check("refuses an empty command list", r.get("status") == "refused")

    # 2. A validated finding can never receive a reproduction record.
    r = S.record_reproduction(TARGET, fingerprint="fp-b", disposition="observed",
                              commands=json.dumps(["curl -sI http://x"]), approved=True)
    check("refuses a validated finding (never touched)", r.get("status") == "refused", str(r)[:160])

    # 3. Ambiguous identity is refused, not guessed.
    r = S.record_reproduction(TARGET, title="Same title", disposition="observed",
                              commands=json.dumps(["curl -sI http://x"]), approved=True)
    check("refuses an ambiguous title match", r.get("status") == "refused" and
          "match" in str(r.get("reason")), str(r)[:160])

    # 4. Proposal first, then the write keeps poc_status unvalidated.
    p = S.record_reproduction(TARGET, fingerprint="fp-a", disposition="refuted_by_control",
                              commands=json.dumps(["curl -s http://192.0.2.50/admin"]),
                              output="identical to control")
    check("unapproved reproduction is a proposal, nothing written",
          p.get("status") == "proposal_only" and
          "reproduction" not in next(f for f in json.loads((TMP / "findings.json").read_text())["findings"]
                                     if f["fingerprint"] == "fp-a"))
    r = S.record_reproduction(TARGET, fingerprint="fp-a", disposition="refuted_by_control",
                              commands=json.dumps(["curl -s http://192.0.2.50/admin"]),
                              output="identical to control", approved=True)
    saved = next(f for f in json.loads((TMP / "findings.json").read_text())["findings"]
                 if f["fingerprint"] == "fp-a")
    check("approved record is written with its disposition",
          r.get("status") == "ok" and saved["reproduction"]["disposition"] == "refuted_by_control")
    check("recording never changes poc_status (still unvalidated)",
          saved["poc_status"] == "unvalidated")

    # 5. Stage E cannot be completed while a candidate has no disposition.
    set_stages(["A", "B", "C"], na=["D"])
    r = S.mark_stage_done("E", approved=True)
    check("E refused while 'Same title' candidates have no disposition",
          r.get("status") == "refused" and "no recorded disposition" in str(r.get("reason")),
          str(r)[:200])
    S.record_reproduction(TARGET, fingerprint="fp-c1", disposition="needs_manual_test",
                          commands=json.dumps(["# run by hand"]), approved=True)
    S.record_reproduction(TARGET, fingerprint="fp-c2", disposition="inconclusive",
                          commands=json.dumps(["curl -sI http://x"]), approved=True)
    check("no undispositioned candidates remain", S._undispositioned_candidates(TARGET) == [])
    r = S.mark_stage_done("E", approved=True)
    check("E completes once every candidate has a disposition", r.get("status") == "ok", str(r)[:160])

    # 6. Report: an unvalidated candidate's recorded reproduction is shown; a
    #    validated one never shows the unvalidated reproduction box.
    gr = load_report_module()
    f_unval = next(f for f in json.loads((TMP / "findings.json").read_text())["findings"]
                   if f["fingerprint"] == "fp-a")
    box = gr.render_proof_poc_box(f_unval, {"name": "x"}, None, unvalidated=True)
    check("report shows the recorded reproduction for an unvalidated candidate",
          "Reproduction recorded by the console" in box and "refuted_by_control" in box, box[:120])
    box_v = gr.render_proof_poc_box(dict(f_unval, poc_status="validated"), {"name": "x"},
                                    None, unvalidated=False)
    check("the reproduction box is never shown in Section 3",
          "Reproduction recorded by the console" not in box_v)

    # 7. Identical-title duplicates resolve to the canonical (earliest) row for drafts.
    set_stages(["A", "B", "C", "E", "F"], na=["D"])
    d = S.draft_fixpr(repo="NO SOURCE REPOSITORY (test)", target=TARGET,
                      finding="Same title", approved=True)
    check("draft resolves identical-title duplicates to one canonical row",
          d.get("status") == "ok", str(d)[:200])

    # 8. Triage counts a host once whatever its target string (root vs /login).
    write_findings([
        row("fp-r1", "Root-target candidate", target="http://192.0.2.50/"),
        row("fp-r2", "Login-target candidate", target=TARGET),
    ])
    set_stages(["A", "B", "C", "E"], na=["D"])
    t = S.triage_findings(TARGET, approved=True)
    total = (t.get("analysis") or {}).get("total")
    check("triage sees findings recorded under the root URL and the /login URL",
          total == 2, str(t)[:200])

    # 9. 2026-12-06 policy: the recorded proof is kept verbatim -- findings.json
    #    is evidence, so the real credential used in a PoC is NOT redacted.
    (TMP / ".target-app-accounts-192_0_2_50.env").write_text(
        "APP_STUDENT=student@fixture.invalid:Fixture@Secret9\n")
    os.chmod(TMP / ".target-app-accounts-192_0_2_50.env", 0o600)
    write_findings([row("fp-proof", "Recorded proof", target=TARGET,
                        poc={"commands": ["curl -u u:Fixture@Secret9 http://192.0.2.50/"],
                             "output": "password Fixture@Secret9 echoed"})])
    S.save_findings(S.load_findings())
    saved = (TMP / "findings.json").read_text()
    check("the recorded proof (real credential) is kept verbatim in findings.json",
          "Fixture@Secret9" in saved and "<REDACTED-CREDENTIAL>" not in saved, saved[:160])


if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nREPRODUCTION TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
