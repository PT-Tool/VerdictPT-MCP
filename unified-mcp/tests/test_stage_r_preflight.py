#!/usr/bin/env python3
"""Stage R checks (2026-11-30): the report preflight and the refused-approval path.

  R1. Proposal with A failed and C complete-partial says the generator will REFUSE.
  R2. Proposal with every stage complete carries no PREFLIGHT warning.
  R3. An approved call the generator refuses (run_state=partial) leaves R
      `not-established` with the real reason, never `running` / `stalled`.

Offline: a temp PIPELINE_DIR, fixture state, findings and scope. run_cmd is
stubbed, so the generator never runs and nothing live is touched. Usage:
  <hexstrike venv python> -I tests/test_stage_r_preflight.py
"""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-stage-r-"))
(TMP / "runs").mkdir()
os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(UNIFIED_MCP))

import server as S  # noqa: E402

TARGET = "https://focused-licence-block-ultra.trycloudflare.com/dvwa/"
PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name} {extra}")


def stage(status, run_status, **kw):
    e = {"status": status, "ts": None, "how": None, "reason": None,
         "run_status": run_status, "startedAt": None, "updatedAt": None,
         "lastProgressAt": None, "progressCounters": {}, "budget": {"requests": 60000},
         "budget_used": {"requests": 0}, "failure_reason": None,
         "degraded": False, "degraded_reasons": [], "waiting": None}
    e.update(kw)
    return e


def write_state(a_run, c_run):
    stages = {
        "A": stage("done", a_run),
        "B": stage("done", "complete"),
        "C": stage("done", c_run),
        "D": stage("na", "not-established"),
        "E": stage("done", "complete"),
        # F must record the triage count = the target's findings (2 in the fixture),
        # or the generator's count check refuses even with every stage complete.
        "F": stage("done", "complete", progressCounters={"findings_triaged": 2}),
        "G": stage("done", "complete"),
        "R": stage("pending", "not-established"),
    }
    S.STAGE_STATE_FILE.write_text(json.dumps(
        {"version": 2, "target": TARGET, "stages": stages}, indent=2), encoding="utf-8")


def write_fixtures():
    Path(S.PIPELINE_DIR, "scope.txt").write_text(TARGET + "\n", encoding="utf-8")
    Path(S.FINDINGS_FILE).write_text(json.dumps({"findings": [
        {"target": TARGET, "poc_status": "validated", "severity": "high",
         "finding": "fixture validated", "evidence": "fixture"},
        {"target": TARGET, "poc_status": "unvalidated", "severity": "low",
         "finding": "fixture candidate", "evidence": "fixture"},
    ]}), encoding="utf-8")


write_fixtures()

# R1: A failed, C complete-partial -> the proposal must warn of the refusal.
write_state("failed", "complete-partial")
p1 = S.generate_report(target=TARGET, approved=False)
note1 = p1.get("note", "")
check("R1 proposal status is proposal_only", p1.get("status") == "proposal_only", str(p1)[:200])
check("R1 proposal warns PREFLIGHT refusal", "PREFLIGHT" in note1 and "REFUSE" in note1, note1[:300])
check("R1 warning names the incomplete stages",
      "not yet complete" in note1 and "A" in note1 and "C" in note1,
      note1[:300])
check("R1 warning names A (failed) and C (complete-partial)",
      "A (failed)" in note1 and "C (complete-partial)" in note1, note1[:300])

# R2: every stage complete -> no warning.
write_state("complete", "complete")
p2 = S.generate_report(target=TARGET, approved=False)
check("R2 clean proposal carries no PREFLIGHT warning",
      "PREFLIGHT" not in p2.get("note", ""), p2.get("note", "")[:200])

# R3: approved call, generator refuses (run_state=partial). Stub run_cmd so the
# generator never runs; the stub returns the refusal line the real generator prints.
write_state("failed", "complete-partial")
calls = []


def stub_run_cmd(cmd, timeout=None, cwd=None, **kw):
    calls.append(cmd)
    refusal = {"status": "refused", "run_state": "partial", "target": TARGET,
               "reason": "fixture: stage A failed, C complete-partial"}
    return {"ok": False, "output": "REPORT_JSON:" + json.dumps(refusal)}


S.run_cmd = stub_run_cmd
r3 = S.generate_report(target=TARGET, approved=True)
rec = S.load_stage_state()["stages"]["R"]
check("R3 generator was reached (stub called)", len(calls) == 1, f"calls={len(calls)} result={str(r3)[:200]}")
check("R3 result is refused", r3.get("status") == "refused", str(r3)[:200])
check("R3 R is not-established, not stalled or running",
      rec.get("run_status") == "not-established", str(rec)[:300])
check("R3 R failure_reason records the refusal",
      "run_state=partial" in str(rec.get("failure_reason") or ""),
      str(rec.get("failure_reason"))[:200])

shutil.rmtree(TMP, ignore_errors=True)
print(f"stage R checks: {PASS} passed, {FAIL} failed")
if __name__ == "__main__":
    sys.exit(1 if FAIL else 0)
