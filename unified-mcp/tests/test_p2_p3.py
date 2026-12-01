#!/usr/bin/env python3
"""Readiness blockers P2 (stage-gate bypass) and P3 (report wording), 2026-11-29.

P2: hexstrike_tool must follow the gate of the stage the call SERVES. A stage-E
    call cannot run while C or D is pending; a stage-C call needs A and B.
P3: a stage that ended at budget / partway is PARTIAL, never "Evaluated", and
    the coverage note never says "All stages evaluated" for it.
Runs in a TEMP PIPELINE_DIR, offline. Usage: <hexstrike venv python> tests/test_p2_p3.py
"""
import importlib.util
import os
import shutil
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
VERDICT = UNIFIED_MCP.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-p2p3-"))
TARGET = "http://192.0.2.30/login"
(TMP / "scope.txt").write_text("# scope\n" + TARGET + "\n")
(TMP / "findings.json").write_text('{"findings": []}')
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


def set_states(done):
    st = S._default_stage_state(TARGET)
    for s in done:
        st["stages"][s]["status"] = "done"
    S.save_stage_state(st)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run():
    global S
    import server as S  # noqa: E402

    # --- P2: stage-gate follows the serving stage ---
    # Only EXECUTION is gated (proposals are never blocked), so refusal checks
    # use approved=True. Refused calls execute nothing.
    set_states([])
    r = S.hexstrike_tool("nmap", TARGET, stage="E", approved=True)
    missing = r.get("missing_stages") or []
    check("P2: stage E refused while A-D are pending",
          r.get("status") == "refused" and "C" in missing and "D" in missing,
          str(r)[:240])

    set_states(["A", "B"])
    r = S.hexstrike_tool("nmap", TARGET, stage="E", approved=True)
    check("P2: stage E still refused when C and D are pending (A,B done)",
          r.get("status") == "refused" and "C" in (r.get("missing_stages") or [])
          and "D" in (r.get("missing_stages") or []), str(r)[:240])

    set_states([])
    r = S.hexstrike_tool("nmap", TARGET, stage="C", approved=True)
    check("P2: stage C refused while A,B pending",
          r.get("status") == "refused" and (r.get("missing_stages") or []) == ["A", "B"],
          str(r)[:240])

    # Allowed cases: check the gate itself (a real approved run would execute).
    set_states(["A", "B"])
    ok_c, miss_c, _ = S.stage_gate("C")
    check("P2: stage C gate open once A,B are done", ok_c and miss_c == [], str(miss_c))
    ok_e, miss_e, _ = S.stage_gate("E")
    check("P2: stage E gate closed while C,D pending (A,B done)",
          (not ok_e) and miss_e == ["C", "D"], str(miss_e))
    set_states(["A", "B", "C", "D"])
    ok_e, miss_e, _ = S.stage_gate("E")
    check("P2: stage E gate open once A-D are done", ok_e and miss_e == [], str(miss_e))

    # --- Auth requirement is part of readiness (plan A2) ---
    import context_planning as cp  # noqa: E402
    import time as _time
    import json as _json

    def ready_with(basic_state, reason=None):
        rec = {"states": {"basic": basic_state} if basic_state else {},
               "verified_at": {"basic": _time.time()}}
        if reason:
            rec["reasons"] = {"basic": reason}
        (TMP / "runs").mkdir(exist_ok=True)
        (TMP / "runs" / "auth-verification.json").write_text(
            _json.dumps({"192_0_2_30": rec}))
        r = cp.check_run_readiness(TMP, TARGET)
        return {c["input"]: c["status"] for c in r["checks"]}["auth_requirement_met"]

    check("A2: basic Success -> auth_requirement_met passes",
          ready_with("Success") == "pass")
    check("A2: basic Not required -> auth_requirement_met passes",
          ready_with("Not required") == "pass")
    check("A2: basic Failed (no credentials) -> auth_requirement_met FAILS",
          ready_with("Failed", "basic-auth-required-no-credentials") == "fail")
    check("A2: basic Failed (rejected) -> auth_requirement_met FAILS",
          ready_with("Failed", "basic-auth-rejected") == "fail")
    check("A2: no recorded basic state -> auth_requirement_met FAILS",
          ready_with(None) == "fail")

    # --- P3: partial stages are never "Evaluated" ---
    gr = load_module("gr_p3", VERDICT / "report" / "generate_report.py")
    fr = load_module("fr_p3", UNIFIED_MCP / "fixloop_reporting.py")

    def state_with(**runs):
        st = {"target": TARGET, "stages": {}}
        for s in "ABCDEFG":
            st["stages"][s] = {"status": "done", "run_status": "complete"}
        for s, (status, run) in runs.items():
            st["stages"][s.upper()] = {"status": status, "run_status": run}
        return st

    for label, mod in (("generate_report", gr), ("fixloop_reporting", fr)):
        full = state_with()
        cov = mod.coverage_report(full)
        check(f"P3 {label}: fully completed stage is evaluated",
              cov["stages"]["C"]["evaluated"] is True, str(cov["stages"]["C"]))
        check(f"P3 {label}: all-complete note says all evaluated",
              mod.coverage_note(full).startswith("All stages"), mod.coverage_note(full)[:120])

        partial = state_with(c=("done", "complete-at-budget"))
        cov = mod.coverage_report(partial)
        check(f"P3 {label}: complete-at-budget is NOT evaluated",
              cov["stages"]["C"]["evaluated"] is False, str(cov["stages"]["C"]))
        check(f"P3 {label}: complete-at-budget is listed abnormal",
              any(a.startswith("C (") for a in cov["abnormal"]), str(cov["abnormal"]))
        note = mod.coverage_note(partial)
        check(f"P3 {label}: note is NOT a clean result for a partial stage",
              note.startswith("NOT a clean result") and "All stages" not in note, note[:160])

        partial2 = state_with(e=("done", "complete-partial"))
        check(f"P3 {label}: complete-partial is NOT evaluated",
              mod.coverage_report(partial2)["stages"]["E"]["evaluated"] is False)


if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nP2 P3 TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
