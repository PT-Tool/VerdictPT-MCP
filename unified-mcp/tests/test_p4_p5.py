#!/usr/bin/env python3
"""Readiness blockers P4 (silent data loss) and P5 (degraded flag), 2026-11-29.

P4: a corrupt state file is never silently destroyed. Before a default takes
    its place, a dated .corrupt-<stamp> copy keeps the original bytes.
P5: a recovered failure is recorded in runs/degraded.json, visible to the
    server's degraded status.
Runs in a TEMP PIPELINE_DIR, offline. Usage: <hexstrike venv python> tests/test_p4_p5.py
"""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-p4p5-"))
TARGET = "http://192.0.2.40/login"
(TMP / "scope.txt").write_text("# scope\n" + TARGET + "\n")
(TMP / "runs").mkdir()
os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(UNIFIED_MCP))

PASS = 0
FAIL = 0
CORRUPT = '{"findings": [ {"title": "half-written'  # invalid JSON on purpose


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name} :: {extra}")


def copies(prefix):
    return sorted(p for p in TMP.rglob("*")
                  if p.is_file() and p.name.startswith(prefix) and ".corrupt-" in p.name)


def run():
    import server as S  # noqa: E402
    import degraded  # noqa: E402

    # --- P4: corrupt findings.json ---
    f = TMP / "findings.json"
    f.write_text(CORRUPT)
    data = S.load_findings()
    check("P4: corrupt findings.json reads as an empty default (no crash)",
          data.get("findings") == [], str(data)[:120])
    c = copies("findings.json")
    check("P4: a dated copy of the corrupt findings.json is kept",
          len(c) == 1, str([p.name for p in TMP.iterdir()]))
    check("P4: the kept copy holds the ORIGINAL corrupt bytes",
          len(c) == 1 and c[0].read_text() == CORRUPT)
    S.save_findings(data)  # a later write replaces the main file...
    check("P4: ...but the original is still recoverable after a later write",
          len(copies("findings.json")) == 1 and copies("findings.json")[0].read_text() == CORRUPT)

    # --- P4: corrupt stages_state.json (JSON branch) ---
    st_file = S.STAGE_STATE_FILE
    st_file.write_text("{not json")
    st = S.load_stage_state()
    check("P4: corrupt stages_state.json reads as all-pending (no crash)",
          all(st["stages"][s]["status"] == "pending" for s in S.STAGES), str(st)[:120])
    check("P4: corrupt stages_state.json original is kept",
          len(copies(st_file.name)) == 1 and copies(st_file.name)[0].read_text() == "{not json")

    # --- P4: corrupt held-completions file ---
    held = S._held_completions_path("sess-p4")
    held.write_text("[ broken")
    got = S._load_held_completions("sess-p4")
    check("P4: corrupt held-completions reads as an empty list",
          got == [], str(got))
    check("P4: corrupt held-completions original is kept",
          len(copies(held.name)) == 1 and copies(held.name)[0].read_text() == "[ broken")

    # --- P4: a missing file is NOT corruption (no copy, no degraded note) ---
    missing_before = len(list(TMP.iterdir()))
    S._load_held_completions("never-existed-session")
    check("P4: a missing held-completions file makes no copy",
          len(list(TMP.iterdir())) == missing_before)

    # --- P5: recovered failures reach the degraded record ---
    rows = S._load_degraded()
    reasons = [r.get("reason", "") for r in rows if isinstance(r, dict)]
    check("P5: the corrupt findings.json is recorded as degraded",
          any("findings.json" in r for r in reasons), str(reasons)[:300])

    degraded.note("p5_probe", ValueError("boom"))
    degraded.note("p5_probe", ValueError("boom"))
    rows = json.loads((TMP / "runs" / "degraded.json").read_text())
    probe = [r for r in rows if "p5_probe" in r.get("reason", "")]
    check("P5: a module's note is written to runs/degraded.json",
          len(probe) == 1, str(probe))
    check("P5: repeated identical notes are deduplicated", len(probe) == 1)
    check("P5: the note carries the component and the error",
          "p5_probe" in probe[0]["reason"] and "boom" in probe[0]["reason"], str(probe))
    check("P5: the server's degraded view sees the module note",
          any("p5_probe" in r.get("reason", "") for r in S._load_degraded()))

    # --- P5: the instrumented modules import the shared recorder ---
    import context_planning as cp  # noqa: E402
    import discovery_validation as dv  # noqa: E402
    import fixloop_reporting as fr  # noqa: E402
    import target_credentials as tc  # noqa: E402
    for mod in (cp, dv, fr, tc):
        check(f"P5: {mod.__name__} records degraded conditions via the shared helper",
              getattr(mod, "_degraded", None) is degraded)


if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nP4 P5 TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
