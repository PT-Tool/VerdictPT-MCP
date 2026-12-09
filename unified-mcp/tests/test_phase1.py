#!/usr/bin/env python3
"""Phase 1 (Foundation) tests for the Verdict MCP (2026-11-29).

Covers the Phase 1 mechanisms from the Perception/Continuum research:
  R1  per-stage status enum + timestamps, persisted (run_status distinct
      from the gate's pending/done/na; old-format v1 files backfill in
      memory only -- a read never rewrites the file);
  R2  progress counters as the definition of progress (stamps only on
      increase; a stage with no output is "no output yet");
  R3  no-progress timer -> stalled (watchdog reads counters, not prose);
  R5  work budget per stage + per run, graceful complete-at-budget,
      human raise at the gate;
  R15 report count check (counts must reconcile; abnormal stages ->
      ok-partial; honest zero);
  E1  stall check watches real output (fingerprint of readable signals;
      all-unknown -> None fallback; fingerprint change stamps progress);
  E2  error surfacing (failed manifest write / console-log write /
      disk check -> degraded flag, never a default "ok");
  E3  honest enum used consistently (verdict_status stage_runs).

Runs against a TEMP PIPELINE_DIR (never the real one). The only
external calls are read-only docker/df commands on the box (for
verdict_status / _disk_info) and a local 127.0.0.1 HTTP server for
the probe paths. Docker/neo4j signals in E1 are exercised through
synthetic signal dicts and a monkeypatched run_cmd (no production
containers or databases are touched).
Usage: <hexstrike venv python> test_phase1.py
"""
import hashlib
import json
import os
import shutil
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import new_run_dir as _new_run_dir  # noqa: E402
TMP = _new_run_dir("verdict-phase1-")
TMP.mkdir(parents=True, exist_ok=True)
(TMP / "runs").mkdir(exist_ok=True)
(TMP / "scope.txt").write_text("# scope\nhttp://127.0.0.1:8767/login\n")
(TMP / "findings.json").write_text(json.dumps({"findings": [], "runs": []}))
(TMP / "approvals.log").write_text("")
(TMP / "ports.json").write_text(json.dumps({
    "redamon_webapp": 3000, "redamon_agent": 8090, "redamon_postgres": 5432,
    "redamon_neo4j_bolt": 7687, "recon_orchestrator": 8010,
    "capture_proxy": 8889, "pentagi_ui_api": 8443, "pentagi_postgres": 5433,
    "hexstrike_mcp": 8888, "unified_mcp_http": 8899}))
# Old-format (v1) stage state, as the real box file looks today:
# only status/ts/how/reason, all pending.
(TMP / "stages_state.json").write_text(json.dumps(
    {"version": 1, "target": "http://127.0.0.1:8767/login",
     "stages": {s: {"status": "pending", "ts": None, "how": None,
                    "reason": None} for s in list("ABCDEFG") + ["R"]}}))

os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import server as S

passed, failed = 0, 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS {name}")
    else:
        failed += 1
        print(f"  FAIL {name} :: {detail}")


def _read_state():
    return json.loads((TMP / "stages_state.json").read_text())


def _write_state(data):
    (TMP / "stages_state.json").write_text(json.dumps(data, indent=2))


def _set_run(stage, **fields):
    """Directly set fields on one stage entry in the temp state file."""
    data = _read_state()
    data["stages"][stage].update(fields)
    _write_state(data)


def _md5(p):
    return hashlib.md5(Path(p).read_bytes()).hexdigest()


print("== R1: stage record, backfill, gate compatibility ==")
md5_before = _md5(TMP / "stages_state.json")
st = S.load_stage_state()
check("load backfills run_status=not-established for pending",
      st["stages"]["A"]["run_status"] == "not-established",
      str(st["stages"]["A"]))
check("load backfills progressCounters/budget/budget_used",
      st["stages"]["A"]["progressCounters"] == {}
      and st["stages"]["A"]["budget"] == {"requests": 60000}
      and st["stages"]["A"]["budget_used"] == {"requests": 0},
      str(st["stages"]["A"]))
check("a read never rewrites the file (md5 unchanged)",
      _md5(TMP / "stages_state.json") == md5_before)
check("run_status vocabulary is the honest enum",
      set(S.RUN_STATES) == {"not-established", "running",
                            "waiting-for-input", "stalled", "failed",
                            "complete", "complete-at-budget",
                            "complete-partial", "stopped", "degraded",
                            "paused"},
      str(S.RUN_STATES))
check("terminal states are the distinct terminal set",
      set(S.TERMINAL_RUN_STATES) == {"complete", "complete-at-budget",
                                     "complete-partial", "stopped",
                                     "failed", "stalled"},
      str(S.TERMINAL_RUN_STATES))
# Gate still works on the gate marker, not the run state.
ok, missing, _ = S.stage_gate("B")
check("gate B blocked while A pending", not ok and missing == ["A"],
      str(missing))
S.set_stage_status("A", "done", how="test")
check("set_stage_status done -> run_status complete",
      S.load_stage_state()["stages"]["A"]["run_status"] == "complete")
ok, missing, _ = S.stage_gate("B")
check("gate B passes once A done", ok, str(missing))
S.set_stage_status("A", "na", how="test", reason="test na")
check("set_stage_status na -> run_status not-established",
      S.load_stage_state()["stages"]["A"]["run_status"] == "not-established")
# A stalled stage marked done keeps the fact in `how`.
_set_run("A", run_status="stalled", failure_reason="no progress 600s",
         status="pending")
S.set_stage_status("A", "done", how="mark done")
_entry = S.load_stage_state()["stages"]["A"]
check("done after stalled keeps the fact in how",
      "was stalled" in (_entry.get("how") or ""),
      str(_entry.get("how")))
# Reset A to pending for the later sections.
_set_run("A", status="pending", run_status="not-established",
         failure_reason=None, how=None, ts=None)

print("== R2: progress counters ==")
rec = S.record_progress("B", {"candidates_emitted": 3,
                              "requests_sent": 867})
check("record_progress stores counters",
      rec["progressCounters"].get("candidates_emitted") == 3
      and rec["progressCounters"].get("requests_sent") == 867,
      str(rec["progressCounters"]))
check("record_progress stamps lastProgressAt + flips to running",
      rec["lastProgressAt"] is not None
      and rec["run_status"] == "running", str(rec))
check("stage with output is not 'no output yet'",
      S.stage_run_record("B")["no_output_yet"] is False)
_ts1 = rec["lastProgressAt"]
time.sleep(0.05)
rec2 = S.record_progress("B", {"candidates_emitted": 3,
                               "requests_sent": 867})
check("same values do NOT re-stamp lastProgressAt",
      rec2["lastProgressAt"] == _ts1, str(rec2["lastProgressAt"]))
rec3 = S.record_progress("B", {"candidates_emitted": 5})
check("an increase re-stamps lastProgressAt",
      rec3["lastProgressAt"] != _ts1
      and rec3["progressCounters"]["candidates_emitted"] == 5)
rec4 = S.bump_progress("B", {"candidates_emitted": 2})
check("bump_progress increments",
      rec4["progressCounters"]["candidates_emitted"] == 7)
check("stage_run_record for a not-established stage",
      S.stage_run_record("C")["run_status"] == "not-established"
      and S.stage_run_record("C")["no_output_yet"] is False)
S.set_stage_run_status("C", "running")
check("running stage with no counters is 'no output yet'",
      S.stage_run_record("C")["no_output_yet"] is True,
      str(S.stage_run_record("C")))
S.set_stage_run_status("C", "not-established")

print("== R3: no-progress timer -> stalled ==")
old = (datetime.now(timezone.utc) - timedelta(seconds=1300)).isoformat()
_set_run("E", status="pending", run_status="running",
         startedAt=old, lastProgressAt=old)
check("running stage past the E limit (1200s) flips to stalled",
      S.check_no_progress("E") is True)
check("stalled stage records the reason",
      "no progress for" in (S.load_stage_state()["stages"]["E"]
                            .get("failure_reason") or ""),
      str(S.load_stage_state()["stages"]["E"].get("failure_reason")))
check("a stalled stage is not flipped again",
      S.check_no_progress("E") is False)
recent = datetime.now(timezone.utc).isoformat()
_set_run("E", status="pending", run_status="running",
         startedAt=recent, lastProgressAt=recent)
check("recent progress is not stalled",
      S.check_no_progress("E") is False)
_set_run("E", status="pending", run_status="not-established",
         startedAt=None, lastProgressAt=None)
check("a never-started stage is never stalled",
      S.check_no_progress("E") is False)
_set_run("E", status="done", run_status="complete",
         startedAt=old, lastProgressAt=old)
check("a complete stage is never stalled",
      S.check_no_progress("E") is False)
_set_run("E", status="pending", run_status="not-established",
         startedAt=None, lastProgressAt=None)

print("== R5: work budget ==")
check("default per-stage budget is 60000",
      S._stage_budget("B") == 60000, str(S._stage_budget("B")))
check("run budget is 7 x stage budget",
      S.OPT_RUN_REQUEST_CAP == 420000, str(S.OPT_RUN_REQUEST_CAP))
over = S._check_request_budget("B", "deepeye_scan", 60001, "t")
check("expected over the cap -> cap_exceeded_needs_decision",
      over is not None
      and over.get("status") == "cap_exceeded_needs_decision",
      str(over))
check("expected under the cap -> None",
      S._check_request_budget("B", "deepeye_scan", 100, "t") is None)
# A raise must exceed what the stage already used.
_set_run("B", budget_used={"requests": 500})
ok_r, why_r = S.raise_stage_budget("B", 100)
check("raise below used is refused",
      ok_r is False, why_r)
ok_r, why_r = S.raise_stage_budget("B", 70000)
check("raise above used succeeds and persists",
      ok_r is True and S._stage_budget("B") == 70000, why_r)
_set_run("B", budget_used={"requests": 0})
over2 = S._check_request_budget("B", "deepeye_scan", 69999, "t")
check("raised cap is honoured (69999 under 70000)",
      over2 is None, str(over2))
over3 = S._check_request_budget("B", "deepeye_scan", 70001, "t")
check("raised cap still binds (70001 over 70000)",
      over3 is not None
      and over3.get("cap") == 70000, str(over3))
# Run budget: 7 stages x 60000 used, then 1 more must refuse.
for _s in "ABCDEFG":
    _set_run(_s, budget_used={"requests": 60000})
_run_over = S._check_run_budget("R", 1)
check("run budget binds (420000 used + 1 > 420000)",
      _run_over is not None
      and _run_over.get("status") == "cap_exceeded_needs_decision",
      str(_run_over))
for _s in "ABCDEFG":
    _set_run(_s, budget_used={"requests": 0})
# Runtime budget: record work until the cap, then complete-at-budget.
_set_run("B", budget={"requests": 1000}, budget_used={"requests": 0},
         status="pending", run_status="running")
res_w = S._record_work("B", "requests_sent", 999)
check("work under the cap returns None", res_w is None, str(res_w))
res_w = S._record_work("B", "requests_sent", 1)
check("work reaching the cap returns complete-at-budget",
      res_w == "complete-at-budget", str(res_w))
S._end_stage_at_budget("B", "test budget reached")
_entry = S.load_stage_state()["stages"]["B"]
check("complete-at-budget sets gate done + run complete-at-budget",
      _entry["status"] == "done"
      and _entry["run_status"] == "complete-at-budget",
      str(_entry))
check("complete-at-budget records the reason",
      "budget" in (_entry.get("reason") or ""), str(_entry.get("reason")))
# Findings are preserved by a budget end (nothing is deleted).
(TMP / "findings.json").write_text(json.dumps(
    {"findings": [{"finding": "kept", "target": "http://127.0.0.1:8767/",
                   "poc_status": "unvalidated"}], "runs": []}))
S._end_stage_at_budget("C", "test")
_f = json.loads((TMP / "findings.json").read_text())
check("budget end preserves findings",
      len(_f["findings"]) == 1 and _f["findings"][0]["finding"] == "kept")
# Reset B/C budgets + states for the later sections.
_set_run("B", budget={"requests": 60000}, budget_used={"requests": 0},
         status="pending", run_status="not-established")
_set_run("C", budget={"requests": 60000}, budget_used={"requests": 0},
         status="pending", run_status="not-established")

print("== R15: report count check ==")
(TMP / "findings.json").write_text(json.dumps(
    {"findings": [
        {"finding": "v1", "target": "http://127.0.0.1:8767/",
         "poc_status": "validated"},
        {"finding": "v2", "target": "http://127.0.0.1:8767/",
         "poc_status": "validated"},
        {"finding": "u1", "target": "http://127.0.0.1:8767/",
         "poc_status": "unvalidated"},
        {"finding": "u2", "target": "http://127.0.0.1:8767/",
         "poc_status": "inconclusive"},
        {"finding": "fp1", "target": "http://127.0.0.1:8767/",
         "poc_status": "false_positive"},
    ], "runs": []}))
for _s in "ABCDEFG":
    _set_run(_s, status="done", run_status="complete")
st15, det15 = S._report_count_check(
    "http://127.0.0.1:8767/", {"validated": 2, "unvalidated": 2,
                               "false_positive_human_reviewed": 1})
check("matching counts -> ok", st15 == "ok", det15)
st15, det15 = S._report_count_check(
    "http://127.0.0.1:8767/", {"validated": 2, "unvalidated_excluded": 2,
                               "false_positive_human_reviewed": 1})
check("legacy unvalidated_excluded key also reconciles",
      st15 == "ok", det15)
st15, det15 = S._report_count_check(
    "http://127.0.0.1:8767/", {"validated": 1, "unvalidated": 2,
                               "false_positive_human_reviewed": 1})
check("validated mismatch -> degraded",
      st15 == "degraded" and "count mismatch" in det15, det15)
st15, det15 = S._report_count_check(
    "http://127.0.0.1:8767/", {"validated": 2, "unvalidated": 1,
                               "false_positive_human_reviewed": 1})
check("unvalidated mismatch -> degraded",
      st15 == "degraded" and "count mismatch" in det15, det15)
_set_run("D", status="done", run_status="stalled",
         failure_reason="no progress")
st15, det15 = S._report_count_check(
    "http://127.0.0.1:8767/", {"validated": 2, "unvalidated": 2,
                               "false_positive_human_reviewed": 1})
check("abnormal upstream stage -> ok-partial",
      st15 == "ok-partial" and "D (stalled)" in det15, det15)
_set_run("D", status="done", run_status="complete")
(TMP / "findings.json").write_text(json.dumps({"findings": [], "runs": []}))
st15, det15 = S._report_count_check(
    "http://127.0.0.1:8767/", {"validated": 0, "unvalidated": 0})
check("zero findings with all stages terminal -> honest zero ok",
      st15 == "ok" and "honest zero" in det15, det15)

print("== E1: real-output stall signals ==")
check("parse NetIO GB/MB/kB/B",
      S._parse_docker_netio("1.5GB / 2.3GB") == (1500000000, 2300000000)
      and S._parse_docker_netio("12.3kB / 45.6kB") == (12300, 45600)
      and S._parse_docker_netio("0B / 0B") == (0, 0),
      str(S._parse_docker_netio("1.5GB / 2.3GB")))
check("parse NetIO garbage -> None",
      S._parse_docker_netio("nonsense") is None)
sig_a = {"container_alive": True, "container_net": [1000, 2000],
         "log_tail": "aaa", "endpoints": 10, "findings": 0}
sig_b = dict(sig_a)
sig_c = dict(sig_a, container_net=[1500, 2000])
sig_d = dict(sig_a, log_tail="bbb")
sig_e = {"container_alive": "unknown", "container_net": "unknown",
         "log_tail": "unknown", "endpoints": "unknown",
         "findings": "unknown"}
check("same signals -> same fingerprint",
      S._recon_output_fingerprint(sig_a)
      == S._recon_output_fingerprint(sig_b))
check("changed net I/O -> different fingerprint",
      S._recon_output_fingerprint(sig_a)
      != S._recon_output_fingerprint(sig_c))
check("changed log tail -> different fingerprint",
      S._recon_output_fingerprint(sig_a)
      != S._recon_output_fingerprint(sig_d))
check("all signals unknown -> fingerprint None (fallback)",
      S._recon_output_fingerprint(sig_e) is None)
# _observe_recon_progress: fingerprint change stamps progress; a
# repeat with the same fingerprint and a fresh stamp does not stall;
# a repeat with an old stamp does.
_set_run("A", status="pending", run_status="running",
         startedAt=datetime.now(timezone.utc).isoformat(),
         lastProgressAt=datetime.now(timezone.utc).isoformat(),
         last_fingerprint=None)
changed, stalled = S._observe_recon_progress("A", sig_a)
check("new fingerprint -> changed, not stalled",
      changed is True and stalled is False, f"{changed} {stalled}")
check("fingerprint change stamped lastProgressAt",
      S.load_stage_state()["stages"]["A"]["lastProgressAt"] is not None)
changed, stalled = S._observe_recon_progress("A", sig_a)
check("same fingerprint + fresh stamp -> not changed, not stalled",
      changed is False and stalled is False, f"{changed} {stalled}")
old = (datetime.now(timezone.utc) - timedelta(seconds=1300)).isoformat()
_set_run("A", status="pending", run_status="running",
         startedAt=old, lastProgressAt=old)
changed, stalled = S._observe_recon_progress("A", sig_a)
check("same fingerprint + old stamp -> stalled",
      changed is False and stalled is True, f"{changed} {stalled}")
check("stalled run_status recorded",
      S.load_stage_state()["stages"]["A"]["run_status"] == "stalled")
# _recon_output_signals degrades gracefully with no docker/neo4j:
# monkeypatch run_cmd to fail, so every external signal is unknown.
_orig_run_cmd = S.run_cmd
S.run_cmd = lambda *a, **k: {"ok": False, "output": ""}
(TMP / "findings.json").write_text(json.dumps(
    {"findings": [{"finding": "x", "target": "http://127.0.0.1:8767/",
                   "poc_status": "unvalidated"}], "runs": []}))
sig = S._recon_output_signals("proj1", "", "http://127.0.0.1:8767/")
check("signals degrade to unknown when docker is unreachable",
      sig["container_alive"] == "unknown"
      and sig["container_net"] == "unknown"
      and sig["log_tail"] == "unknown"
      and sig["endpoints"] == "unknown", str(sig))
check("findings count still readable without docker",
      sig["findings"] == 1, str(sig))
S.run_cmd = _orig_run_cmd

print("== E2: error surfacing ==")
# Failed manifest write -> degraded flag + persisted reason.
_blocker = TMP / "blocker"
_blocker.write_text("not a dir")
_orig_manifest = S.MANIFEST_FILE
S.MANIFEST_FILE = TMP / "blocker" / "manifest.jsonl"
S._DEGRADED["flag"] = False
S._DEGRADED["reasons"] = []
S.append_manifest({"stage": "A", "tool": "t", "target": "t",
                   "command": "c", "status": "ok"})
_deg = S._degraded_state()
check("failed manifest write sets the degraded flag",
      _deg["degraded"] is True
      and any("manifest write failed" in r for r in _deg["reasons"]),
      str(_deg))
check("degraded reason persisted to runs/degraded.json",
      (TMP / "runs" / "degraded.json").exists()
      and any("manifest write failed" in r.get("reason", "")
              for r in json.loads(
                  (TMP / "runs" / "degraded.json").read_text())),
      "")
S.MANIFEST_FILE = _orig_manifest
# Failed disk check -> verdict "unknown", never "ok".
_orig_disk_usage = shutil.disk_usage
shutil.disk_usage = lambda p: (_ for _ in ()).throw(
    OSError("simulated disk failure"))
S._DEGRADED["flag"] = False
S._DEGRADED["reasons"] = []
info = S._disk_info()
check("failed disk check -> verdict unknown, not ok",
      info["verdict"] == "unknown", str(info["verdict"]))
check("failed disk check records the reason",
      info.get("disk_error") is not None
      and "disk usage read failed" in info["disk_error"],
      str(info.get("disk_error")))
check("failed disk check flags the run degraded",
      S._degraded_state()["degraded"] is True)
shutil.disk_usage = _orig_disk_usage
# A healthy disk check still returns ok/watch/critical.
info2 = S._disk_info()
check("healthy disk check returns a real verdict",
      info2["verdict"] in ("ok", "watch", "critical"),
      str(info2["verdict"]))
# Failed console-log write -> degraded (no recursion).
_orig_log = S._CONSOLE_LOG
S._CONSOLE_LOG = TMP / "blocker" / "mcp-server.log"
S._DEGRADED["flag"] = False
S._DEGRADED["reasons"] = []
S._server_log("test line that cannot be written")
check("failed console-log write sets degraded without raising",
      S._degraded_state()["degraded"] is True
      and any("console log write failed" in r
              for r in S._degraded_state()["reasons"]))
S._CONSOLE_LOG = _orig_log

print("== E3: honest enum in verdict_status ==")
(TMP / "findings.json").write_text(json.dumps({"findings": [], "runs": []}))
for _s in "ABCDEFG":
    _set_run(_s, status="pending", run_status="not-established",
             startedAt=None, lastProgressAt=None, failure_reason=None)
_set_run("R", status="pending", run_status="not-established",
         startedAt=None, lastProgressAt=None, failure_reason=None)
st = S.verdict_status()
check("verdict_status ok", st.get("status") == "ok")
check("verdict_status carries stage_runs for every stage",
      set(st.get("stage_runs", {}).keys()) == set("ABCDEFG") | {"R"},
      str(st.get("stage_runs", {}).keys()))
check("every run_status is in the honest enum",
      all(r.get("run_status") in S.RUN_STATES
          for r in st["stage_runs"].values()),
      str({s: r.get("run_status")
           for s, r in st["stage_runs"].items()}))
check("verdict_status carries the degraded state",
      "degraded" in st and isinstance(st["degraded"], dict),
      str(st.get("degraded")))
check("gate display shows run_status + no_output_yet",
      "run_status" in st["stage_gate"]
      and "no_output_yet" in st["stage_gate"],
      str(st["stage_gate"].keys()))
check("stage C reports its real state (LIVE when PentAGI answers, DOWN otherwise)",
      st["stages"]["C pentagi_sweep"].startswith(("LIVE", "DOWN"))
      and st["stages"]["deterministic_probe"].startswith("live"))

print("== tool count ==")
_src = Path(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server.py")).read_text()
check("91 MCP tools registered (current contract)",
      _src.count("@mcp.tool()") == 91, str(_src.count("@mcp.tool()")))

print(f"\nRESULT: {passed} passed, {failed} failed")
if __name__ == "__main__":
    sys.exit(1 if failed else 0)
