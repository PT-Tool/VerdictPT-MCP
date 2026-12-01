#!/usr/bin/env python3
"""Readiness blockers for unified-mcp/server.py (2026-11-29): P1, P2, P4, P5,
P6, P7, T3, T4. Offline: a temp PIPELINE_DIR, TEST-NET addresses only, no
network. Usage: <hexstrike venv python> tests/test_readiness_server.py
"""
import json
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-readiness-"))
TARGET = "192.0.2.1"
os.environ["PIPELINE_DIR"] = str(TMP)
os.environ.pop("VERDICT_PROVE_TIMEOUT_MAX", None)
(TMP / "runs").mkdir()
sys.path.insert(0, str(UNIFIED_MCP))

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS: %s" % name)
    else:
        FAIL += 1
        print("FAIL: %s :: %s" % (name, str(extra)[:300]))


def reset_files(scope_mtime=None):
    """Fresh scope + empty state for every block."""
    for name in ("findings.json", "stages_state.json", "scope.txt", ".running",
                 "approvals.log"):
        p = TMP / name
        if p.exists():
            p.unlink()
    for p in (TMP / "runs").glob("*"):
        if p.is_file():
            p.unlink()
    (TMP / "scope.txt").write_text(TARGET + "\n")
    if scope_mtime is not None:
        os.utime(TMP / "scope.txt", (scope_mtime, scope_mtime))


def run():
    import server as S  # noqa: E402

    # ---------------- P4: silent data loss ----------------
    reset_files()
    S._DEGRADED["flag"] = False
    S._DEGRADED["reasons"] = []
    corrupt = "{corrupt findings"
    (TMP / "findings.json").write_text(corrupt)
    check("P4: save_findings refuses over a corrupt findings.json (returns False)",
          S.save_findings({"version": 1, "findings": [], "runs": []}) is False)
    check("P4: the corrupt findings.json is left byte-for-byte",
          (TMP / "findings.json").read_text() == corrupt)
    try:
        S.append_run("A", "t", TARGET, "cmd", "ok", "summary")
        raised = False
    except S.StateWriteRefused:
        raised = True
    check("P4: append_run raises StateWriteRefused instead of dropping the record",
          raised)
    check("P4: append_run left the corrupt file untouched",
          (TMP / "findings.json").read_text() == corrupt)
    copies = sorted((TMP).glob("findings.json.corrupt-*"))
    check("P4: one dated copy kept (repeated refusals do not duplicate it)",
          len(copies) == 1, [c.name for c in copies])
    check("P4: the copy name carries a microsecond stamp",
          bool(copies) and len(copies[0].name.split("-")[-1]) == 6,
          [c.name for c in copies])
    check("P4: the copy holds the original corrupt bytes",
          bool(copies) and copies[0].read_text() == corrupt)

    reset_files()
    S.save_findings({"version": 1, "findings": [], "runs": []})
    check("P4: a clean findings.json is still written normally",
          (TMP / "findings.json").exists()
          and json.loads((TMP / "findings.json").read_text())["findings"] == [])

    reset_files()
    (TMP / "stages_state.json").write_text("{bad stage state")
    try:
        S.save_stage_state(S._default_stage_state(TARGET))
        raised = False
    except S.StateWriteRefused:
        raised = True
    check("P4: save_stage_state refuses over an unreadable stages_state.json",
          raised)
    check("P4: the unreadable stage state is left untouched",
          (TMP / "stages_state.json").read_text() == "{bad stage state")

    reset_files()
    auth_file = S.AUTH_VERIFICATION_FILE
    auth_file.parent.mkdir(parents=True, exist_ok=True)
    auth_file.write_text("{bad auth record")
    check("P4: _save_auth_verification refuses over an unreadable record (False)",
          S._save_auth_verification(TARGET, {"states": {"basic": "Success"}}) is False)
    check("P4: the unreadable auth record is left untouched",
          auth_file.read_text() == "{bad auth record")

    # ---------------- P5: fail closed ----------------
    reset_files()
    real_cur = S._ctx.current_session
    S._ctx.current_session = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
    try:
        gate = S._check_stage_gate("A", "t", TARGET, "cmd")
    finally:
        S._ctx.current_session = real_cur
    check("P5: pause gate fails CLOSED when pause state cannot be read",
          isinstance(gate, dict) and gate.get("code") == "pause-state-unreadable",
          gate)

    reset_files()
    S._ctx.current_session = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
    try:
        fence_raised = False
        try:
            S._pause_fence_hold("C", "done", "how", None, None)
        except S.StateWriteRefused:
            fence_raised = True
    finally:
        S._ctx.current_session = real_cur
    check("P5: pause fence fails CLOSED (refuses the completion) when state is unreadable",
          fence_raised)

    reset_files()
    S._ctx.current_session = lambda *a, **k: {"session_id": "sess-p5"}
    S._ctx.load_session = lambda *a, **k: {"status": "paused"}
    st = S._default_stage_state(TARGET)
    st["stages"]["C"]["run_status"] = "paused"
    st["stages"]["C"]["status"] = "pending"
    S.save_stage_state(st)
    held = S._held_completions_path("sess-p5")
    held.write_text("[ broken held list")
    try:
        held_raised = False
        try:
            S._pause_fence_hold("C", "done", "how", None, None)
        except S.StateWriteRefused:
            held_raised = True
    finally:
        S._ctx.current_session = real_cur
    check("P4: an unreadable paused-completions file refuses the held write",
          held_raised)
    check("P4: the unreadable paused-completions file is left untouched",
          held.read_text() == "[ broken held list")
    S._ctx.current_session = real_cur

    reset_files()
    lock = S.LOCK_FILE
    lock.write_text("{not a lock")
    ok_lock, msg = S.acquire_lock("A", "t")
    check("P5: an unreadable run lock refuses (fail closed)",
          ok_lock is False and "unreadable" in msg, msg)
    check("P5: the unreadable run lock is left in place",
          lock.read_text() == "{not a lock")
    lock.write_text(json.dumps({"stage": "B", "tool": "x", "pid": 999999999}))
    ok_lock, msg = S.acquire_lock("A", "t")
    check("P5: a lock whose pid is gone is stale and may be taken",
          ok_lock is True, msg)
    S.release_lock()

    # ---------------- P1: approval gate ----------------
    reset_files()
    S._redamon_api_login_with_heal = lambda: (object(), 200, False)
    S._redamon_recon_state = lambda opener, pid: (200, {"status": "completed"})
    r = S.redamon_recon_status("pid-p1")
    st_after = S.load_stage_state()["stages"]["A"]["status"]
    check("P1: redamon_recon_status completed + unapproved returns a pending-approval note",
          "completed_pending_approval" in r, sorted(r.keys()))
    check("P1: redamon_recon_status completed + unapproved does NOT mark stage A done",
          st_after == "pending", st_after)
    r_run = S.run_config(run_id="run-p1", action="RECORD")
    check("P1: run_config action='RECORD' (case) is still gated by approval",
          r_run.get("status") == "proposal_only", r_run)
    check("P1: the gated run_config call wrote no config record",
          not any((TMP / "runs").glob("*run-p1*")))
    r_col = S.collaborator_callbacks(target=TARGET, run_id="run-p1",
                                     evidence='{"token": "t1"}')
    check("P1: collaborator_callbacks evidence write is gated by approval",
          r_col.get("status") == "proposal_only", r_col)
    r_list = S.collaborator_callbacks(target=TARGET, run_id="run-p1")
    check("P1: collaborator_callbacks read (no evidence) stays ungated",
          r_list.get("status") == "ok", r_list)

    # ---------------- P2: stage order ----------------
    reset_files()
    st = S._default_stage_state(TARGET)
    for s in ("A", "B"):
        st["stages"][s]["status"] = "done"
    S.save_stage_state(st)
    check("P2: stage C may run once A and B are done",
          S.stage_gate("C")[0] is True)
    check("P2: stage E is refused while C and D are pending",
          S.stage_gate("E")[0] is False and S.stage_gate("E")[1] == ["C", "D"])
    rE = S.hexstrike_tool("nmap", TARGET, stage="E", approved=True)
    check("P2: hexstrike_tool at stage E is refused before C and D",
          rE.get("status") == "refused" and "C" in rE.get("missing_stages", []), rE.get("status"))

    # ---------------- P6: stale evidence ----------------
    reset_files(scope_mtime=time.mktime((2026, 6, 1, 0, 0, 0, 0, 0, -1)))
    old_ts = "2026-03-01T00:00:00+00:00"
    new_ts = "2026-07-01T00:00:00+00:00"
    S.save_findings({"version": 1, "target": TARGET, "findings": [
        {"stage": "B", "target": TARGET, "finding": "legacy B candidate",
         "url": "http://192.0.2.1/", "severity": "low"}], "runs": []})
    (TMP / "findings.json").write_text(json.dumps({"version": 1, "findings": [
        {"stage": "B", "target": TARGET, "finding": "legacy B candidate",
         "url": "http://192.0.2.1/", "severity": "low"}],
        "runs": [{"ts": old_ts, "stage": "B", "tool": "deepeye_scan",
                  "target": TARGET, "command": "x", "status": "ok",
                  "summary": "old run", "output_path": ""}]}))
    has_old, _d, _h = S._stage_evidence("B", TARGET)
    check("P6: a previous run's record (and an unstamped finding) is not current evidence",
          has_old is False, (has_old, _d))
    S.save_findings({"version": 1, "findings": [
        {"stage": "B", "target": TARGET, "finding": "this-run candidate",
         "url": "http://192.0.2.1/", "severity": "low"}],
        "runs": [{"ts": new_ts, "stage": "B", "tool": "deepeye_scan",
                  "target": TARGET, "command": "x", "status": "ok",
                  "summary": "new run", "output_path": ""}]})
    has_new, _d, _h = S._stage_evidence("B", TARGET)
    check("P6: a record written after the current run started IS current evidence",
          has_new is True, (has_new, _d))
    stamped = [f for f in json.loads((TMP / "findings.json").read_text())["findings"]
               if f.get("finding") == "this-run candidate"]
    check("P6: a finding new since the last save is stamped with seen_at",
          bool(stamped) and "seen_at" in stamped[0], stamped)
    S.save_findings(json.loads((TMP / "findings.json").read_text()))
    again = [f for f in json.loads((TMP / "findings.json").read_text())["findings"]
             if f.get("finding") == "this-run candidate"]
    check("P6: re-saving keeps the original seen_at stamp",
          again and again[0]["seen_at"] == stamped[0]["seen_at"])

    # ---------------- P7: executed coverage ----------------
    sample = (
        '[INF] Templates loaded for current scan: 1\n'
        '{"duration":"0:00:00","errors":"0","hosts":"1","matched":"0",'
        '"percent":"100","requests":"1","rps":"3","startedAt":"2026-11-29T15:41:05Z",'
        '"templates":"1","total":"1"}\n'
        '[INF] Scan completed in 278.115681ms. No results found.\n')
    parsed = S._parse_nuclei_stats(sample)
    check("P7: nuclei -stats-json line parses to planned/completed requests",
          parsed == {"requests_planned": 1, "requests_completed": 1,
                     "executed_percent": 100.0}, parsed)
    partial_line = sample.replace('"requests":"1"', '"requests":"40"').replace(
        '"total":"1"', '"total":"100"')
    parsed2 = S._parse_nuclei_stats(partial_line)
    check("P7: a partly executed sweep reports its executed percentage",
          parsed2 and parsed2["executed_percent"] == 40.0, parsed2)
    check("P7: no stats line means coverage is unmeasured (None), never assumed",
          S._parse_nuclei_stats("[INF] Templates loaded for current scan: 9") is None)

    def manifest(rows):
        (TMP / "runs" / "manifest.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows) + "\n")

    base_row = {"ts": new_ts, "stage": "C", "tool": "hexstrike_tool",
                "target": TARGET, "serving_stage": "C", "status": "ok",
                "templates_run": 14065}
    reset_files(scope_mtime=time.mktime((2026, 6, 1, 0, 0, 0, 0, 0, -1)))
    manifest([dict(base_row)])
    v = S._stage_coverage_check("C", TARGET)
    check("P7: loaded templates with NO executed stats is partial, never ok",
          v[0] == "partial" and "not measured" in v[1], v)
    manifest([dict(base_row, requests_planned=100, requests_completed=100)])
    v = S._stage_coverage_check("C", TARGET)
    check("P7: 100% executed is ok", v[0] == "ok", v)
    manifest([dict(base_row, requests_planned=100, requests_completed=60)])
    v = S._stage_coverage_check("C", TARGET)
    check("P7: 60% executed is partial with the shortfall named",
          v[0] == "partial" and "60 of 100" in v[1], v)
    manifest([dict(base_row, requests_planned=0, requests_completed=0)])
    v = S._stage_coverage_check("C", TARGET)
    check("P7: zero planned requests is partial (coverage unproven)",
          v[0] == "partial", v)
    manifest([dict(base_row, ts=old_ts, requests_planned=100, requests_completed=100)])
    v = S._stage_coverage_check("C", TARGET)
    check("P6/P7: a previous run's sweep row is not current coverage",
          v[0] == "refuse", v)
    # the sweep command carries -stats-json (approved=False = proposal only, no traffic)
    reset_files()
    st = S._default_stage_state(TARGET)
    st["stages"]["A"]["status"] = "done"
    st["stages"]["B"]["status"] = "done"
    S.save_stage_state(st)
    prop = S.hexstrike_tool("nuclei", TARGET, stage="C", approved=False)
    check("P7: nuclei sweep command requests -stats-json",
          "-stats-json" in json.dumps(prop), json.dumps(prop)[:200])

    # ---------------- T3: disk status follows the verdict ----------------
    real_disk = S._disk_info
    S._disk_info = lambda: {"disk": {}, "docker": {}, "verdict": "unknown",
                            "disk_error": "boom", "docker_error": None}
    try:
        d_unknown = S.disk_status()
    finally:
        S._disk_info = real_disk
    check("T3: disk_status with an unknown verdict is NOT status ok",
          d_unknown.get("status") == "degraded" and d_unknown.get("verdict") == "unknown",
          d_unknown.get("status"))
    S._disk_info = lambda: {"disk": {}, "docker": {}, "verdict": "ok",
                            "disk_error": None, "docker_error": None}
    try:
        d_ok = S.disk_status()
    finally:
        S._disk_info = real_disk
    check("T3: disk_status with a known verdict is status ok", d_ok.get("status") == "ok")

    # ---------------- T4: prove timeouts and reason codes ----------------
    check("T4: the prove timeout ceiling defaults to 900 s (was a hardcoded 300)",
          S._prove_timeout_ceiling() == 900 and S.PROVE_TIMEOUT_MAX_S == 900,
          S._prove_timeout_ceiling())
    os.environ["VERDICT_PROVE_TIMEOUT_MAX"] = "1200"
    check("T4: VERDICT_PROVE_TIMEOUT_MAX raises the ceiling", S._prove_timeout_ceiling() == 1200)
    os.environ["VERDICT_PROVE_TIMEOUT_MAX"] = "5"
    check("T4: the ceiling is floored at 30 s", S._prove_timeout_ceiling() == 30)
    os.environ["VERDICT_PROVE_TIMEOUT_MAX"] = "999999"
    check("T4: the ceiling is capped at 3600 s", S._prove_timeout_ceiling() == 3600)
    os.environ["VERDICT_PROVE_TIMEOUT_MAX"] = "not-a-number"
    check("T4: a bad VERDICT_PROVE_TIMEOUT_MAX falls back to 900",
          S._prove_timeout_ceiling() == 900)
    os.environ.pop("VERDICT_PROVE_TIMEOUT_MAX", None)
    check("T4: a step timeout is reason-coded step-timeout",
          S._prove_reason_code([{"error": "probe error: timed out"}], "not-proven")
          == "step-timeout")
    check("T4: a step error is reason-coded step-error",
          S._prove_reason_code([{"error": "probe error: connection refused"}], "not-proven")
          == "step-error")
    check("T4: a proven result is reason-coded proven",
          S._prove_reason_code([{"status": 200}], "proven") == "proven")
    check("T4: a clean run with no proof is reason-coded not-proven",
          S._prove_reason_code([{"status": 200}], "not-proven") == "not-proven")
    check("T4: every reason code is in the enum",
          all(S._prove_reason_code(r, e) in S.PROVE_REASON_CODES
              for r, e in (([{"error": "timed out"}], "x"), ([{"error": "e"}], "x"),
                           ([{}], "proven"), ([{}], "not-proven"))))


    # ---------------- P3/H9: the generator decides the terminal state first ----------------
    reset_files()
    st = S._default_stage_state(TARGET)
    for s_ in S.STAGES:
        if s_ != "R":
            st["stages"][s_]["status"] = "done"
    S.save_stage_state(st)
    prop_r = S.generate_report(target=TARGET, approved=False)
    check("P3/H9: the report proposal shows --require-terminal",
          "--require-terminal" in json.dumps(prop_r), json.dumps(prop_r)[:160])
    captured = {}

    def fake_run_refused(cmd, timeout, cwd=None, env_extra=None):
        captured["cmd"] = cmd
        return {"ok": False, "rc": 3, "output": "REPORT_JSON:" + json.dumps({
            "status": "refused", "run_state": "partial", "terminal": False,
            "reason": "run is not terminal-complete (partial)"})}
    real_run = S.run_cmd
    S.run_cmd = fake_run_refused
    try:
        r_ref = S.generate_report(target=TARGET, approved=True)
    finally:
        S.run_cmd = real_run
    check("P3/H9: a non-terminal run is refused, with run_state reported",
          r_ref.get("status") == "refused" and r_ref.get("run_state") == "partial", r_ref)
    check("P3/H9: the executed generator command carried --require-terminal",
          "--require-terminal" in captured.get("cmd", ""), captured.get("cmd", "")[:160])
    check("P3/H9: a refused run leaves stage R pending",
          S.load_stage_state()["stages"]["R"]["status"] == "pending")

    def fake_run_unconfirmed(cmd, timeout, cwd=None, env_extra=None):
        return {"ok": True, "rc": 0, "output": "REPORT_JSON:" + json.dumps({
            "status": "ok", "report_path": "/nonexistent/r.html",
            "run_state": "complete", "terminal": False})}
    S.run_cmd = fake_run_unconfirmed
    try:
        r_unc = S.generate_report(target=TARGET, approved=True)
    finally:
        S.run_cmd = real_run
    check("P3/H9: a report whose generator did not confirm a terminal run is not accepted",
          r_unc.get("status") == "refused" and r_unc.get("terminal") is False, r_unc)

    # ---------------- T4: evidence taxonomy ----------------
    check("T4: an upper-case 'PROVEN' is not normalized to proven",
          S._prove_reason_code([{}], "PROVEN") == "not-proven")
    check("T4: the taxonomy's own 'proven' still reason-codes as proven",
          S._prove_reason_code([{}], S._dv.PROVEN_LEVEL) == "proven")
    check("T4: an unknown evidence level is not-established, never proven",
          S._dv.normalize_evidence_level("trust-me") == "not-established")

    # ---------------- T5: nikto per-run UPDATES=no overlay ----------------
    reset_files()
    st = S._default_stage_state(TARGET)
    st["stages"]["A"]["status"] = "done"
    st["stages"]["B"]["status"] = "done"
    S.save_stage_state(st)
    prop_n = S.hexstrike_tool("nikto", TARGET, stage="C", approved=False)
    check("T5: the nikto proposal names the per-run UPDATES=no config",
          "nikto -config" in json.dumps(prop_n) and "UPDATES=no" in json.dumps(prop_n),
          json.dumps(prop_n)[:200])

    import urllib.request as _ur
    real_urlopen = _ur.urlopen
    real_detect = S._creds.detect_basic_auth
    real_nkconf = S._creds.nikto_config_for_run
    sent, seen_cfg = [], {}

    class _Resp:
        def __init__(self, body=b'{"success": true, "output": ""}', status=200):
            self._b = body
            self.status = status

        def read(self):
            return self._b

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None, **kw):
        if isinstance(req, str):           # the /health probe: report up, no traffic
            return _Resp(b"", 200)
        cmd = json.loads(req.data.decode())["command"]
        sent.append(cmd)
        if cmd.startswith("nikto -config "):
            path = cmd.split()[2]
            seen_cfg["path"] = path
            seen_cfg["exists"] = os.path.exists(path)
            if seen_cfg["exists"]:
                seen_cfg["text"] = open(path).read()
                seen_cfg["mode"] = oct(os.stat(path).st_mode & 0o777)
        return _Resp()

    real_vdom = S._verified_domain_check_scope

    def run_nikto():
        # The verified-domain check needs a scope classification file; this test
        # is about the nikto overlay, so the classification step is stubbed here.
        _ur.urlopen = fake_urlopen
        S._verified_domain_check_scope = lambda url, purpose, fallback_target="": {
            "allowed": True, "reason": "test: classification stubbed"}
        try:
            return S.hexstrike_tool("nikto", TARGET, stage="C", approved=True)
        finally:
            _ur.urlopen = real_urlopen
            S._verified_domain_check_scope = real_vdom
            S._creds.detect_basic_auth = real_detect
            S._creds.nikto_config_for_run = real_nkconf

    S._creds.detect_basic_auth = lambda t, **k: {"challenged": False, "realm": None, "evidence": "test"}
    r_nk = run_nikto()
    check("T5: an approved no-auth nikto run sends a -config overlay that sets UPDATES=no",
          seen_cfg.get("exists") and "UPDATES=no" in seen_cfg.get("text", ""),
          (r_nk.get("status"), seen_cfg, sent[:1]))
    check("T5: the overlay lives under PIPELINE_DIR/runs and is 0600",
          seen_cfg.get("path", "").startswith(str(TMP / "runs"))
          and seen_cfg.get("mode") == "0o600", seen_cfg)
    check("T5: the overlay is deleted after the run",
          bool(seen_cfg.get("path")) and not os.path.exists(seen_cfg["path"]))

    sent.clear(); seen_cfg.clear()
    S._creds.detect_basic_auth = lambda t, **k: {"challenged": True, "realm": "app", "evidence": "401"}
    r_guard = run_nikto()
    check("T5/guard: a Basic-auth target still refuses nikto with no command sent",
          r_guard.get("status") == "refused" and "auth guard" in r_guard.get("reason", "")
          and not sent, (r_guard.get("status"), sent[:1]))
    check("T5/guard: no overlay is created for a guard-refused run", not seen_cfg)

    sent.clear(); seen_cfg.clear()
    def no_default_config(target, out_path, actor=None):
        raise ValueError("default nikto config is missing")
    S._creds.nikto_config_for_run = no_default_config
    S._creds.detect_basic_auth = lambda t, **k: {"challenged": False, "realm": None, "evidence": "test"}
    r_val = run_nikto()
    check("T5: a missing default nikto config refuses the run (no stock-config fallback)",
          r_val.get("status") == "refused" and "stock config" in r_val.get("reason", ""), r_val)
    check("T5: no nikto command is sent when the config is refused", not sent)

    # ---------------- P5: the server's degraded record is the shared writer ----------------
    reset_files()
    S._DEGRADED["flag"] = False
    S._DEGRADED["reasons"] = []
    (TMP / "stages_state.json").write_text("{bad stage state for degraded test")
    S.load_stage_state()
    rows = S._load_degraded()
    check("P5: an unreadable stage state is persisted to runs/degraded.json",
          any("stages_state.json" in str(r.get("reason", "")) for r in rows), rows)
    (TMP / "runs" / "degraded.json").write_text("[{corrupt degraded rows")
    S._note_degraded("probe-after-corrupt-degraded")
    kept = list((TMP / "runs").glob("degraded.json.corrupt-*"))
    check("P5: a corrupt runs/degraded.json is kept with its bytes, not overwritten",
          len(kept) == 1 and kept[0].read_text() == "[{corrupt degraded rows",
          [k.name for k in kept])
    check("P5: the new degraded row is written after the corrupt file is kept",
          any("probe-after-corrupt-degraded" in str(r.get("reason", ""))
              for r in json.loads((TMP / "runs" / "degraded.json").read_text())))

if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print("READINESS SERVER TEST: %d passed, %d failed" % (PASS, FAIL))
    sys.exit(1 if FAIL else 0)
