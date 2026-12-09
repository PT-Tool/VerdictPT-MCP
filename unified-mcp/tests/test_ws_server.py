#!/usr/bin/env python3
"""WS-SERVER tests (2026-11-29): run lifecycle, stop/redirect, waiting state,
retry policy, auth gate, least privilege, the BUGS repros, and the coordinator
change requests. Offline: a temp PIPELINE_DIR, loopback fixtures on port 0, and
TEST-NET addresses. Usage: <hexstrike venv python> tests/test_ws_server.py
"""
import inspect
import json
import shlex
import os
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-ws-server-"))
TARGET = "192.0.2.1"
TGT = "http://192.0.2.1/login"
os.environ["PIPELINE_DIR"] = str(TMP)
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


def reset(S, scope_age_s=3600):
    """Fresh scope (backdated so fixture records written now are current) and empty state."""
    for name in ("findings.json", "stages_state.json", "scope.txt", ".running",
                 ".running.guard", "approvals.log", "findings.json.lock"):
        p = TMP / name
        if p.exists():
            p.unlink()
    for p in (TMP / "runs").glob("*"):
        if p.is_file():
            p.unlink()
    (TMP / "scope.txt").write_text(TARGET + "\n")
    t = time.time() - scope_age_s
    os.utime(TMP / "scope.txt", (t, t))
    data = {"version": 2, "target": TGT,
            "stages": {s: dict(S._new_stage_entry()) for s in S.STAGES}}
    S.save_stage_state(data)


def set_status(S, stage, run_status=None, status=None, reason=None):
    data = S.load_stage_state()
    e = S._normalize_stage_entry(stage, data["stages"][stage])
    if status:
        e["status"] = status
    if run_status:
        e["run_status"] = run_status
    if reason is not None:
        e["failure_reason"] = reason
    data["stages"][stage] = e
    S.save_stage_state(data)


def run():
    import server as S  # noqa: E402
    import context_planning as CP  # noqa: E402

    # ---------------- R10 / E4 / orphans: run_cmd ----------------
    reset(S)
    r = S.run_cmd("sleep 30", 2, stage="B", label="silent")
    check("R10 run_cmd: a timeout is a structured timed_out status",
          r["status"] == "timed_out" and r["timed_out"] and r["timeout_s"] == 2,
          {k: r.get(k) for k in ("status", "timed_out", "timeout_s")})
    marker = "sleep 61.7%d" % os.getpid()
    r = S.run_cmd("(%s & echo spawned; wait)" % marker, 2, stage="C", label="tree")
    left = subprocess.run(["pgrep", "-f", "^%s$" % marker], capture_output=True,
                          text=True).stdout.split()
    check("R10 run_cmd: a timed-out command tree is killed (no orphans)",
          r["status"] == "timed_out" and left == [], {"status": r["status"], "left": left})
    r = S.run_cmd("for i in 1 2 3 4; do echo tick $i; sleep 1; done", 3, stage="C",
                  label="growing")
    check("R6 slow-attempt rule: growing output earns one extension and completes",
          r["status"] == "ok" and r["slow_attempt_extended"], {k: r.get(k) for k in ("status", "slow_attempt_extended")})
    log_text = Path(r["live_log"]).read_text() if r.get("live_log") else ""
    check("E4 live tail: output is streamed to runs/live while the command runs",
          "tick 1" in log_text and "tick 4" in log_text, log_text[:120])

    # ---------------- E4 human Stop kills a running command ----------------
    box = {}
    th = threading.Thread(target=lambda: box.update(
        r=S.run_cmd("sleep 40", 60, stage="D", label="stoppable")))
    th.start()
    time.sleep(1.0)
    killed = S.stop_active_process("D")
    th.join(20)
    check("E4/R7 stop_active_process kills the running command",
          killed == ["stoppable"] and box.get("r", {}).get("status") == "stopped",
          {"killed": killed, "status": box.get("r", {}).get("status")})

    # ---------------- R8 / #17 waiting-for-input ----------------
    reset(S)
    S.proposal("B", "deepeye_scan", TGT, "deepeye_scan %s" % TGT, "test proposal")
    rec = S.stage_run_record("B")
    check("R8 waiting-for-input: a proposal shows the stage waiting for the human",
          rec.get("run_status") == "waiting-for-input"
          and (rec.get("waiting") or {}).get("owner") == "human"
          and "approve" in (rec.get("gate_actions") or []),
          {k: rec.get(k) for k in ("run_status", "waiting", "gate_actions")})
    S.record_progress("B", {"requests_sent": 1})
    rec = S.stage_run_record("B")
    check("R8 waiting-for-input clears once work produces output",
          rec.get("run_status") == "running" and rec.get("waiting") is None,
          {k: rec.get(k) for k in ("run_status", "waiting")})

    # ---------------- R9 elapsed time and output visibility ----------------
    reset(S)
    S.set_stage_run_status("C", "running")
    rec = S.stage_run_record("C")
    check("R9 stage record carries elapsed time and output availability",
          isinstance(rec.get("elapsed_s"), (int, float)) and "output_available" in rec,
          {k: rec.get(k) for k in ("elapsed_s", "output_available")})

    # ---------------- Resume clock: a restored stage is not judged on pre-pause stamps --
    reset(S)
    old = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    data = S.load_stage_state()
    e = S._normalize_stage_entry("E", data["stages"]["E"])
    e.update({"run_status": "paused", "lastProgressAt": old, "startedAt": old})
    data["stages"]["E"] = e
    S.save_stage_state(data)
    S.set_stage_run_status("E", "running")
    check("R3 resume clock: a stage restored from pause is not stalled by old stamps",
          S.check_no_progress("E") is False and S.stage_run_record("E")["run_status"] == "running",
          S.stage_run_record("E").get("run_status"))

    # ---------------- R7 Stop and Redirect (pause_run modes) ----------------
    reset(S)
    r = S.pause_run(session_id="no-such-session", approved=False, mode="stop")
    check("R7 stop: unapproved stop returns a proposal and changes nothing",
          r.get("status") in ("proposal_only", "refused"), r.get("status"))
    r = S.pause_run(session_id="x", approved=True, mode="redirect", note="")
    check("R7 redirect: a redirect without a note is refused",
          r.get("status") == "refused", r)
    set_status(S, "C", run_status="running")
    r = S._human_stop_or_redirect("sess-1", TGT, "stop", "", True)
    check("R7 stop: approved stop marks running stages stopped (terminal)",
          r.get("status") == "ok" and r.get("terminal") is True
          and "C" in r.get("stopped_stages", []), r)
    S.set_stage_run_status("C", "running")
    check("R7 stop is terminal: a stopped stage cannot be set running again",
          S.stage_run_record("C").get("run_status") == "stopped")
    ref = S._stage_state_refusal("C", "hexstrike_tool", TGT, "cmd")
    check("R7 stop: a stopped stage refuses execution with stage-stopped",
          isinstance(ref, dict) and ref.get("code") in ("stage-stopped", "capability-refused"),
          ref)

    # ---------------- R11 retry policy ----------------
    reset(S)
    ent = {"failure_reason": "command timed out after 900s", "attempts": 1}
    check("R11 retry: a transient timeout may be retried",
          S._retry_refusal("B", dict(ent, failure_cause=S.classify_failure(ent["failure_reason"]))) is None)
    ent = {"failure_reason": "login failed for STUDENT", "attempts": 1}
    ref = S._retry_refusal("B", dict(ent, failure_cause=S.classify_failure(ent["failure_reason"])))
    check("R11 retry: a blind retry after an auth failure is refused",
          isinstance(ref, dict) and ref.get("code") == "retry-refused", ref)
    ent = {"failure_reason": "command timed out", "attempts": 4}
    ref = S._retry_refusal("B", dict(ent, failure_cause="timeout"))
    check("R11 retry: the attempt limit stops endless retries",
          isinstance(ref, dict) and ref.get("code") == "retry-limit", ref)
    S.set_stage_run_status("B", "failed", reason="login failed")
    check("R11 failure cause is recorded with the failure",
          S.load_stage_state()["stages"]["B"].get("failure_cause") == "auth",
          S.load_stage_state()["stages"]["B"].get("failure_cause"))

    # ---------------- A2 auth gate and D6 resume after auth fix ----------------
    reset(S)
    orig_load = S._creds.load_target_credentials
    orig_ver = S._load_auth_verification
    try:
        S._creds.load_target_credentials = lambda t: {
            "basic_auth": ("u", "p"), "app_accounts": {}}
        S._load_auth_verification = lambda t: {}
        ref = S._auth_gate_refusal("B", TGT)
        check("A2 auth gate: stored credentials never verified refuse an authenticated stage",
              isinstance(ref, dict) and ref.get("code") == "auth-gate", ref)
        check("A2 auth gate: a non-traffic stage is not refused",
              S._auth_gate_refusal("F", TGT) is None)
        S._load_auth_verification = lambda t: {
            "saved_at": time.time(), "states": {"basic": "Success"}, "reasons": {}}
        check("D6 resume: after a successful auth_verify in this run the gate lets the stage run",
              S._auth_gate_refusal("B", TGT) is None)
        S._load_auth_verification = lambda t: {
            "saved_at": time.time() - 99999999, "states": {"basic": "Success"}}
        check("A2/F-11: a verification from before the scope write counts as absent",
              isinstance(S._auth_gate_refusal("B", TGT), dict))
    finally:
        S._creds.load_target_credentials = orig_load
        S._load_auth_verification = orig_ver

    # ---------------- D6: a successful auth_verify clears an auth-cause retry refusal ----------------
    reset(S)
    S.set_stage_run_status("B", "failed", reason="login failed for STUDENT")
    pre = S._retry_refusal("B", S._normalize_stage_entry("B", S.load_stage_state()["stages"]["B"]))
    S._clear_auth_failure_causes({"basic_auth": "Success", "app:STUDENT": "Success"})
    post = S._retry_refusal("B", S._normalize_stage_entry("B", S.load_stage_state()["stages"]["B"]))
    check("D6 resume: an auth-cause retry is refused until auth verifies, then allowed in the same run",
          isinstance(pre, dict) and pre.get("code") == "retry-refused" and post is None,
          {"pre": pre, "post": post})

    # ---------------- E3 / E2: surfaced write failures ----------------
    reset(S)
    S._note_degraded("ws-server test marker")
    check("E2 degraded: a recorded condition sets the degraded flag",
          S._DEGRADED["flag"] is True)

    # ---------------- #18 least privilege ----------------
    reset(S)
    ref = S._stage_state_refusal("A", "hexstrike_tool", TGT, "cmd")
    check("#18 least privilege: hexstrike_tool (tool:run) is refused in stage A",
          isinstance(ref, dict) and ref.get("code") == "capability-refused", ref)
    reset(S)
    ok_probe = S._check_stage_gate("A", "deterministic_probe", TGT, "GET /", capability="probe:read")
    check("#18 least privilege: a GET probe (probe:read) is allowed in stage A",
          ok_probe is None, ok_probe)
    ref = S._check_stage_gate("A", "deterministic_probe", TGT, "POST /", capability="probe:payload")
    check("#18 least privilege: a payload probe is refused in stage A",
          isinstance(ref, dict) and ref.get("code") == "capability-refused", ref)

    # ---------------- WS-CONTEXT #2: guided tasks refreshed after stage C ----------------
    reset(S)
    for s in ("A", "B"):
        set_status(S, s, status="done", run_status="complete")
    now = datetime.now(timezone.utc).isoformat()
    (TMP / "findings.json").write_text(json.dumps({"version": 1, "findings": [], "runs": [{
        "ts": now, "stage": "C", "tool": "hexstrike_tool", "target": TGT,
        "command": "nuclei -u x", "status": "ok", "summary": "sweep ok",
        "output_path": ""}]}))
    (TMP / "runs" / "manifest.jsonl").write_text(json.dumps({
        "ts": now, "stage": "C", "tool": "nuclei", "target": TGT, "status": "ok",
        "templates_run": S.OPT_NUCLEI_TEMPLATES, "requests_planned": 1000,
        "requests_completed": 1000}) + "\n")
    calls = []
    orig_refresh = CP.refresh_guided_tasks
    CP.refresh_guided_tasks = lambda pdir, target: (calls.append(target) or {"ok": True})
    try:
        r = S.mark_stage_done("C", approved=True)
    finally:
        CP.refresh_guided_tasks = orig_refresh
    check("#6 guided phase: stage C completion refreshes guided tasks",
          r.get("status") in ("ok", "ok-partial") and len(calls) == 1, {"status": r.get("status"), "calls": calls})

    # ---------------- WS-CONTEXT #3 / #4: threat model and graph requests ----------------
    check("#3 threat model accepts code_path",
          "code_path" in inspect.signature(S.generate_threat_model).parameters)
    orig_tm = CP.generate_threat_model
    CP.generate_threat_model = lambda *a, **k: {"status": "refused", "reason": "no docs"}
    try:
        r = S.generate_threat_model(TGT, approved=True)
    finally:
        CP.generate_threat_model = orig_tm
    check("#3 threat model forwards a refused status with its reason",
          r.get("status") == "refused" and r.get("reason") == "no docs", r)
    r = S.build_context_graph(TGT, approved=True, openapi_json="{not json")
    check("#4 graph: an unparseable OpenAPI document is a named refusal, not an empty graph",
          r.get("status") == "refused" and r.get("code") == "openapi-parse-failed", r)
    r = S.build_context_graph(TGT, approved=True, openapi_json="[1,2]")
    check("#4 graph: a non-object OpenAPI document is refused by name",
          r.get("status") == "refused" and r.get("code") == "openapi-not-object", r)
    r = S.build_context_graph(TGT, approved=True, openapi_json="x" * 2000001)
    check("#4 graph: an oversize OpenAPI document is refused before parsing",
          r.get("status") == "refused" and r.get("code") == "openapi-too-large", r)
    seen = {}
    orig_bg = CP.build_context_graph
    def _spy_graph(pdir, target, endpoints=None, repo_info=None, openapi=None):
        seen["openapi"] = openapi
        return orig_bg(pdir, target, endpoints=endpoints, repo_info=repo_info,
                       openapi=openapi)
    CP.build_context_graph = _spy_graph
    try:
        S.build_context_graph(TGT, approved=True,
                              openapi_json=json.dumps({"openapi": "3.0.0", "paths": {}}))
    finally:
        CP.build_context_graph = orig_bg
    check("#4 graph: a valid OpenAPI object is passed to the graph builder",
          isinstance(seen.get("openapi"), dict) and seen["openapi"].get("openapi") == "3.0.0", seen)

    # ---------------- WS-FIX #3: observed_runs ----------------
    reset(S)
    fin = {"stage": "B", "tool": "deepeye", "target": TGT, "title": "X1",
           "finding": "X1", "severity": "low", "poc_status": "unvalidated",
           "evidence": "e", "fingerprint": "fp-x1"}
    S.save_findings({"version": 1, "findings": [dict(fin)], "runs": []})
    t2 = time.time() - 60
    os.utime(TMP / "scope.txt", (t2, t2))
    S.save_findings({"version": 1, "findings": [dict(fin)], "runs": []})
    t3 = time.time() - 30
    os.utime(TMP / "scope.txt", (t3, t3))
    S.save_findings({"version": 1, "findings": [dict(fin)], "runs": []})
    S.save_findings({"version": 1, "findings": [dict(fin)], "runs": []})
    rows = json.loads((TMP / "findings.json").read_text())["findings"]
    check("WS-FIX observed_runs: a finding seen in three runs reports observed_runs == 3 "
          "(a repeat save inside one run does not count again)",
          rows and rows[0].get("observed_runs") == 3, rows[:1])

    # ---------------- WS-VALID S1: server_ip on the probe result ----------------
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), H)
    port = httpd.server_address[1]
    th2 = threading.Thread(target=httpd.serve_forever, daemon=True)
    th2.start()
    try:
        reset(S)
        (TMP / "scope.txt").write_text("127.0.0.1\n")
        _t = time.time() - 3600
        os.utime(TMP / "scope.txt", (_t, _t))
        for s in ("A", "B"):
            set_status(S, s, status="done", run_status="complete")
        r = S.deterministic_probe(target="http://127.0.0.1:%d" % port, path="/x",
                                  stage="C", approved=True)
        check("S1 server_ip: a probe result names the connected address",
              r.get("status") == "ok" and r.get("server_ip") == "127.0.0.1",
              {k: r.get(k) for k in ("status", "server_ip", "reason")})
    finally:
        httpd.shutdown()

    # ---------------- WS-VALID S4: PoC policy refuses the whole import, nothing written ----------------
    reset(S)
    for s_ in ("A", "B", "C", "D"):
        set_status(S, s_, status="done", run_status="complete")
    before = (TMP / "findings.json").read_text() if (TMP / "findings.json").exists() else ""
    bad_poc = {"commands": ["curl -s http://192.0.2.1/x"] * (S._dv.POC_MAX_COMMANDS + 5),
               "output": "x"}
    entry = {"title": "S4 over-long PoC", "severity": "high", "poc_status": "validated",
             "evidence": "e", "stage": "E", "tool": "deterministic_probe",
             "target": TGT, "poc": bad_poc}
    r = S.import_validated_findings(target=TGT,
                                    findings_json=json.dumps([entry]),
                                    approved=True)
    after = (TMP / "findings.json").read_text() if (TMP / "findings.json").exists() else ""
    check("S4 PoC policy: a batch with an over-long PoC is refused and nothing is written",
          r.get("status") == "refused" and r.get("code") == "poc-policy-refused"
          and before == after, {"status": r.get("status"), "code": r.get("code"),
                                "reason": str(r.get("reason"))[:160]})

    # ---------------- Gate key fix: a verified Basic credential passes the A2 gate ----------------
    reset(S)
    orig_creds = S._creds.load_target_credentials
    orig_ver2 = S._load_auth_verification
    try:
        S._creds.load_target_credentials = lambda t: {"basic_auth": ("u", "p"), "app_accounts": {}}
        S._load_auth_verification = lambda t: {"saved_at": time.time(),
                                               "states": {"basic": "Success"}, "reasons": {}}
        check("A2 gate key: a verified Basic credential (states key 'basic') passes the gate",
              S._auth_gate_refusal("B", TGT) is None, S._auth_gate_refusal("B", TGT))
    finally:
        S._creds.load_target_credentials = orig_creds
        S._load_auth_verification = orig_ver2

    # ---------------- WS-AUTH email MFA: tool, waiting state, mailbox in proposal, pending view ----------------
    reset(S)
    check("MFA: mfa_submit_code is registered and approved defaults to false",
          hasattr(S, "mfa_submit_code")
          and inspect.signature(S.mfa_submit_code).parameters["approved"].default is False)
    r = S.mfa_submit_code(target=TGT, role="STUDENT", code="123456")
    check("MFA: without approved=true mfa_submit_code returns a proposal and sends nothing",
          r.get("status") == "proposal" and "123456" not in json.dumps(r),
          {k: str(r.get(k))[:120] for k in ("status", "reason")})
    orig_login = S._creds.attempt_login
    orig_bas = S._creds.basic_auth_state
    orig_creds2 = S._creds.load_target_credentials
    orig_mb = S._creds._mailbox_config
    orig_mbs = S._creds.mailbox_read_summary
    try:
        S._creds.load_target_credentials = lambda t: {"basic_auth": None,
                                                      "app_accounts": {"STUDENT": ("a@b.test", "p")}}
        S._creds.basic_auth_state = lambda t: {"state": "Unverified", "evidence": "", "reason": None}
        S._creds.attempt_login = lambda t, role, timeout=120: {
            "ok": False, "status": "waiting-for-input", "reason": "mfa-code-required",
            "evidence": "one-time code requested by email"}
        r = S.auth_verify(target=TGT, role="STUDENT", approved=True)
        check("MFA: a login waiting for the emailed code is the visible state waiting-for-input "
              "with reason mfa-code-required (never Failed)",
              (r.get("states") or {}).get("app:STUDENT") == "waiting-for-input"
              and (r.get("reasons") or {}).get("app:STUDENT") == "mfa-code-required",
              {k: r.get(k) for k in ("states", "reasons")})
        S._creds._mailbox_config = lambda t: {"host": "imap.test"}
        S._creds.mailbox_read_summary = lambda t, role="": "MAILBOX-READ-SUMMARY-TEST"
        p = S.auth_verify(target=TGT, role="STUDENT", approved=False)
        check("MFA: the auth_verify approval proposal includes the mailbox read summary when a mailbox is configured",
              p.get("status") == "proposal_only"
              and "MAILBOX-READ-SUMMARY-TEST" in json.dumps(p.get("mailbox_read", {})),
              {k: str(p.get(k))[:120] for k in ("status", "mailbox_read")})
        a = S.auth_status(target=TGT)
        check("MFA: auth_status exposes mfa_pending with no code or secret",
              isinstance(a.get("mfa_pending"), dict) and "123456" not in json.dumps(a),
              {k: str(a.get(k))[:120] for k in ("mfa_pending",)})
    finally:
        S._creds.attempt_login = orig_login
        S._creds.basic_auth_state = orig_bas
        S._creds.load_target_credentials = orig_creds2
        S._creds._mailbox_config = orig_mb
        S._creds.mailbox_read_summary = orig_mbs

    # ---------------- Regression (coordinator, test_phase5 step 16): completed stages stay complete ----------------
    reset(S)
    for s_ in S.STAGES:
        set_status(S, s_, status="done", run_status="complete")
    S._check_stage_gate("E", "validate_finding", TGT, "validate E")
    check("regression: a later stage tool call on a completed stage keeps run_status complete",
          S.stage_run_record("E").get("run_status") == "complete",
          S.stage_run_record("E").get("run_status"))
    S.set_stage_run_status("E", "failed", reason="probe error")
    check("regression: a genuinely failed stage after completion is still shown as failed",
          S.stage_run_record("E").get("run_status") == "failed",
          S.stage_run_record("E").get("run_status"))
    # Restore the gate as well: a failed stage drops status done -> pending
    # (2026-11-30 fix), so restoring only run_status left E never evaluated.
    set_status(S, "E", status="done", run_status="complete")
    _d = S.load_stage_state()
    _d["stages"]["F"]["progressCounters"] = {"findings_triaged": 0}   # triage ran on zero findings (R15)
    S.save_stage_state(_d)
    (TMP / "findings.json").write_text(json.dumps({"version": 1, "findings": [], "runs": []}))
    state_file = TMP / "gen_state.json"
    state_file.write_text(json.dumps(S.load_stage_state()))
    gen = subprocess.run(
        [sys.executable, "-I", str(UNIFIED_MCP.parent / "report" / "generate_report.py"),
         "--findings", str(TMP / "findings.json"), "--target", TGT,
         "--stage-state", str(state_file), "--out-dir", str(TMP / "gen_out"),
         "--require-terminal"], capture_output=True, text=True, timeout=300)
    gsum = None
    for ln in gen.stdout.splitlines():
        if ln.startswith("REPORT_JSON:"):
            gsum = json.loads(ln[len("REPORT_JSON:"):])
    check("regression: generate_report --require-terminal reaches a complete run after a completed stage is touched",
          gen.returncode == 0 and gsum and gsum.get("run_state") == "complete",
          {"rc": gen.returncode, "run_state": (gsum or {}).get("run_state"), "stderr": gen.stderr[-160:]})

    # ---------------- Query-string targets (coordinator regression, 2026-11-29) ----------------
    class QH(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"q-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    qhttpd = HTTPServer(("127.0.0.1", 0), QH)
    qport = qhttpd.server_address[1]
    threading.Thread(target=qhttpd.serve_forever, daemon=True).start()
    try:
        reset(S)
        (TMP / "scope.txt").write_text("127.0.0.1\n")
        _t = time.time() - 3600
        os.utime(TMP / "scope.txt", (_t, _t))
        for s_ in ("A", "B"):
            set_status(S, s_, status="done", run_status="complete")
        qtarget = "http://127.0.0.1:%d/search?q=0&x=1" % qport
        check("query fix: the parser accepts ?, = and & in the query part",
              S._target_parts(qtarget) == ("http", "127.0.0.1", qport), S._target_parts(qtarget))
        r = S.deterministic_probe(target=qtarget, stage="C", approved=True)
        check("query fix: deterministic_probe on a query-string URL is not refused as a parse "
              "error; the approved probe returns the response",
              r.get("status") == "ok" and r.get("status_code") == 200
              and "could not parse" not in str(r.get("reason", "")),
              {k: r.get(k) for k in ("status", "status_code", "reason")})
        check("query fix: BUG-S1 userinfo URL is still refused by the parser and by scope",
              S._target_parts("http://127.0.0.1:%d@127.0.0.2:%d/x" % (qport, qport)) is None
              and S.target_in_scope("http://127.0.0.1:%d@127.0.0.2:%d/x" % (qport, qport))[0] is False)
        _q = "http://127.0.0.1:%d/search?q=0" % qport
        r = S.hexstrike_tool(tool="nuclei", target=_q, approved=False,
                             stage="C", extra_args="-u %s" % _q)
        check("query fix: the hexstrike command carries the shell-quoted query-string target",
              r.get("status") == "proposal_only" and shlex.quote(_q) in json.dumps(r),
              {k: str(r.get(k))[:160] for k in ("status", "command")})
        r = S.hexstrike_tool(tool="nuclei", target="http://127.0.0.1:%d;rm -rf /" % qport,
                             approved=False, stage="C")
        check("query fix: '; rm' in the target is still refused",
              r.get("status") == "refused", r.get("status"))
        r = S.hexstrike_tool(tool="nuclei", target=qtarget, extra_args="-severity high; rm -rf /",
                             approved=False, stage="C")
        check("query fix: '; rm' in extra_args is still refused",
              r.get("status") == "refused", r.get("status"))
        eps = json.dumps([{"url": "http://127.0.0.1:%d/search?q=%d" % (qport, i), "method": "GET"}
                          for i in range(700)])
        r = S.deterministic_probe(target="http://127.0.0.1:%d" % qport, endpoints=eps,
                                  stage="C", approved=True)
        check("query fix: a 700-URL bulk probe with query strings is not refused "
              "(stage C velocity cap is 1500 per window)",
              r.get("status") == "ok" and r.get("live_count") == 700,
              {k: r.get(k) for k in ("status", "live_count", "dead_count", "reason")})
    finally:
        qhttpd.shutdown()

    # ---------------- BUGS repros: every BUG- line must pass ----------------
    res = subprocess.run([sys.executable, "-I", str(UNIFIED_MCP / "tests" / "test_ws_bugs.py")],
                         capture_output=True, text=True, timeout=900)
    lines = [ln for ln in res.stdout.splitlines() if ln.startswith(("PASS: BUG-", "FAIL: BUG-"))]
    failed = [ln for ln in lines if ln.startswith("FAIL: BUG-")]
    check("BUGS repros: every BUG- repro in test_ws_bugs.py passes (%d checked)" % len(lines),
          lines and not failed, failed[:4])


if __name__ == "__main__":
    try:
        run()
    finally:
        print("\nWS SERVER TEST: %d passed, %d failed" % (PASS, FAIL))
    sys.exit(1 if FAIL else 0)
