#!/usr/bin/env python3
"""BUGS workstream (2026-11-29): reproduction tests for the hidden-bug hunt.

Each BUG-* check asserts the CORRECT behaviour. On the code as it stood when
this file was written, the BUG-* checks FAIL: that failure is the reproduction.
The owning workstream fixes the code and the check turns green. PASS-GUARD
checks assert behaviour that is already correct and must keep passing.

Offline and loopback only: 127.0.0.1 is the in-scope host, 127.0.0.2 is an
out-of-scope host that only records what reaches it. Temp PIPELINE_DIR. This
file never contacts a real host.

Exit code: 1 while any BUG-* or PASS-GUARD check fails (an open bug), else 0.
Usage: <hexstrike venv python> -I tests/test_ws_bugs.py
"""
import base64
import json
import multiprocessing as mp
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
REPO = UNIFIED_MCP.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-bugs-"))
(TMP / "runs").mkdir()
os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(UNIFIED_MCP))

PASS = 0
FAIL = 0
BUG_OPEN = []


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS: %s" % name)
    else:
        FAIL += 1
        if name.startswith("BUG-"):
            BUG_OPEN.append(name.split(" ")[0])
        print("FAIL: %s :: %s" % (name, str(extra)[:300]))


class Recorder:
    """Loopback HTTP(S) server that records every request it receives."""

    def __init__(self, host, tls=None, redirect_location=None):
        self.hits = []
        self.challenge = None  # set to an exact Authorization value to require Basic
        hits = self.hits
        recorder = self

        class H(BaseHTTPRequestHandler):
            def _rec(self):
                hits.append({"method": self.command, "path": self.path,
                             "auth": self.headers.get("Authorization"),
                             "cookie": self.headers.get("Cookie")})
                want = recorder.challenge
                if want and self.headers.get("Authorization") != want:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="ws-bugs"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if redirect_location and self.path.startswith("/redir"):
                    self.send_response(302)
                    self.send_header("Location", redirect_location)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _rec
            do_POST = _rec
            do_HEAD = _rec

            def log_message(self, *a):
                pass

        self.srv = ThreadingHTTPServer((host, 0), H)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*tls)
            self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def make_cert():
    key, crt = TMP / "key.pem", TMP / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(crt), "-days", "2",
                    "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1"],
                   check=True, capture_output=True)
    return str(crt), str(key)


def reset(S, scope_lines=("127.0.0.1",)):
    for name in ("findings.json", "stages_state.json", "scope.txt",
                 ".target-basic-auth-127_0_0_1.env",
                 ".target-replay-session-127_0_0_1.json",
                 ".target-settings.json", "approvals.log"):
        p = TMP / name
        if p.exists():
            p.unlink()
    for p in (TMP / "runs").glob("*"):
        if p.is_file():
            p.unlink()
    if S.LOCK_FILE.exists():
        S.LOCK_FILE.unlink()
    (TMP / "scope.txt").write_text("\n".join(scope_lines) + "\n")


def write_stages(done=("A", "B")):
    stages = {s: {"status": "done", "run_status": "complete"} for s in done}
    (TMP / "stages_state.json").write_text(json.dumps(
        {"version": 2, "target": "127.0.0.1", "stages": stages}))


def _append_worker(tag, n):
    import server as W  # forked child: inherits the parent's imported module
    for i in range(n):
        W.append_run("C", "hexstrike_tool", "127.0.0.1", "%s-%d" % (tag, i),
                     "ok", "s", "")


def run():
    import server as S
    import target_credentials as C
    from mcp.server.fastmcp.tools import Tool

    h_in = Recorder("127.0.0.1")
    h_out = Recorder("127.0.0.2")          # out of scope; records only
    h_tls = Recorder("127.0.0.1", tls=make_cert())
    P1, P2, PT = h_in.port, h_out.port, h_tls.port

    # ---------------- 1. Scope escape (owner: SERVER) ----------------
    reset(S)
    ok, _ = S.target_in_scope("http://127.0.0.1:%d/x" % P1)
    check("PASS-GUARD: plain in-scope host is authorized", ok is True, ok)
    ok, _ = S.target_in_scope("http://127.0.0.2:%d/x" % P2)
    check("PASS-GUARD: unrelated host is refused", ok is False, ok)

    ok, _ = S.target_in_scope("http://127.0.0.1:%d@127.0.0.2:%d/x" % (P1, P2))
    check("BUG-S1 [owner:SERVER] scope: userinfo@ authority is refused "
          "(the request would reach 127.0.0.2)", ok is False, ok)
    ok, _ = S.target_in_scope("http://127.0.0.2#.127.0.0.1/x")
    check("BUG-S2 [owner:SERVER] scope: a '#' fragment cannot authorize "
          "another host", ok is False, ok)
    ok, _ = S.target_in_scope("http://127.0.0.2?.127.0.0.1/x")
    check("BUG-S3 [owner:SERVER] scope: a '?' query cannot authorize "
          "another host", ok is False, ok)

    reset(S, scope_lines=("[2001:db8::1]",))
    ok, _ = S.target_in_scope("http://[2001:db8::1]/x")
    check("PASS-GUARD: the IPv6 scope entry itself is authorized", ok is True, ok)
    ok, _ = S.target_in_scope("http://[2001:db8::99]/x")
    check("BUG-S4 [owner:SERVER] scope: an IPv6 entry does not authorize a "
          "different IPv6 host (host collapses to '[')", ok is False, ok)

    # ---------------- 2. Probe and credential exfiltration ----------------
    reset(S)
    (TMP / ".target-basic-auth-127_0_0_1.env").write_text(
        "BASIC_AUTH_USER=u1\nBASIC_AUTH_PASS=p1\n")
    os.chmod(TMP / ".target-basic-auth-127_0_0_1.env", 0o600)
    h_in.hits.clear()
    h_out.hits.clear()
    ep_ok = json.dumps([{"path": "/ok", "method": "GET"}])
    # The in-scope recorder now really requires the stored Basic credential, so the
    # stored credential is verified (Success) before the authenticated probe.
    h_in.challenge = "Basic " + base64.b64encode(b"u1:p1").decode("ascii")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _auth_verified import require_verified  # noqa: E402
    require_verified("http://127.0.0.1:%d" % P1)  # exits non-zero on failure
    r = S.deterministic_probe(target="http://127.0.0.1:%d" % P1,
                              endpoints=ep_ok, stage="A", approved=True)
    check("PASS-GUARD: an approved bulk probe to an in-scope endpoint runs",
          r.get("status") == "ok" and r.get("live_count") == 1, str(r)[:200])
    h_out.hits.clear()
    escape = json.dumps([{"url": "http://127.0.0.1:%d@127.0.0.2:%d/x" % (P1, P2),
                          "method": "GET"}])
    r = S.deterministic_probe(target="http://127.0.0.1:%d" % P1,
                              endpoints=escape, stage="A", approved=True)
    check("BUG-S5 [owner:SERVER] probe: an approved bulk probe must not send a "
          "request to the out-of-scope host 127.0.0.2",
          len(h_out.hits) == 0, h_out.hits)
    check("BUG-C1 [owner:AUTH] credentials: stored Basic auth must never be "
          "sent to a host outside scope",
          not any(h["auth"] for h in h_out.hits), h_out.hits)
    check("BUG-C2 [owner:AUTH] credentials: two different IPv6 hosts must not "
          "share one credential key (sanitize_target collapses both to '2001')",
          C.sanitize_target("http://[2001:db8::1]/")
          != C.sanitize_target("http://[2001:db8::99]/"),
          (C.sanitize_target("http://[2001:db8::1]/"),
           C.sanitize_target("http://[2001:db8::99]/")))

    # ---------------- 3. Approval gate (owner: SERVER) ----------------
    reset(S)
    now = datetime.now(timezone.utc).isoformat()
    (TMP / ".target-replay-session-127_0_0_1.json").write_text(json.dumps(
        {"cookie": "sessionid=abc123", "bearer": None, "expires_at": None,
         "minted_at": now, "minted_by": "human", "actor": "STUDENT"}))
    os.chmod(TMP / ".target-replay-session-127_0_0_1.json", 0o600)
    h_in.hits.clear()
    r = S.deterministic_probe(target="http://127.0.0.1:%d" % P1,
                              path="/private", stage="C", approved=False)
    check("PASS-GUARD: an unapproved probe returns a proposal",
          r.get("status") == "proposal_only", r.get("status"))
    check("BUG-A1 [owner:SERVER] approval: an unapproved probe sends no request "
          "(the session check runs before the gate)",
          len(h_in.hits) == 0, h_in.hits)

    reset(S)
    r = S.hexstrike_tool(tool="nuclei",
                         target="http://127.0.0.1:%d;echo BUGMARK" % P1,
                         approved=False, stage="C")
    check("BUG-A2 [owner:SERVER] hexstrike_tool: a target carrying shell "
          "metacharacters is refused, not proposed",
          r.get("status") == "refused", r.get("status"))
    r = S.hexstrike_tool(tool="nuclei", target="http://127.0.0.1:%d" % P1,
                         extra_args="-severity high; echo BUGMARK",
                         approved=False, stage="C")
    check("BUG-A3 [owner:SERVER] hexstrike_tool: extra_args with shell "
          "operators are refused, not proposed",
          r.get("status") == "refused", r.get("status"))
    r = S.hexstrike_tool(tool="nuclei", target="http://127.0.0.1:%d" % P1,
                         approved=False, stage="C")
    check("PASS-GUARD: a clean in-scope hexstrike proposal is still produced",
          r.get("status") == "proposal_only", r.get("status"))

    # ---------------- 4. Concurrency (owner: SERVER) ----------------
    reset(S)
    orig_exists = type(S.LOCK_FILE).exists
    state = {"fired": False, "inner": None}

    def racing_exists(self):
        if self == S.LOCK_FILE and not state["fired"]:
            state["fired"] = True
            state["inner"] = S.acquire_lock("B", "racer")[0]
            return False          # the outer caller already passed its check
        return orig_exists(self)

    type(S.LOCK_FILE).exists = racing_exists
    try:
        outer = S.acquire_lock("A", "outer")[0]
    finally:
        type(S.LOCK_FILE).exists = orig_exists
    check("BUG-K1 [owner:SERVER] run lock: two stage acquisitions cannot both "
          "succeed (check and write are not atomic)",
          not (outer and state["inner"]),
          "outer=%s inner=%s" % (outer, state["inner"]))
    S.release_lock()

    reset(S)
    S.save_findings({"version": 1, "findings": [], "runs": []})
    n = 150
    ctx = mp.get_context("fork")
    procs = [ctx.Process(target=_append_worker, args=(t, n)) for t in ("p1", "p2")]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    try:
        runs = json.loads((TMP / "findings.json").read_text())["runs"]
        kept = len(runs)
        parse_ok = True
    except Exception as exc:
        kept, parse_ok = -1, "%s: %s" % (type(exc).__name__, exc)
    check("BUG-K2 [owner:SERVER] state: two processes appending concurrently "
          "keep all %d records and leave findings.json parseable" % (2 * n),
          kept == 2 * n and parse_ok is True and
          all(p.exitcode == 0 for p in procs),
          "kept=%s parse=%s exitcodes=%s" % (kept, parse_ok,
                                             [p.exitcode for p in procs]))

    # ---------------- 5. TLS (owner: SERVER) ----------------
    reset(S)
    ep_tls = json.dumps([{"url": "https://127.0.0.1:%d/a" % PT, "method": "GET"}])
    r = S.deterministic_probe(target="https://127.0.0.1:%d" % PT,
                              endpoints=ep_tls, stage="A", approved=True)
    check("PASS-GUARD: a self-signed https target is NOT probed without an "
          "explicit tls_verify opt-in (verification stays on by default)",
          r.get("status") == "refused", r.get("status"))
    (TMP / ".target-settings.json").write_text(
        json.dumps({"127_0_0_1": {"tls_verify": False}}))
    r = S.deterministic_probe(target="https://127.0.0.1:%d" % PT,
                              endpoints=ep_tls, stage="A", approved=True)
    check("BUG-T1 [owner:SERVER] tls: the per-target tls_verify=false opt-in is "
          "honoured by the bulk liveness probe",
          r.get("live_count") == 1,
          {k: r.get(k) for k in ("status", "live_count", "dead_count",
                                 "status_breakdown")})
    reset(S)
    write_stages(("A", "B"))
    (TMP / ".target-settings.json").write_text(
        json.dumps({"127_0_0_1": {"tls_verify": False}}))
    r = S.deterministic_probe(target="https://127.0.0.1:%d" % PT, path="/a",
                              stage="C", approved=True)
    check("BUG-T2 [owner:SERVER] tls: the tls_verify opt-in is honoured by the "
          "single-path probe",
          r.get("status") == "ok", str(r)[:200])

    # ---------------- 6. Silent coverage loss (owner: SERVER) ----------------
    reset(S)
    res = S._liveness_probe("https://127.0.0.1:%d" % PT,
                            [{"url": "https://127.0.0.1:%d/a" % PT,
                              "method": "GET"}])
    check("BUG-F1 [owner:SERVER] liveness: transport errors are reported "
          "separately from 404 dead endpoints (not both counted as dead)",
          "error_count" in res and res.get("error_count") == 1,
          {k: res.get(k) for k in ("live_count", "dead_count",
                                   "status_breakdown")})

    # ---------------- 7. Fail-open guards (owner: SERVER) ----------------
    reset(S)
    (TMP / "scope.txt").unlink()
    old = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    check("BUG-P1 [owner:SERVER] run window: with no scope.txt, 3-day-old "
          "evidence is not counted as current",
          S._in_current_run(old, S._run_started_at()) is False,
          "started=%s" % S._run_started_at())
    reset(S)
    r = S._check_request_budget("C", "katana", None, "http://127.0.0.1:%d" % P1,
                                cap=10)
    check("BUG-B1 [owner:SERVER] budget: a tool with no request estimate is "
          "refused at the stage cap, not run uncapped",
          isinstance(r, dict), r)

    # ---------------- 8. Report counts (owner: FIX) ----------------
    out = TMP / "report_out"
    out.mkdir()
    fpath = TMP / "report_findings.json"
    fpath.write_text(json.dumps({"version": 1, "runs": [], "findings": [
        {"stage": "B", "tool": "deepeye", "target": "127.0.0.1",
         "title": "ZZ-VALIDATED-OK", "finding": "ZZ-VALIDATED-OK",
         "severity": "high", "poc_status": "validated", "evidence": "e",
         "poc": {"commands": ["echo ok"], "output": "ok"}},
        {"stage": "B", "tool": "deepeye", "target": "127.0.0.1",
         "title": "ZZ-PENDING-OK", "finding": "ZZ-PENDING-OK",
         "severity": "low", "poc_status": "unvalidated", "evidence": "e"},
        {"stage": "B", "tool": "deepeye", "target": "127.0.0.1",
         "title": "ZZ-ODD-STATUS", "finding": "ZZ-ODD-STATUS",
         "severity": "medium", "poc_status": "pending-review",
         "evidence": "e"}]}))
    gen = subprocess.run(
        [sys.executable, "-I", str(REPO / "report" / "generate_report.py"),
         "--findings", str(fpath), "--out-dir", str(out),
         "--target", "127.0.0.1"], capture_output=True, text=True, timeout=300)
    html = "".join(p.read_text(encoding="utf-8", errors="replace")
                   for p in out.glob("*.html"))
    check("PASS-GUARD: the report generator runs on the fixture",
          gen.returncode == 0 and "ZZ-VALIDATED-OK" in html,
          (gen.returncode, gen.stderr[-200:]))
    check("PASS-GUARD: an unvalidated candidate appears in Section 4.0",
          "ZZ-PENDING-OK" in html)
    check("BUG-R1 [owner:FIX] report: a finding with a non-standard poc_status "
          "is shown in Section 4.0, never silently dropped",
          "ZZ-ODD-STATUS" in html, "missing from report")

    # ---------------- 9. Timestamps (owner: SERVER, low) ----------------
    old_tz = os.environ.get("TZ")
    os.environ["TZ"] = "Asia/Kolkata"
    time.tzset()
    try:
        got = S._ts_epoch("2026-11-29T10:00:00")
    finally:
        if old_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old_tz
        time.tzset()
    utc = datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc).timestamp()
    check("BUG-N1 [owner:SERVER, low] time: a naive timestamp is read as UTC, "
          "not as local time", got == utc, "got=%s utc=%s" % (got, utc))

    # ---------------- 9b. Redirects, headers, traversal (guards) ----------------
    h_redir = Recorder("127.0.0.1", redirect_location="http://127.0.0.2:%d/x" % P2)
    reset(S)
    write_stages(("A", "B"))
    h_out.hits.clear()
    h_redir.hits.clear()
    r = S.deterministic_probe(target="http://127.0.0.1:%d" % h_redir.port,
                              path="/redir", stage="C", approved=True)
    check("PASS-GUARD: a 302 to an out-of-scope host is NOT followed by the "
          "native probe (redirects are not followed)",
          len(h_out.hits) == 0 and r.get("status_code") == 302,
          {"out_hits": h_out.hits, "status": r.get("status"),
           "code": r.get("status_code")})
    r = S.deterministic_probe(target="http://127.0.0.1:%d" % P1, path="/a",
                              headers="Host: 127.0.0.2", stage="C",
                              approved=False)
    check("PASS-GUARD: a caller-supplied Host header is refused",
          r.get("status") == "refused", r.get("status"))
    r = S.deterministic_probe(target="http://127.0.0.1:%d" % P1,
                              path="/a/../b", stage="C", approved=False)
    check("PASS-GUARD: a '..' path segment is refused",
          r.get("status") == "refused", r.get("status"))
    h_redir.close()

    # ---------------- 10. Ruled out: approval coercion (guard) ----------------
    t = Tool.from_function(S.deterministic_probe)
    coerced = {}
    for raw in ("false", "no", "0", 0):
        coerced[repr(raw)] = t.fn_metadata.arg_model.model_validate(
            {"target": "http://127.0.0.1:1", "approved": raw}).approved
    check("PASS-GUARD: the MCP argument model coerces string approvals to bool",
          all(v is False for v in coerced.values()), coerced)

    for s in (h_in, h_out, h_tls):
        s.close()


if __name__ == "__main__":
    try:
        run()
    finally:
        pass
    print("RESULT: %d passed, %d failed; open BUG reproductions: %d %s"
          % (PASS, FAIL, len(BUG_OPEN), BUG_OPEN))
    sys.exit(1 if FAIL else 0)
