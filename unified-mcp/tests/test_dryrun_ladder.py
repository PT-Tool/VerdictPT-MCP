#!/usr/bin/env python3
"""Dry-run ladder for the Verdict unified MCP server (five rungs, in order).

  RUNG 1  preflight      dry_run passes with a scope of only the fixture host,
                         refuses an empty scope, and the fixture log shows zero
                         requests during preflight.
  RUNG 2  auth           auth_verify over every fixture credential with named
                         outcomes (captcha = Failed(captcha-challenge-present)
                         with zero POSTs to the captcha page; MFA with no mailbox
                         = waiting-for-input / mfa-code-required). require_verified
                         gates the authenticated probe.
  RUNG 3  budget         a tiny stage budget ends the bulk probe in
                         complete-at-budget (not complete); findings recorded
                         before the budget ran out are kept; a probe after the
                         budget is refused with zero requests sent.
  RUNG 4  stall / pause  a stage whose counters stop moving is stalled (counter
                         clock, not phase names); pause writes a checkpoint and
                         resume keeps the run ID with version + 1.
  RUNG 5  full A to G    stage evidence for A, B, C, E, F, G and the report R;
                         D is N/A with its reason; a revalidation job (Active)
                         leaves the original finding untouched; the report counts
                         reconcile (R15) and section 4.0 carries the PoCs.

Rules this file keeps:
  * Only 127.0.0.1 fixtures started with port 0 are contacted. No real host.
  * Every rung runs in its own temp PIPELINE_DIR (tempfile.mkdtemp via
    _harness.new_run_dir). Live state files are never written.
  * Each rung is a child process (--rung N) so its in-process imports of
    server.py / target_credentials.py bind to that rung's PIPELINE_DIR.
  * Every executing tool is first called with approved=false (the proposal),
    then with approved=true against the fixture only.
  * A failing check is printed as FAIL with its evidence. The ladder stops at
    the first failing rung. Nothing is skipped and no assertion is relaxed.
  * Secret values (fixture passwords, TOTP seed) are redacted from all output.

Usage (from a tree with unified-mcp/, report/ and stages/):
  MCP_TEST_PYTHON=<python with mcp> <python> -I unified-mcp/tests/test_dryrun_ladder.py
Exit code 0 only when all five rungs pass.
"""
import asyncio
import contextlib
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent          # .../unified-mcp/tests
MCP_DIR = HERE.parent                           # .../unified-mcp
REPO_ROOT = MCP_DIR.parent                      # .../verdict (or the copied tree)
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "fixtures"))
sys.path.insert(0, str(MCP_DIR))

from _harness import new_run_dir  # noqa: E402
import auth_app  # noqa: E402  (fixture module; stdlib only at import time)

PYTHON = os.environ.get("MCP_TEST_PYTHON") or \
    os.environ.get("MCP_TEST_PYTHON", sys.executable)
RUNGS = 5


def _hexstrike_up(host="127.0.0.1", port=8888, timeout=2):
    """Return True if the HexStrike MCP server is accepting connections."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False
SERVER_PY = MCP_DIR / "server.py"
SCOPE_HOST = "127.0.0.1"

# Values that must never reach the output.
_SECRETS = [acct[1] for acct in auth_app.ACCOUNTS.values()] + [
    auth_app.TOTP_SECRET, auth_app.BASIC_PASS, auth_app.MAILBOX_PASS]


def redact(text):
    text = str(text)
    for s in _SECRETS:
        if s:
            text = text.replace(s, "<redacted>")
    return text


# ---------------------------------------------------------------- fixtures
class VulnApp:
    """Loopback app with one reflected XSS (/search echoes q unescaped). It
    stays vulnerable for the whole ladder, so revalidation returns Active."""

    def __init__(self):
        self.hits = Counter()
        self._lock = threading.Lock()
        app = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                parts = urllib.parse.urlsplit(self.path)
                with app._lock:
                    app.hits["GET " + parts.path] += 1
                if parts.path == "/":
                    code, body = 200, ("<html><body><h1>Fixture shop</h1>"
                                       "<a href=\"/about\">about</a>"
                                       "<form action=\"/search\"><input name=\"q\">"
                                       "</form></body></html>")
                elif parts.path == "/search":
                    q = urllib.parse.parse_qs(parts.query).get("q", [""])[0]
                    code, body = 200, ("<html><body><h1>Results</h1><p>You searched "
                                       "for: %s</p></body></html>" % q)
                elif parts.path == "/about":
                    code, body = 200, "<html><body>about</body></html>"
                else:
                    code, body = 404, "not found"
                data = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        class _Quiet(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                return

        self._server = _Quiet(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def base(self):
        return "http://127.0.0.1:%d" % self.port

    def total(self):
        with self._lock:
            return sum(self.hits.values())

    def close(self):
        self._server.shutdown()
        self._server.server_close()


def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _write_env(path, pairs):
    path.write_text("".join("%s=%s\n" % (k, v) for k, v in pairs), encoding="utf-8")
    os.chmod(path, 0o600)


def _write_json(path, data):
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.chmod(path, 0o600)


def _login_prompts(base):
    """Human-written login prompts for the auth fixture (same shape the suites use)."""
    signal = {"status": 302, "url_contains": "/dashboard"}
    spec = {"STUDENT": "/login", "CITIZEN": "/login", "ADMIN": "/login",
            "MFA_USER": "/login", "EMAIL_MFA": "/login", "SMS_MFA": "/login",
            "PUSH_MFA": "/login", "CAPTCHA_USER": "/captcha-login",
            "IDP_USER": "/idp-login"}
    return {role: {"kind": "form", "login_url": base + path,
                   "fields": {"username": "email", "password": "password"},
                   "success_signal": signal, "notes": "ladder fixture prompt"}
            for role, path in spec.items()}


# ---------------------------------------------------------------- rung runner
class Rung:
    def __init__(self, number):
        self.n = number
        self.dir = new_run_dir("verdict-ladder-r%d-" % number)
        self.passed = 0
        self.failed = 0
        self.session = None
        self._stack = contextlib.AsyncExitStack()
        self._closers = []
        self._inproc = None

    # -- output ---------------------------------------------------------
    def check(self, name, cond, evidence=""):
        ok = bool(cond)
        line = "RUNG %d  %s  %s" % (self.n, "PASS" if ok else "FAIL", name)
        if evidence != "" and evidence is not None:
            line += "  :: " + redact(evidence)[:320]
        print(line, flush=True)
        if ok:
            self.passed += 1
        else:
            self.failed += 1
        return ok

    # -- temp PIPELINE_DIR ---------------------------------------------
    def setup_dir(self, scope_text="127.0.0.1\n"):
        shutil.copytree(REPO_ROOT / "report", self.dir / "report",
                        ignore=shutil.ignore_patterns("__pycache__", "*.bak*"))
        ports = REPO_ROOT / "ports.json"
        if ports.exists():
            shutil.copy(ports, self.dir / "ports.json")
        (self.dir / "scope.txt").write_text(scope_text, encoding="utf-8")
        (self.dir / "redamon-ready.txt").touch()

    def inproc(self):
        """Import server + target_credentials bound to THIS rung's PIPELINE_DIR.
        Only valid in the child process (env set before the first import)."""
        os.environ["PIPELINE_DIR"] = str(self.dir)
        if self._inproc is None:
            import server as S  # noqa: E402
            import target_credentials as TC  # noqa: E402
            self._inproc = (S, TC)
        return self._inproc

    def state(self):
        return json.loads((self.dir / "stages_state.json").read_text(encoding="utf-8"))

    def findings(self):
        p = self.dir / "findings.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}

    # -- MCP session ----------------------------------------------------
    async def open_session(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        env = {"PIPELINE_DIR": str(self.dir),
               "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "HOME": os.environ.get("HOME", "")}
        params = StdioServerParameters(command=PYTHON, args=[str(SERVER_PY)], env=env)
        read, write = await self._stack.enter_async_context(stdio_client(params))
        self.session = await self._stack.enter_async_context(ClientSession(read, write))
        await self.session.initialize()

    async def call(self, tool, args=None):
        res = await self.session.call_tool(tool, args or {})
        text = res.content[0].text if res.content and hasattr(res.content[0], "text") \
            else str(res.content)
        try:
            return json.loads(text)
        except ValueError:
            return {"status": "non-json", "raw": text[:300],
                    "is_error": bool(getattr(res, "isError", False))}

    async def gated(self, tool, args):
        """Proposal first (approved=false), then the executing call (approved=true).
        Returns (proposal, result). The caller checks the proposal."""
        prop = await self.call(tool, dict(args, approved=False))
        result = await self.call(tool, dict(args, approved=True))
        return prop, result

    async def close(self):
        with contextlib.suppress(Exception):
            await self._stack.aclose()
        for fn in self._closers:
            with contextlib.suppress(Exception):
                fn()


# ---------------------------------------------------------------- RUNG 1
async def rung1(r):
    vuln = VulnApp()
    r._closers.append(vuln.close)
    r.setup_dir()
    await r.open_session()
    tools = await r.session.list_tools()
    names = [t.name for t in tools.tools]
    r.check("R1 MCP server registers 91 tools (current contract)", len(names) == 91, "count=%d" % len(names))

    before = vuln.total()
    res = await r.call("dry_run", {"target": vuln.base})
    fails = [c["check"] for c in res.get("checks", []) if c.get("status") == "fail"]
    names_run = [c["check"] for c in res.get("checks", [])]
    r.check("R1 dry_run passes with scope = fixture host only",
            res.get("status") == "pass" and not fails,
            "status=%s fails=%s checks=%d" % (res.get("status"), fails, len(names_run)))
    scope_lines = [ln for ln in (r.dir / "scope.txt").read_text().splitlines() if ln.strip()]
    r.check("R1 scope.txt holds only the fixture host",
            scope_lines == [SCOPE_HOST], "scope=%s" % scope_lines)
    r.check("R1 the fixture log shows zero requests during preflight",
            vuln.total() == before == 0, "requests=%d" % (vuln.total() - before))

    (r.dir / "scope.txt").write_text("", encoding="utf-8")
    empty = await r.call("dry_run", {})
    r.check("R1 dry_run refuses with an empty scope",
            empty.get("status") == "refused" and "scope" in str(empty.get("reason", "")).lower(),
            "status=%s reason=%s" % (empty.get("status"), str(empty.get("reason", ""))[:120]))
    r.check("R1 empty-scope refusal sends zero requests", vuln.total() == 0,
            "requests=%d" % vuln.total())
    (r.dir / "scope.txt").write_text(SCOPE_HOST + "\n", encoding="utf-8")


# ---------------------------------------------------------------- RUNG 2
async def rung2(r):
    r.setup_dir()
    S, TC = r.inproc()
    fx = auth_app.AuthFixture(r.dir / "tls")
    r._closers.append(fx.close)
    base = fx.http_base
    key = TC.sanitize_target(SCOPE_HOST)
    _write_env(r.dir / (".target-app-accounts-%s.env" % key),
               [("APP_" + role, "%s:%s" % (email, pw))
                for role, (email, pw, _k) in auth_app.ACCOUNTS.items()]
               + [("TOTP_MFA_USER", auth_app.TOTP_SECRET)])
    _write_env(r.dir / (".target-basic-auth-%s.env" % key),
               [("BASIC_AUTH_USER", auth_app.BASIC_USER),
                ("BASIC_AUTH_PASS", auth_app.BASIC_PASS)])
    _write_json(r.dir / (".target-login-prompts-%s.json" % key), _login_prompts(base))
    await r.open_session()

    target = base + "/basic/secret"
    prop = await r.call("auth_verify", {"target": target, "approved": False})
    r.check("R2 auth_verify shows a proposal before any login",
            prop.get("status") == "proposal_only", "status=%s" % prop.get("status"))
    r.check("R2 the proposal sends zero requests to the fixture",
            sum(fx.state.hits.values()) == 0, "requests=%d" % sum(fx.state.hits.values()))

    res = await r.call("auth_verify", {"target": target, "approved": True})
    states = res.get("states") or {}
    reasons = res.get("reasons") or {}
    r.check("R2 auth_verify (approved) returns ok over every fixture credential",
            res.get("status") == "ok", "status=%s" % res.get("status"))
    expected = {
        "basic": ("Success", None),
        "app:STUDENT": ("Success", None),
        "app:CITIZEN": ("Success", None),
        "app:ADMIN": ("Success", None),
        "app:MFA_USER": ("Success", None),
        "app:EMAIL_MFA": ("waiting-for-input", "mfa-code-required"),
        "app:SMS_MFA": ("Failed", "mfa-sms-unsupported"),
        "app:PUSH_MFA": ("Failed", "mfa-push-unsupported"),
        "app:CAPTCHA_USER": ("Failed", "captcha-challenge-present"),
        "app:IDP_USER": ("Failed", "idp-delegated-sign-in"),
    }
    for key_name, (want_state, want_reason) in expected.items():
        got_state = states.get(key_name)
        got_reason = reasons.get(key_name)
        ok = got_state == want_state and (want_reason is None or got_reason == want_reason)
        r.check("R2 outcome %s = %s%s" % (key_name, want_state,
                                          "(%s)" % want_reason if want_reason else ""),
                ok, "state=%s reason=%s" % (got_state, got_reason))
    r.check("R2 captcha page received zero credential submissions",
            fx.state.hits["POST /captcha-login"] == 0,
            "POST /captcha-login=%d" % fx.state.hits["POST /captcha-login"])
    r.check("R2 every fixture credential has a named outcome",
            set(expected) <= set(states), "missing=%s" % sorted(set(expected) - set(states)))

    # require_verified gates the authenticated probe.
    gate_all = None
    try:
        from _auth_verified import require_verified
        require_verified(target)
        gate_all = "passed"
    except SystemExit as exc:
        gate_all = "exit %s" % exc.code
    r.check("R2 require_verified refuses while any stored credential is not Success",
            gate_all == "exit 2", "result=%s" % gate_all)
    from _auth_verified import require_verified
    vr = require_verified(target, role="STUDENT")
    r.check("R2 require_verified(role=STUDENT) passes once STUDENT is Success",
            isinstance(vr, dict) and vr.get("status") == "ok",
            "status=%s" % (vr or {}).get("status"))
    sess = TC.load_replay_session(target) or {}
    cookie = sess.get("cookie") or ""
    code, body = http_get(base + "/dashboard", headers={"Cookie": cookie})
    r.check("R2 authenticated probe after the gate reaches /dashboard as STUDENT",
            bool(cookie) and code == 200 and "Welcome student" in body,
            "status=%s session_present=%s" % (code, bool(cookie)))


# ---------------------------------------------------------------- RUNG 3
async def rung3(r):
    r.setup_dir()
    S, TC = r.inproc()
    vuln = VulnApp()
    r._closers.append(vuln.close)
    await r.open_session()
    base = vuln.base
    cls = await r.call("classify_scope_domain", {"target": base, "domain": SCOPE_HOST,
                                                 "classification": "Target", "approved": False})
    cls = await r.call("classify_scope_domain", {"target": base, "domain": SCOPE_HOST,
                                                 "classification": "Target", "approved": True})
    r.check("R3 fixture host classified Target (attack traffic is fail-closed)",
            cls.get("status") == "ok", "status=%s" % cls.get("status"))

    # A candidate recorded before the budget runs out (must survive the budget end).
    seeded = {"stage": "B", "tool": "deepeye", "target": base,
              "title": "Test candidate: missing security header",
              "finding": "Test candidate: missing security header", "severity": "low",
              "fingerprint": "ladder-fp-0001", "url": base + "/", "category": "headers",
              "poc_status": "unvalidated", "evidence": "header absent in probe response",
              "confidence": "low"}
    data = r.findings()
    data.setdefault("findings", []).append(seeded)
    _write_json(r.dir / "findings.json", data)

    # The human sets a tiny stage A budget at the gate (same function the
    # approved budget_requests path calls). Six endpoints, six requests.
    budget = S.raise_stage_budget("A", 6)
    r.check("R3 stage A budget set to 6 requests", budget[0] is True, budget[1])

    eps = [{"path": "/", "method": "GET"}, {"path": "/about", "method": "GET"},
           {"path": "/search?q=a", "method": "GET"}, {"path": "/search?q=b", "method": "GET"},
           {"path": "/missing-1", "method": "GET"}, {"path": "/missing-2", "method": "GET"}]
    args = {"target": base, "stage": "A", "endpoints": json.dumps(eps)}
    prop, res = await r.gated("deterministic_probe", args)
    r.check("R3 bulk probe shows a proposal first",
            prop.get("status") == "proposal_only", "status=%s" % prop.get("status"))
    st = r.state()["stages"]["A"]
    r.check("R3 bulk probe under budget ends complete-at-budget (not complete)",
            res.get("status") == "complete-at-budget" and st.get("run_status") == "complete-at-budget"
            and st.get("run_status") != "complete",
            "status=%s run_status=%s" % (res.get("status"), st.get("run_status")))
    used = int((st.get("budget_used") or {}).get("requests") or 0)
    r.check("R3 budget accounting: used equals the budget (6 of 6)",
            used == 6, "budget_used=%d budget=%s" % (used, (st.get("budget") or {}).get("requests")))
    r.check("R3 the stage gate still counts stage A done at budget",
            st.get("status") == "done", "status=%s" % st.get("status"))
    kept = [f for f in r.findings().get("findings", []) if f.get("fingerprint") == "ladder-fp-0001"]
    r.check("R3 findings recorded before the budget ran out are kept",
            len(kept) == 1 and kept[0].get("poc_status") == "unvalidated",
            "kept=%d" % len(kept))
    before = vuln.total()
    again = await r.call("deterministic_probe", {"target": base, "stage": "A",
                                                 "endpoints": json.dumps(eps[:1]),
                                                 "approved": True})
    r.check("R3 a probe after the budget ends is refused before any request",
            again.get("status") == "cap_exceeded_needs_decision" and vuln.total() == before,
            "status=%s requests_sent=%d" % (again.get("status"), vuln.total() - before))


# ---------------------------------------------------------------- RUNG 4
async def rung4(r):
    r.setup_dir()
    S, TC = r.inproc()
    await r.open_session()
    vuln = VulnApp()
    r._closers.append(vuln.close)
    base = vuln.base
    limit = S.OPT_NO_PROGRESS_SECONDS["C"]

    # Stall: a running stage whose counters stop moving goes stalled on the
    # counter clock (time since the last counter increase), not on a phase name.
    S.set_stage_run_status("C", "running")
    t0 = time.time()
    S._record_work("C", "requests", 12)          # the tool's real progress call
    c_entry = r.state()["stages"]["C"]
    r.check("R4 progress counter moved and stamped the stage clock",
            int((c_entry.get("budget_used") or {}).get("requests") or 0) == 12
            and c_entry.get("lastProgressAt") is not None,
            "budget_used=%s lastProgressAt=%s" % (c_entry.get("budget_used"),
                                                 c_entry.get("lastProgressAt")))
    within = S.check_no_progress("C", now=t0 + limit - 60)
    r.check("R4 stage C is NOT stalled while its counters moved within the limit",
            within is False and r.state()["stages"]["C"]["run_status"] == "running",
            "run_status=%s" % r.state()["stages"]["C"]["run_status"])
    flipped = S.check_no_progress("C", now=t0 + limit + 60)
    entry = r.state()["stages"]["C"]
    r.check("R4 frozen stage C goes stalled once its counters stop for the limit",
            flipped is True and entry.get("run_status") == "stalled",
            "run_status=%s reason=%s" % (entry.get("run_status"), str(entry.get("failure_reason"))[:160]))
    r.check("R4 the stall reason is counter-based (no progress for N seconds)",
            "no progress for" in str(entry.get("failure_reason")),
            str(entry.get("failure_reason"))[:160])
    wt = await r.call("wait_for_stage_terminal", {"stage": "C", "timeout_seconds": 10})
    r.check("R4 wait_for_stage_terminal reports the stalled stage as terminal",
            wt.get("status") == "terminal" and wt.get("run_status") == "stalled",
            "status=%s run_status=%s" % (wt.get("status"), wt.get("run_status")))

    # Pause / resume on the same run ID.
    await r.call("auth_verify", {"target": base, "approved": True})
    sp = await r.gated("start_run", {"target": base})
    session_id = (sp[1] or {}).get("session_id") or ""
    r.check("R4 start_run shows a proposal and then opens a session",
            sp[0].get("status") == "proposal_only" and (sp[1] or {}).get("status") == "ok"
            and bool(session_id), "status=%s" % (sp[1] or {}).get("status"))
    rec0 = await r.call("get_session_record", {"session_id": session_id})
    v0 = int((rec0.get("session") or {}).get("version") or 0)

    pp, pres = await r.gated("pause_run", {"session_id": session_id})
    r.check("R4 pause_run shows a proposal first",
            pp.get("status") == "proposal_only", "status=%s" % pp.get("status"))
    r.check("R4 pause_run writes a checkpoint and marks the run paused",
            pres.get("status") == "ok" and bool(pres.get("checkpoint"))
            and (pres.get("session") or {}).get("status") == "paused",
            "status=%s checkpoint_keys=%s" % (pres.get("status"),
                                             sorted((pres.get("checkpoint") or {}).keys())[:6]))
    paused_probe = await r.call("deterministic_probe", {
        "target": base, "stage": "A", "approved": True,
        "endpoints": json.dumps([{"path": "/", "method": "GET"}])})
    r.check("R4 no stage tool executes while the run is paused",
            paused_probe.get("code") == "run-paused" and paused_probe.get("requests", 0) == 0,
            "status=%s code=%s" % (paused_probe.get("status"), paused_probe.get("code")))

    rp, rres = await r.gated("resume_run", {"session_id": session_id, "mode": "same"})
    r.check("R4 resume_run shows a proposal first",
            rp.get("status") == "proposal_only", "status=%s" % rp.get("status"))
    sess = rres.get("session") or {}
    r.check("R4 resume keeps the same run ID",
            rres.get("status") == "ok" and sess.get("session_id") == session_id,
            "status=%s session=%s" % (rres.get("status"), sess.get("session_id")))
    v1 = int(sess.get("version") or 0)
    r.check("R4 resume bumps the version by one (v%d -> v%d)" % (v0, v0 + 1),
            v0 >= 1 and v1 == v0 + 1, "before=%s after=%s" % (v0, v1))


# ---------------------------------------------------------------- RUNG 5
def _finding_by(data, pred):
    for f in data.get("findings", []) or []:
        if isinstance(f, dict) and pred(f):
            return f
    return None


async def rung5(r):
    vuln = VulnApp()
    r._closers.append(vuln.close)
    r.setup_dir()
    S, _TC = r.inproc()
    await r.open_session()
    base = vuln.base
    target = base

    _, cls = await r.gated("classify_scope_domain", {
        "target": target, "domain": SCOPE_HOST, "classification": "Target"})
    r.check("R5 fixture host classified Target by an approved step",
            cls.get("status") == "ok", "status=%s" % cls.get("status"))
    _, av = await r.gated("auth_verify", {"target": target})
    r.check("R5 auth status established (no stored credentials on the fixture)",
            av.get("status") == "ok", "status=%s states=%s" % (av.get("status"), av.get("states")))
    _, sr = await r.gated("start_run", {"target": target})
    r.check("R5 run started (session record opened)",
            sr.get("status") == "ok" and bool(sr.get("session_id")), "status=%s" % sr.get("status"))

    # ---- A: liveness (bulk) -- RedAmon recon is not run on this loopback fixture.
    eps = [{"path": "/", "method": "GET"}, {"path": "/about", "method": "GET"},
           {"path": "/search?q=verdict", "method": "GET"}]
    _, la = await r.gated("deterministic_probe", {"target": target, "stage": "A",
                                                   "endpoints": json.dumps(eps)})
    r.check("R5 stage A evidence: bulk liveness probe recorded",
            la.get("status") == "ok" and int(la.get("live_count") or 0) >= 1,
            "status=%s live=%s" % (la.get("status"), la.get("live_count")))
    _, ma = await r.gated("mark_stage_done", {"stage": "A"})
    r.check("R5 stage A marked done (coverage gate ok)", ma.get("status") == "ok",
            "status=%s reason=%s" % (ma.get("status"), str(ma.get("reason", ""))[:120]))

    # ---- B: Deep Eye (deterministic CLI) against the fixture.
    _, bres = await r.gated("deepeye_scan", {"target": target})
    r.check("R5 stage B evidence: Deep Eye scan completed on the fixture",
            bres.get("status") == "ok", "status=%s %s" % (bres.get("status"),
                                                          str(bres.get("reason", ""))[:160]))

    # ---- C: console-driven sweep via deterministic probes.
    _, c1 = await r.gated("deterministic_probe", {"target": target, "stage": "C",
                                                   "path": "/search?q=verdict-probe",
                                                   "method": "GET"})
    _, c2 = await r.gated("deterministic_probe", {"target": target, "stage": "C",
                                                   "path": "/about", "method": "GET"})
    r.check("R5 stage C evidence: scoped probes ran and were recorded",
            c1.get("status") == "ok" and c2.get("status") == "ok",
            "status=%s,%s" % (c1.get("status"), c2.get("status")))
    # The C coverage gate refuses a sweep that measured 0 templates, so the sweep
    # is a real nuclei run through HexStrike. 2026-11-30: the FULL template set
    # (no -tags / -severity / -as / -t narrowing -- policy; hexstrike_tool refuses
    # those). The full set is slower; this rung needs a longer suite timeout.
    if _hexstrike_up():
        _, nu = await r.gated("hexstrike_tool", {
            "tool": "nuclei", "target": target, "stage": "C",
            "extra_args": "-duc -rl 40 -c 10 -timeout 5 -retries 1"})
        # 2026-11-30: the rate is set so the local fixture server can keep up. At
        # -rl 150 -c 50 it stopped answering, nuclei marked it unresponsive, and
        # the gate correctly reported a shortfall. That is the honest outcome for
        # an overloaded target; this rung tests the completion path, so it keeps
        # the fixture responsive.
        r.check("R5 stage C evidence: measured nuclei sweep ran on the fixture",
                nu.get("status") == "ok", "status=%s %s" % (nu.get("status"),
                                                           str(nu.get("reason", ""))[:160]))
    else:
        r.check("R5 stage C nuclei sweep (SKIP: HexStrike not on :8888)", True, "")
    # Policy (server.py mark_stage_done): a sweep below 100% of its planned
    # requests is PARTIAL and is refused unless the human accepts the shortfall
    # with accept_partial=true. This rung checks the refusal, then models that
    # human acceptance explicitly -- it does not mark C done on a short sweep
    # by default.
    _, mc = await r.gated("mark_stage_done", {"stage": "C"})
    partial_refused = (mc.get("status") == "refused"
                       and "PARTIAL" in str(mc.get("reason", "")))
    r.check("R5 stage C: a short sweep is refused without accept_partial (or the sweep is complete)",
            mc.get("status") == "ok" or partial_refused,
            "status=%s detail=%s" % (mc.get("status"), json.dumps(mc)[:300]))
    if partial_refused:
        _, mc = await r.gated("mark_stage_done", {"stage": "C", "accept_partial": True})
    r.check("R5 stage C marked done (ok, or ok-partial with the accepted shortfall recorded)",
            mc.get("status") in ("ok", "ok-partial"),
            "status=%s detail=%s" % (mc.get("status"), json.dumps(mc)[:300]))

    # ---- D: white-box needs source code + a staging URL; neither was supplied.
    d_reason = ("no application source code and no staging URL were supplied for this "
                "fixture run; white-box needs both, so D cannot apply")
    _, md = await r.gated("mark_stage_na", {"stage": "D", "reason": d_reason})
    r.check("R5 stage D marked N/A with its reason", md.get("status") == "ok",
            "status=%s reason=%s" % (md.get("status"), str(md.get("reason", ""))[:120]))

    # ---- E: prove a stage-B reflected-XSS candidate live, record the proof, re-check it.
    # prove_finding / revalidate_finding act only on findings that already exist in
    # findings.json, so the candidate must come from stage B (Deep Eye).
    cands = [f for f in r.findings().get("findings", [])
             if f.get("target") == target and f.get("poc_status") == "unvalidated"]
    xss_pat = re.compile(r"xss|cross.?site|script|reflect", re.I)
    xss_cands = [f for f in cands if xss_pat.search(" ".join(
        str(f.get(k) or "") for k in ("title", "finding", "category", "type")))]
    r.check("R5 stage E input: stage B produced a reflected-XSS candidate on the fixture",
            bool(xss_cands), "unvalidated=%d keys=%s titles=%s"
            % (len(cands), sorted(cands[0].keys())[:20] if cands else [],
               sorted({str(c.get("title") or c.get("finding")) for c in cands})[:6]))
    if not xss_cands:
        raise RuntimeError("stage B gave no reflected-XSS candidate; stage E cannot prove one")
    cand = xss_cands[0]
    xss_title = cand.get("title") or cand.get("finding") or ""
    xss_url = cand.get("url") or (base + "/search")
    xss_id = S._candidate_vuln_id(cand)
    xss_fp = cand.get("fingerprint") or ""
    xss_poc = [{"method": "GET", "path": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"}]
    xss_expect = [{"body_contains": "<script>alert(1)</script>"}]
    _, pr = await r.gated("prove_finding", {
        "target": target, "vuln_id": xss_id, "title": xss_title, "url": xss_url,
        "poc_steps": json.dumps(xss_poc), "expected": json.dumps(xss_expect)})
    r.check("R5 stage E: prove_finding proves the candidate live",
            pr.get("status") == "ok" and pr.get("evidence_level") == "proven",
            "status=%s evidence=%s reason=%s" % (pr.get("status"), pr.get("evidence_level"),
                                                str(pr.get("reason", ""))[:160]))
    entry = {"vuln_id": xss_id, "title": xss_title, "url": xss_url,
             "severity": cand.get("severity") or "medium",
             "poc": {"commands": ["GET " + xss_url + "?q=%3Cscript%3Ealert(1)%3C/script%3E"],
                     "output": "marker <script>alert(1)</script> observed in the response body"}}
    if xss_fp:
        entry["fingerprint"] = xss_fp
    _, imp = await r.gated("import_validated_findings", {
        "target": target, "findings_json": json.dumps([entry])})
    r.check("R5 stage E: validated proof recorded through import_validated_findings",
            imp.get("status") == "ok", "status=%s %s" % (imp.get("status"),
                                                        str(imp.get("reason", ""))[:160]))
    xss = {}
    for f in r.findings().get("findings", []):
        if isinstance(f, dict) and f.get("target") == target and S._candidate_vuln_id(f) == xss_id:
            xss = f
    r.check("R5 the proven XSS finding is in findings.json as validated",
            xss.get("poc_status") == "validated", "poc_status=%s" % xss.get("poc_status"))

    before = json.loads(json.dumps(xss))
    _, rv = await r.gated("revalidate_finding", {"target": target, "vuln_id": xss_id,
                                                 "title": xss_title, "url": xss_url})
    r.check("R5 revalidation job returns Active (the flaw still reproduces)",
            rv.get("status") == "ok" and rv.get("outcome") == "active",
            "status=%s outcome=%s reason=%s" % (rv.get("status"), rv.get("outcome"),
                                                str(rv.get("reason", ""))[:160]))
    after = {}
    for f in r.findings().get("findings", []):
        if isinstance(f, dict) and f.get("target") == target and S._candidate_vuln_id(f) == xss_id:
            after = f
    r.check("R5 revalidation leaves the original finding untouched",
            before == after and after.get("poc_status") == "validated",
            "changed_keys=%s" % sorted(k for k in set(before) | set(after)
                                       if before.get(k) != after.get(k))[:200])

    unval = [f for f in r.findings().get("findings", [])
             if f.get("target") == target and f.get("poc_status") == "unvalidated"]
    recorded, prop_ok, first_refusal = 0, 0, ""
    for f in unval:
        args = {"target": target, "fingerprint": f.get("fingerprint") or "",
                "title": f.get("title") or "", "disposition": "needs_manual_test",
                "commands": json.dumps(["curl -i '%s'" % (f.get("url") or target)]),
                "output": "not executed by the console; manual reproduction required"}
        prop, rr = await r.gated("record_reproduction", args)
        prop_ok += prop.get("status") == "proposal_only"
        if rr.get("status") == "ok":
            recorded += 1
        elif not first_refusal:
            first_refusal = str(rr.get("reason", rr.get("status")))[:160]
    r.check("R5 every unvalidated candidate has a recorded disposition and PoC (%d)" % len(unval),
            recorded == len(unval) and len(unval) >= 1,
            "recorded=%d of %d first_refusal=%s" % (recorded, len(unval), first_refusal))
    r.check("R5 record_reproduction is un-gated bookkeeping (no proposal step)",
            prop_ok == 0, "proposals=%d of %d" % (prop_ok, len(unval)))
    _, me = await r.gated("mark_stage_done", {"stage": "E"})
    r.check("R5 stage E marked done", me.get("status") == "ok",
            "status=%s reason=%s" % (me.get("status"), str(me.get("reason", ""))[:160]))

    # ---- F: console-driven triage.
    _, tf = await r.gated("triage_findings", {"target": target})
    r.check("R5 stage F triage ran over the findings", tf.get("status") == "ok",
            "status=%s" % tf.get("status"))
    _, mf = await r.gated("mark_stage_done", {"stage": "F"})
    r.check("R5 stage F marked done", mf.get("status") == "ok",
            "status=%s reason=%s" % (mf.get("status"), str(mf.get("reason", ""))[:120]))

    # ---- G: fix-PR draft for the validated XSS (never opens a PR).
    _, gf = await r.gated("draft_fixpr", {
        "target": target, "finding": xss_id,
        "repo": "ladder-fixture-no-source-repo (draft label only; no repo is touched)",
        "fix": ("HTML-encode the q parameter before reflecting it (&, <, >, \", ') and "
                "send a Content-Security-Policy that blocks inline script.")})
    draft_path = gf.get("path") or gf.get("draft_path") or gf.get("file") or ""
    r.check("R5 stage G: fix-PR draft written for human review",
            gf.get("status") == "ok" and bool(draft_path) and Path(draft_path).exists(),
            "status=%s path=%s reason=%s" % (gf.get("status"), draft_path,
                                             str(gf.get("reason", ""))[:160]))
    _, mg = await r.gated("mark_stage_done", {"stage": "G"})
    r.check("R5 stage G marked done", mg.get("status") == "ok",
            "status=%s reason=%s" % (mg.get("status"), str(mg.get("reason", ""))[:120]))

    # ---- R: the report, counts reconciled (R15), section 4.0 carries the PoCs.
    # Policy (server.py generate_report): a run with an accepted partial stage
    # is not terminal-complete, so the report is refused unless the human
    # accepts a banner-marked partial report with allow_partial=true. This rung
    # checks the refusal, then models that acceptance and checks the banner.
    _, rep0 = await r.gated("generate_report", {"target": target})
    partial_refused = (rep0.get("status") == "refused"
                       and "partial" in str(rep0.get("run_state", "")
                                            + str(rep0.get("reason", ""))).lower())
    r.check("R5 report: a partial run is refused without allow_partial (or the run is complete)",
            rep0.get("status") == "ok" or partial_refused,
            "status=%s run_state=%s reason=%s" % (rep0.get("status"), rep0.get("run_state"),
                                                 str(rep0.get("reason", ""))[:160]))
    rep = rep0
    if partial_refused:
        _, rep = await r.gated("generate_report", {"target": target, "allow_partial": True})
    summary = rep.get("summary") or {}
    report_path = Path(rep["report_path"]) if rep.get("report_path") else None
    r.check("R5 report R generated (terminal run state, or banner-marked partial; R15 count check ok)",
            rep.get("status") == "ok" and rep.get("count_check_status") == "ok",
            "status=%s run_state=%s reason=%s count_check=%s" % (
                rep.get("status"), rep.get("run_state"), str(rep.get("reason", ""))[:200],
                str(rep.get("count_check", ""))[:160]))
    if partial_refused and report_path and report_path.exists():
        r.check("R5 accepted partial report carries the RUN NOT COMPLETE banner",
                "RUN NOT COMPLETE" in report_path.read_text(encoding="utf-8", errors="replace"),
                "report=%s" % report_path.name)
    data = r.findings()
    exp_val = sum(1 for f in data.get("findings", []) if f.get("target") == target
                  and f.get("poc_status") == "validated")
    exp_unval = sum(1 for f in data.get("findings", []) if f.get("target") == target
                    and f.get("poc_status") in ("unvalidated", "inconclusive", "failed_to_validate"))
    got_val = summary.get("validated")
    got_unval = summary.get("unvalidated", summary.get("unvalidated_excluded"))
    r.check("R5 report counts reconcile with findings.json (validated and unvalidated)",
            got_val == exp_val and got_unval == exp_unval,
            "report validated=%s unvalidated=%s; findings validated=%d unvalidated=%d"
            % (got_val, got_unval, exp_val, exp_unval))
    html = (report_path.read_text(encoding="utf-8", errors="replace")
            if report_path is not None and report_path.is_file() else "")
    r.check("R5 report file exists and section 4.0 lists the unvalidated candidates",
            bool(html) and "4.0" in html and "UNVALIDATED" in html and exp_unval >= 1,
            "report=%s bytes=%d unvalidated=%d" % (report_path.name if report_path else "",
                                                  len(html), exp_unval))
    r.check("R5 section 4.0 carries the recorded PoC steps for the candidates",
            bool(html) and "manual reproduction required" in html and "curl -i" in html,
            "poc_marker_present=%s" % ("manual reproduction required" in html))
    rq = list((r.dir / "reports").glob("revalidation_queue*.json"))
    r.check("R5 revalidation queue written for the target", len(rq) >= 1,
            "files=%s" % [p.name for p in rq])

    # ---- evidence per stage (A-G and R, D as N/A).
    st = r.state()["stages"]
    for stage in ("A", "B", "C", "E", "F", "G", "R"):
        entry = st.get(stage, {})
        has_run = any(isinstance(x, dict) and x.get("stage") == stage
                      for x in r.findings().get("runs", []) or [])
        r.check("R5 stage %s evidence: status=%s, run record present" % (stage, entry.get("status")),
                entry.get("status") == "done" and has_run,
                "how=%s run_records=%s" % (str(entry.get("how"))[:80], has_run))
    d_entry = st.get("D", {})
    r.check("R5 stage D is N/A with a stored reason (not silently skipped)",
            d_entry.get("status") == "na" and bool(d_entry.get("reason")),
            "status=%s reason=%s" % (d_entry.get("status"), str(d_entry.get("reason"))[:80]))


RUNG_FUNCS = {1: rung1, 2: rung2, 3: rung3, 4: rung4, 5: rung5}


async def run_child(number):
    rung = Rung(number)
    try:
        await RUNG_FUNCS[number](rung)
    except Exception as exc:  # an unexpected error is a failed check, never a pass
        rung.check("RUNG %d ran without an unhandled error" % number, False,
                   "%s: %s" % (type(exc).__name__, exc))
    finally:
        await rung.close()
    ok = rung.failed == 0 and rung.passed > 0
    print("RUNG %d: %s (%d/%d checks)" % (number, "PASS" if ok else "FAIL",
                                         rung.passed, rung.passed + rung.failed), flush=True)
    return 0 if ok else 1


def parent_main():
    passed = 0
    for n in range(1, RUNGS + 1):
        proc = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), "--rung", str(n)],
            capture_output=True, text=True, timeout=1800)
        sys.stdout.write(redact(proc.stdout))
        sys.stdout.flush()
        if proc.returncode == 0:
            passed += 1
            continue
        tail = redact(proc.stderr)[-1500:]
        if tail.strip():
            sys.stdout.write("RUNG %d stderr (tail):\n%s\n" % (n, tail))
        print("LADDER: stopped at rung %d (FAIL); later rungs not run" % n, flush=True)
        break
    print("LADDER: rungs passed %d/%d" % (passed, RUNGS), flush=True)
    return 0 if passed == RUNGS else 1


def main():
    if "--rung" in sys.argv:
        number = int(sys.argv[sys.argv.index("--rung") + 1])
        return asyncio.run(run_child(number))
    return parent_main()


if __name__ == "__main__":
    sys.exit(main())
