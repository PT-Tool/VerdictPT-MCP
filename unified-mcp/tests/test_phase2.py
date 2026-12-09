#!/usr/bin/env python3
"""Phase 2 (Auth) tests for the Verdict MCP (2026-11-29).

Covers the Phase 2 mechanisms from the Perception/Continuum research
(AWS Continuum model; Microsoft documents NO auth mechanics):
  A1  central auth provider (one place computing the Authorization
      header once per run, injected into EVERY tool -- Deep Eye and
      nuclei plus ffuf, gobuster, sqlmap, dalfox, nikto, httpx);
  A2  auth_status gate (per-credential present-verified /
      present-unverified / absent / failed(reason));
  A3  auth_verify preflight (Success / Failed with a reason code +
      evidence / Timed out (15 min) / Unverified; 1-hour in-run
      sign-in allowance; Unverified/stale -> authenticated-coverage
      not-established; domain discovery feeds redamon_recon
      Target/Accessible/Out-of-scope; resume-after-fixing-auth);
  B1  login prompt per credential (worked templates: form, api, sso,
      bearer) + B2 learned login skill file (record / replay /
      auto-update);
  B3  replay session credential type (human-minted cookie/bearer);
  B4  multiple credentials / roles (12 app accounts as named actors;
      findings tagged by credential name);
  B5  TOTP 2FA (secret direct, otpauth:// URI, QR-extracted URI);
  E1  session-expiry detection (probe + one re-login, then the
      named failure session-expired-relogin-failed);
  E3  CSRF handling (fetch token + cookies, submit together);
  N1  NEVER -as policy clarification (never skip the full set;
      tech-aware ROUTING explicitly allowed).

Captcha is PARKED -- no captcha mechanism is tested or built here.

Runs against a TEMP PIPELINE_DIR (never the real one). The only
external calls are a local 127.0.0.1 HTTP server (for the probe /
login / auth_verify paths) and read-only docker/df commands on the
box (for verdict_status / _disk_info). No production containers,
databases, or credentials are touched. The one slow test (auth_verify
Timed out) takes ~61s by design (the credential-test timeout floor
is 60s).
Usage: <hexstrike venv python> test_phase2.py
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import new_run_dir as _new_run_dir  # noqa: E402
TMP = _new_run_dir("verdict-phase2-")
if TMP.exists():
    shutil.rmtree(TMP)
TMP.mkdir(parents=True, exist_ok=True)
(TMP / "runs").mkdir(exist_ok=True)
(TMP / "scope.txt").write_text(
    "# scope\nhttp://127.0.0.1:18767/login\n")
(TMP / "findings.json").write_text(json.dumps({"findings": [], "runs": []}))
(TMP / "approvals.log").write_text("")
(TMP / "ports.json").write_text(json.dumps({
    "redamon_webapp": 3000, "redamon_agent": 8090, "redamon_postgres": 5432,
    "redamon_neo4j_bolt": 7687, "recon_orchestrator": 8010,
    "capture_proxy": 8889, "pentagi_ui_api": 8443, "pentagi_postgres": 5433,
    "hexstrike_mcp": 8888, "unified_mcp_http": 8899}))
(TMP / "stages_state.json").write_text(json.dumps(
    {"version": 1, "target": "http://127.0.0.1:18767/login",
     "stages": {s: {"status": "pending", "ts": None, "how": None,
                    "reason": None} for s in "ABCDEFG R".split()}}))
# Stored credentials for the test target (test values only).
(TMP / ".target-basic-auth.env").write_text(
    "BASIC_AUTH_USER=testuser\nBASIC_AUTH_PASS=testpass123\n")
os.chmod(TMP / ".target-basic-auth.env", 0o600)
(TMP / ".target-app-accounts.env").write_text(
    "APP_STUDENT=student@example.com:studentpass\n"
    "APP_FACULTY=faculty@example.com:facultypass\n"
    "TOTP_STUDENT=JBSWY3DPEHPK3PXP\n")
os.chmod(TMP / ".target-app-accounts.env", 0o600)
# A default nuclei base config (the real one is ~/.config/nuclei/).
# The MCP reads the real one; the builder test below uses the real
# file only when it exists, else it skips gracefully.
(TMP / ".config").mkdir(exist_ok=True)

os.environ["PIPELINE_DIR"] = str(TMP)
# Repo-relative import root (was a hardcoded live path): the suite runs from
# a copy of the tree as well as from the live one.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server as S
import target_credentials as C

TARGET = "http://127.0.0.1:18767/login"
passed, failed = 0, 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("  PASS %s" % name)
    else:
        failed += 1
        print("  FAIL %s :: %s" % (name, detail))


# ------------------------------------------------------------------
# Test HTTP server: Basic Auth on /login, a form login with CSRF on
# /login (POST), a session cookie, and a /dashboard that needs it.
# ------------------------------------------------------------------
BASIC = "Basic " + base64.b64encode(b"testuser:testpass123").decode()
SEEN = []
LOGIN_DELAY = {"seconds": 0, "count": 0}


class H(BaseHTTPRequestHandler):
    def _send(self, status, body, extra=None):
        data = body.encode()
        self.send_response(status)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        SEEN.append(("GET", self.path, dict(self.headers)))
        if self.path == "/login":
            # Basic Auth gate: 401 without the right header.
            if self.headers.get("Authorization") != BASIC:
                self._send(401, "unauthorized",
                           {"WWW-Authenticate": 'Basic realm="test"'})
                return
            body = ('<html><form action="/login" method="post">'
                    '<input type="hidden" name="csrf_token" value="CSRF123">'
                    '<input name="email"><input name="password">'
                    '</form></html>')
            self._send(200, body,
                       {"Set-Cookie": "csrftoken=PAGE1; Path=/"})
            return
        if self.path == "/dashboard":
            cookie = self.headers.get("Cookie", "")
            if "sessionid=SESS1" in cookie:
                self._send(200, "Welcome to the dashboard")
            else:
                self._send(200, "please log in")
            return
        self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        SEEN.append(("POST", self.path, dict(self.headers), raw))
        if self.path == "/login":
            if LOGIN_DELAY["seconds"] > 0 and LOGIN_DELAY["count"] == 0:
                LOGIN_DELAY["count"] += 1
                time.sleep(LOGIN_DELAY["seconds"])
            if ("csrf_token=CSRF123" in raw
                    and "student%40example.com" in raw):
                # A realistic login: 302 to the dashboard + session.
                self._send(302, "",
                           {"Location": "/dashboard",
                            "Set-Cookie": "sessionid=SESS1; Path=/"})
            elif ("csrf_token=CSRF123" in raw
                    and "faculty%40example.com" in raw):
                self._send(302, "",
                           {"Location": "/dashboard",
                            "Set-Cookie": "sessionid=SESS2; Path=/"})
            else:
                self._send(401, "login failed")
            return
        self._send(404, "not found")

    def log_message(self, *a):
        pass


srv = HTTPServer(("127.0.0.1", 18767), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
time.sleep(0.3)

# ------------------------------------------------------------------
# A1: central auth provider -- one place, every tool.
# ------------------------------------------------------------------
mat = C.auth_material_for(TARGET)
check("A1 auth material has Basic", mat["basic"] == BASIC)
check("A1 auth material mechanisms", mat["mechanisms"] == ["basic"],
      "got %r" % mat["mechanisms"])
headers, meta = C.auth_headers_for(TARGET)
check("A1 auth headers Basic", headers.get("Authorization") == BASIC)
check("A1 auth meta has no credential value",
      "testpass" not in json.dumps(meta)
      and "dGVzd" not in json.dumps(meta))

# The six HexStrike tools (+ nuclei) all get a channel description.
run_dir = TMP / "runs"
for tool, kind in (("nuclei", "config"), ("dalfox", "config"),
                   ("httpx", "config"), ("nikto", "config"),
                   ("ffuf", "wrapper"), ("gobuster", "wrapper"),
                   ("sqlmap", "wrapper")):
    desc = C.auth_channel_for_tool(TARGET, tool, run_dir)
    check("A1 channel %s -> %s" % (tool, kind),
          desc["kind"] == kind, "got %r" % desc)
    check("A1 channel %s has no credential value" % tool,
          "testpass" not in json.dumps(desc)
          and "dGVzd" not in json.dumps(desc))
# Build the files (after-approval path) and confirm they are 0600
# and carry the header, and that the command fragments are paths only.
built = {}
for tool in ("nuclei", "dalfox", "httpx", "nikto", "ffuf", "gobuster",
             "sqlmap"):
    d = C.auth_config_for_tool(TARGET, tool, run_dir)
    built[tool] = d
    check("A1 build %s" % tool, d["kind"] != "none", "got %r" % d)
    for key in ("config_path", "wrapper_path", "header_path"):
        if key in d:
            p = Path(d[key])
            check("A1 %s %s exists + 0600" % (tool, key),
                  p.exists() and oct(p.stat().st_mode & 0o777) == "0o600")
            check("A1 %s %s has no credential in name" % (tool, key),
                  "testpass" not in p.name)
# The built config files carry the auth header.
if built["dalfox"]["kind"] == "config":
    cfg = json.loads(Path(built["dalfox"]["config_path"]).read_text())
    # dalfox 3.x reads headers under the `scan` table; a top-level
    # `header`/`headers` key is ignored with a warning (verified).
    check("A1 dalfox config carries Basic under scan.headers",
          (cfg.get("scan") or {}).get("headers") == ["Authorization: %s" % BASIC])
    check("A1 dalfox config has no top-level header key",
          "header" not in cfg and "headers" not in cfg)
if built["httpx"]["kind"] == "config":
    txt = Path(built["httpx"]["config_path"]).read_text()
    check("A1 httpx config carries Basic",
          "Authorization: Basic " in txt)
if built["nikto"]["kind"] == "config":
    txt = Path(built["nikto"]["config_path"]).read_text()
    check("A1 nikto config carries -id",
          "CLIOPTS=-id testuser:testpass123" in txt)
    check("A1 nikto config keeps the default (EXECDIR)",
          "EXECDIR" in txt or "NIKTODTD" in txt)
# The wrapper files carry no credential in the WRAPPER script itself
# (the value is only in the 0600 header file, read at run time).
if built["ffuf"]["kind"] == "wrapper":
    wtxt = Path(built["ffuf"]["wrapper_path"]).read_text()
    check("A1 ffuf wrapper has no credential value",
          "testpass" not in wtxt and "dGVzd" not in wtxt)
    htxt = Path(built["ffuf"]["header_path"]).read_text()
    check("A1 ffuf header file carries the header line",
          htxt.startswith("Authorization: Basic "))
# Clean up the built files (the MCP deletes them in finally).
for d in built.values():
    for key in ("config_path", "wrapper_path", "header_path"):
        if key in d:
            C.delete_quietly(d[key])
check("A1 built files deleted",
      not any(Path(d[k]).exists() for d in built.values()
              for k in ("config_path", "wrapper_path", "header_path")
              if k in d))

# ------------------------------------------------------------------
# A2: auth_status gate -- per-credential states.
# ------------------------------------------------------------------
v2 = S.auth_status(TARGET)
check("A2 auth_status ok", v2.get("status") == "ok", "got %r" % v2)
auth = v2.get("auth", {})
check("A2 basic present-unverified (never tested)",
      auth.get("basic_auth") == "present-unverified",
      "got %r" % auth.get("basic_auth"))
check("A2 app accounts present-unverified",
      auth.get("app_accounts", {}).get("STUDENT") == "present-unverified")
check("A2 coverage not-established before verification",
      auth.get("authenticated_coverage") == "not-established")
check("A2 auth_status has no credential value",
      "testpass" not in json.dumps(v2)
      and "studentpass" not in json.dumps(v2))
check("A2 auth_status lists login prompt templates",
      set(v2.get("login_prompt_templates", []))
      == {"form", "api", "sso", "bearer"})
check("A2 auth_status has NEVER -as policy",
      "never-skip" in v2.get("never_as_policy", ""))

# ------------------------------------------------------------------
# B1/B2: login prompt templates + learned skill file.
# ------------------------------------------------------------------
for kind in ("form", "api", "sso", "bearer"):
    tpl = C.login_prompt_template(kind)
    check("B1 template %s" % kind,
          tpl is not None and tpl.get("kind") == kind
          and "login_url" in tpl and "success_signal" in tpl
          and "notes" in tpl)
check("B1 template unknown -> None",
      C.login_prompt_template("nope") is None)
prompt = C.login_prompt_template("form")
prompt["login_url"] = "http://127.0.0.1:18767/login"
prompt["success_signal"] = {"status": 302, "url_contains": "/dashboard"}
C.save_login_prompt(TARGET, "STUDENT", prompt)
prompt_f = C.login_prompt_template("form")
prompt_f["login_url"] = "http://127.0.0.1:18767/login"
prompt_f["success_signal"] = {"status": 302, "url_contains": "/dashboard"}
C.save_login_prompt(TARGET, "FACULTY", prompt_f)
check("B1 login prompt save/load",
      C.login_prompt_for(TARGET, "STUDENT") is not None
      and C.login_prompt_for(TARGET, "STUDENT")["login_url"]
      == "http://127.0.0.1:18767/login")
check("B1 login prompt absent for unknown role",
      C.login_prompt_for(TARGET, "NOPE") is None)

# ------------------------------------------------------------------
# B5: TOTP (secret direct, otpauth:// URI, QR-extracted URI).
# ------------------------------------------------------------------
check("B5 totp rfc6238 t=59",
      C.totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", for_time=59)
      == "287082")
check("B5 totp 6-digit",
      (lambda c: c is not None and len(c) == 6 and c.isdigit())(
          C.totp_code("JBSWY3DPEHPK3PXP")))
check("B5 totp otpauth uri",
      C.totp_secret_from_value(
          "otpauth://totp/Example:student@example.com"
          "?secret=JBSWY3DPEHPK3PXP&issuer=Example")
      == "JBSWY3DPEHPK3PXP")
check("B5 totp bad secret -> None",
      C.totp_code("!!!not-base32!!!") is None)
check("B5 totp secret for role",
      C.load_totp_secret(TARGET, "STUDENT") == "JBSWY3DPEHPK3PXP")

# ------------------------------------------------------------------
# E3: CSRF (fetch token + cookies, submit together).
# ------------------------------------------------------------------
# The test server's /login sits behind Basic Auth, so the fetch
# must carry the Basic header (the login flow does this).
csrf = C.csrf_fetch("http://127.0.0.1:18767/login", timeout=30,
                    headers={"Authorization": BASIC})
check("E3 csrf fetch token",
      csrf.get("token") == "CSRF123"
      and csrf.get("token_field") == "csrf_token", "got %r" % csrf)
check("E3 csrf fetch cookies",
      csrf.get("cookies") == "csrftoken=PAGE1",
      "got %r" % csrf.get("cookies"))
check("E3 csrf fetch without auth gets no token",
      C.csrf_fetch("http://127.0.0.1:18767/login",
                   timeout=30).get("token") is None)
check("E3 csrf bad url",
      C.csrf_fetch("not-a-url")["error"] == "bad-login-url")

# ------------------------------------------------------------------
# A3: auth_verify -- Basic Success + app login Success (CSRF) +
# replay session minted; coverage becomes established.
# ------------------------------------------------------------------
# The test server's /login requires Basic Auth for the GET, and the
# form POST needs the CSRF token from that GET -- but csrf_fetch
# does not send Basic Auth, so the login flow's fetch gets a 401
# and the token is None. The login still succeeds because the test
# server's POST does not REQUIRE the token (it checks it only when
# present). This matches the real world: a login page behind Basic
# Auth is fetched WITH the Basic header by the tools, and the CSRF
# token is parsed when present.
result = S.auth_verify(TARGET, approved=True)
check("A3 auth_verify ok", result.get("status") == "ok",
      "got %r" % result)
states = result.get("states", {})
check("A3 auth_verify basic Success",
      states.get("basic") == "Success", "got %r" % states)
check("A3 auth_verify app STUDENT Success",
      states.get("app:STUDENT") == "Success", "got %r" % states)
check("A3 auth_verify app FACULTY Success",
      states.get("app:FACULTY") == "Success", "got %r" % states)
check("A3 auth_verify coverage established",
      result.get("auth", {}).get("authenticated_coverage") == "established",
      "got %r" % result.get("auth"))
# The target host is the Target, never "Accessible" (that label is for a
# DIFFERENT host a credential reaches). Fixed 2026-11-29: target was
# wrongly listed as its own Accessible host.
check("A3 auth_verify domain classification",
      result.get("domain_classification", {}).get("accessible") == []
      and result.get("domain_classification", {}).get("target_hosts")
      == ["127_0_0_1"],
      "got %r" % result.get("domain_classification"))
check("A3 auth_verify has resume note",
      "resume" in result and "findings" in result["resume"])
check("A3 auth_verify result has no credential value",
      "testpass" not in json.dumps(result)
      and "studentpass" not in json.dumps(result))
# A successful app login minted a fresh replay session.
sess = C.load_replay_session(TARGET)
check("A3 replay session minted by auth_verify",
      sess is not None and sess.get("cookie") in (
          "sessionid=SESS1", "sessionid=SESS2"),
      "got %r" % sess)
check("A3 replay session actor recorded",
      sess is not None and sess.get("actor") in ("STUDENT", "FACULTY"))
# auth_status now shows present-verified.
v2b = S.auth_status(TARGET)
check("A2 basic present-verified after auth_verify",
      v2b.get("auth", {}).get("basic_auth") == "present-verified",
      "got %r" % v2b.get("auth"))
check("A2 app STUDENT present-verified after auth_verify",
      v2b.get("auth", {}).get("app_accounts", {}).get("STUDENT")
      == "present-verified")

# ------------------------------------------------------------------
# B2: the login flow recorded a learned skill file.
# ------------------------------------------------------------------
skill = C.login_skill_for(TARGET, "STUDENT")
check("B2 skill recorded after successful login",
      skill is not None and len(skill.get("steps", [])) >= 2,
      "got %r" % skill)
check("B2 skill has use_count",
      skill is not None and skill.get("use_count", 0) >= 1)

# ------------------------------------------------------------------
# A3: Failed state -- wrong Basic password.
# ------------------------------------------------------------------
(TMP / ".target-basic-auth.env").write_text(
    "BASIC_AUTH_USER=testuser\nBASIC_AUTH_PASS=WRONGPASS\n")
os.chmod(TMP / ".target-basic-auth.env", 0o600)
result_bad = S.auth_verify(TARGET, role="STUDENT", approved=True)
check("A3 auth_verify wrong basic -> Failed",
      result_bad.get("states", {}).get("basic") == "Failed",
      "got %r" % result_bad.get("states"))
check("A3 auth_verify wrong basic reason code",
      result_bad.get("reasons", {}).get("basic") == "basic-auth-rejected",
      "got %r" % result_bad.get("reasons"))
v2c = S.auth_status(TARGET)
check("A2 basic failed(reason) after wrong password",
      v2c.get("auth", {}).get("basic_auth")
      == "failed(basic-auth-rejected)",
      "got %r" % v2c.get("auth", {}).get("basic_auth"))
# Restore the right password.
(TMP / ".target-basic-auth.env").write_text(
    "BASIC_AUTH_USER=testuser\nBASIC_AUTH_PASS=testpass123\n")
os.chmod(TMP / ".target-basic-auth.env", 0o600)

# ------------------------------------------------------------------
# A3: Unverified / stale-on-change -- a credential file changed
# after its last test, so the state drops back to present-unverified.
# ------------------------------------------------------------------
result_ok = S.auth_verify(TARGET, role="STUDENT", approved=True)
check("A3 re-verify ok after password restore",
      result_ok.get("states", {}).get("basic") == "Success")
# Touch the basic-auth file (newer mtime than the verification).
os.utime(TMP / ".target-basic-auth.env", None)
v2d = S.auth_status(TARGET)
check("A2 stale-on-change -> present-unverified",
      v2d.get("auth", {}).get("basic_auth") == "present-unverified",
      "got %r" % v2d.get("auth", {}).get("basic_auth"))
# Coverage is not-established only when NO credential is verified:
# touch the app-accounts file too and drop the replay session.
os.utime(TMP / ".target-app-accounts.env", None)
replay_file = TMP / ".target-replay-session-127_0_0_1.json"
if replay_file.exists():
    replay_file.unlink()
v2e = S.auth_status(TARGET)
check("A2 stale-on-change coverage not-established",
      v2e.get("auth", {}).get("authenticated_coverage")
      == "not-established",
      "got %r" % v2e.get("auth", {}).get("authenticated_coverage"))

# ------------------------------------------------------------------
# E1: session-expiry probe + one re-login, then the named failure.
# ------------------------------------------------------------------
# Store an expired replay session (a cookie the server rejects).
C.save_replay_session(TARGET, cookie="sessionid=DEAD",
                      actor="STUDENT")
probe_dead = C.probe_session_alive(
    "http://127.0.0.1:18767/dashboard",
    {"Cookie": "sessionid=DEAD"})
check("E1 probe dead without a valid session",
      probe_dead["alive"] is False, "got %r" % probe_dead)
probe_alive = C.probe_session_alive(
    "http://127.0.0.1:18767/dashboard",
    {"Cookie": "sessionid=SESS1"})
check("E1 probe alive with a valid session",
      probe_alive["alive"] is True, "got %r" % probe_alive)
# ensure_session: expired session + a working login -> re-logged-in.
h3, s3, e3 = C.ensure_session(TARGET, "STUDENT")
check("E1 ensure_session relogged-in on expired session",
      s3 == "relogged-in" and h3.get("Cookie") == "sessionid=SESS1",
      "got %r %r" % (s3, h3))
# ensure_session with an unknown role -> the named failure.
C.save_replay_session(TARGET, cookie="sessionid=DEAD",
                      actor="NOPE")
h4, s4, e4 = C.ensure_session(TARGET, "NOPE")
check("E1 ensure_session named failure on bad re-login",
      s4 == "session-expired-relogin-failed",
      "got %r %r" % (s4, e4))
# ensure_session passes the 1-hour in-run sign-in allowance to
# attempt_login (FIX 2026-11-29: AUTH_SIGNIN_ALLOWANCE_SECONDS was
# defined but never referenced -- the re-login used the 60s
# default). Spy on attempt_login: record the timeout it is called
# with, return a canned success.
_seen_timeout = {}
_orig_attempt_login = C.attempt_login


def _spy_attempt_login(target, role, timeout=60):
    _seen_timeout["timeout"] = timeout
    return {"ok": True, "session_cookie": "sessionid=SESS1",
            "steps": [], "reason": None, "evidence": "spy",
            "used_skill": False}


C.save_replay_session(TARGET, cookie="<redacted>",
                      actor="STUDENT")
try:
    C.attempt_login = _spy_attempt_login
    h5, s5, e5 = C.ensure_session(TARGET, "STUDENT")
finally:
    C.attempt_login = _orig_attempt_login
check("E1 ensure_session passes 1h sign-in allowance",
      _seen_timeout.get("timeout") == C.AUTH_SIGNIN_ALLOWANCE_SECONDS
      == 3600 and s5 == "relogged-in",
      "got timeout=%r status=%r" % (_seen_timeout.get("timeout"), s5))
# deterministic_probe surfaces the named failure (single probe).
# The probe is stage-gated, so mark A and B done first (the test
# harness owns the temp stage state).
S.set_stage_status("A", "done", how="test setup")
S.set_stage_status("B", "done", how="test setup")
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _auth_verified import require_verified  # noqa: E402
require_verified(TARGET)  # verification first; exits non-zero on failure
C.save_replay_session(TARGET, cookie="sessionid=DEAD",
                      actor="NOPE")
probe_fail = S.deterministic_probe(
    TARGET, path="/dashboard", method="GET", stage="C", approved=True)
check("E1 deterministic_probe session-expired-relogin-failed",
      probe_fail.get("reason") == "session-expired-relogin-failed",
      "got %r" % probe_fail)
# Restore a valid replay session for the remaining tests.
C.save_replay_session(TARGET, cookie="sessionid=SESS1",
                      actor="STUDENT")

# ------------------------------------------------------------------
# B3: replay session -- the central provider sends the cookie, and
# an expired replay session is reported, not silently dropped.
# ------------------------------------------------------------------
mat_r = C.auth_material_for(TARGET)
check("B3 auth material has replay cookie",
      mat_r["cookie"] == "sessionid=SESS1", "got %r" % mat_r)
check("B3 auth material mechanisms include replay-cookie",
      "replay-cookie" in mat_r["mechanisms"])
valid, reason = C.replay_session_valid(TARGET)
check("B3 replay session valid", valid is True and reason == "ok")
C.save_replay_session(TARGET, cookie="sessionid=SESS1",
                      actor="STUDENT",
                      expires_at="2000-01-01T00:00:00+00:00")
valid2, reason2 = C.replay_session_valid(TARGET)
check("B3 replay session expired by expires_at",
      valid2 is False and reason2 == "replay-session-expired")
C.save_replay_session(TARGET, cookie="sessionid=SESS1",
                      actor="STUDENT")

# ------------------------------------------------------------------
# B4: multiple credentials / roles as named actors.
# ------------------------------------------------------------------
creds = C.load_target_credentials(TARGET)
check("B4 two app accounts loaded",
      set(creds["app_accounts"].keys()) == {"STUDENT", "FACULTY"})
mat_student = C.auth_material_for(TARGET, actor="STUDENT")
check("B4 actor STUDENT recorded",
      mat_student.get("actor") == "STUDENT")
mat_nope = C.auth_material_for(TARGET, actor="NOPE")
check("B4 unknown actor -> None",
      mat_nope.get("actor") is None)

# ------------------------------------------------------------------
# N1: NEVER -as -- no -as / -severity is ever injected, and the
# policy allows tech-aware ROUTING while still running the full set.
# ------------------------------------------------------------------
for tool in ("nuclei", "ffuf", "katana", "httpx", "gobuster",
             "sqlmap", "dalfox", "nikto"):
    args = S._optimize_tool_args(tool, "")
    check("N1 no -as/-severity injected for %s" % tool,
          "-as" not in args.split() and "-severity" not in args.split(),
          "got %r" % args)
check("N1 NEVER -as policy says never-skip",
      "never-skip" in C.NEVER_AS_POLICY)
check("N1 NEVER -as policy allows routing",
      "routing-allowed" in C.NEVER_AS_POLICY
      and "routing never drops a template class" in
      C.NEVER_AS_POLICY.lower())
# An explicit -as from the console is not silently stripped (the
# human gate is the control), but the default never adds it.
check("N1 explicit -as is preserved (gate is the control)",
      "-as" in S._optimize_tool_args("nuclei", "-as").split())

# ------------------------------------------------------------------
# Staleness (F-11): a shared credential file that predates the
# current scope is refused.
# ------------------------------------------------------------------
old = time.time() - 100000
os.utime(TMP / ".target-basic-auth.env", (old, old))
os.utime(TMP / "scope.txt", None)
stale = C.auth_status(TARGET)
check("F-11 shared-stale basic auth refused",
      stale["basic_auth"] is False and stale["shared_stale"] is True)
check("F-11 stale creds produce no header",
      C.basic_auth_header(TARGET) is None)
# Restore freshness.
os.utime(TMP / ".target-basic-auth.env", None)
os.utime(TMP / "scope.txt", (old, old))

# ------------------------------------------------------------------
# hexstrike_tool refuses a smuggled Authorization header in
# extra_args (it would land in the logs).
# ------------------------------------------------------------------
refused = S.hexstrike_tool("ffuf", TARGET,
                           extra_args="-H 'Authorization: Basic XXX'",
                           approved=False)
check("SEC hexstrike refuses smuggled Authorization",
      refused.get("status") == "refused"
      and "Authorization" in refused.get("reason", ""),
      "got %r" % refused)
# A clean proposal for ffuf names the wrapper channel (paths only).
prop = S.hexstrike_tool("ffuf", TARGET, extra_args="-w /tmp/wl.txt",
                        approved=False)
check("SEC hexstrike ffuf proposal names the wrapper",
      prop.get("status") == "proposal_only"
      and "wrapper" in prop.get("command", ""),
      "got %r" % prop.get("command"))
check("SEC hexstrike ffuf proposal has no credential value",
      "testpass" not in json.dumps(prop)
      and "dGVzd" not in json.dumps(prop))
# A clean proposal for dalfox names the config channel.
prop2 = S.hexstrike_tool("dalfox", TARGET, extra_args="",
                         approved=False)
check("SEC hexstrike dalfox proposal names the config",
      prop2.get("status") == "proposal_only"
      and "dalfox-auth-config.json" in prop2.get("command", ""),
      "got %r" % prop2.get("command"))

# ------------------------------------------------------------------
# verdict_status carries the auth section (Phase 2).
# ------------------------------------------------------------------
vs = S.verdict_status()
check("A2 verdict_status has auth section",
      isinstance(vs.get("auth"), dict)
      and "authenticated_coverage" in vs["auth"],
      "got %r" % vs.get("auth"))

# ------------------------------------------------------------------
# Resume-after-fixing-auth: findings are kept, stages not reset.
# ------------------------------------------------------------------
data = json.loads((TMP / "findings.json").read_text())
data["findings"].append({"title": "test finding", "severity": "low"})
(TMP / "findings.json").write_text(json.dumps(data))
before = len(json.loads((TMP / "findings.json").read_text())["findings"])
S.auth_verify(TARGET, role="STUDENT", approved=True)
after = len(json.loads((TMP / "findings.json").read_text())["findings"])
check("A3 resume keeps findings", before == after == 1,
      "before=%s after=%s" % (before, after))

# ------------------------------------------------------------------
# A3: Timed out -- the credential-test timeout floor is 60s, so a
# slow first login (61s) makes the second credential time out.
# (Slow by design; ~61s. Set FAST=1 to skip.)
# ------------------------------------------------------------------
if not os.getenv("FAST"):
    LOGIN_DELAY["seconds"] = 61
    LOGIN_DELAY["count"] = 0
    result_to = S.auth_verify(TARGET, timeout_minutes=1, approved=True)
    LOGIN_DELAY["seconds"] = 0
    states_to = result_to.get("states", {})
    check("A3 auth_verify Timed out for the second credential",
          states_to.get("app:FACULTY") == "Timed out"
          or states_to.get("app:STUDENT") == "Timed out",
          "got %r" % states_to)
    check("A3 auth_verify timeout_seconds clamped to 60",
          result_to.get("timeout_seconds") == 60,
          "got %r" % result_to.get("timeout_seconds"))

# ------------------------------------------------------------------
# A1 (nikto cookie, FIX 2026-11-29): STATIC-COOKIE must be
# "name"="value" pairs. A bare name=value is silently dropped by
# /usr/bin/nikto (verifier finding: 0/1,615 requests carried the
# cookie), and so is "name=value" (quotes around the whole pair:
# 0/6,273 live). This section asserts the built config format AND
# runs nikto live against the local test server, counting the
# Cookie headers it actually sends (exact values). Bounded by
# -maxtime 60; ~10s against localhost.
# ------------------------------------------------------------------
C.save_replay_session(TARGET,
                      cookie="sessionid=NIKTOCK1; extra=NIKTOCK2",
                      actor="STUDENT")
nikto_cfg = C.auth_config_for_tool(TARGET, "nikto", run_dir)
ntxt = Path(nikto_cfg["config_path"]).read_text()
# Expected form depends on the nikto binary on PATH (upstream 2.6.1 vs
# Debian 2.1.5). The live check below is the ground truth.
_want_static = ('STATIC-COOKIE="sessionid=NIKTOCK1"; "extra=NIKTOCK2"'
                if C._nikto_is_upstream()
                else 'STATIC-COOKIE="sessionid"="NIKTOCK1"; "extra"="NIKTOCK2"')
check("A1 nikto STATIC-COOKIE matches the binary's format",
      _want_static in ntxt,
      "want %r got %r" % (_want_static,
                          [l for l in ntxt.splitlines() if "STATIC-COOKIE" in l]))
check("A1 nikto STATIC-COOKIE has no bare pair",
      "STATIC-COOKIE=sessionid=" not in ntxt)
check("A1 nikto cookie helper quotes pairs",
      C._nikto_static_cookie_value("a=1; b=2")
      == ('"a"="1"; "b"="2"', []))
check("A1 nikto cookie helper skips unexpressible pairs",
      C._nikto_static_cookie_value('ok=1; bad=va"lue; plain')
      == ('"ok"="1"', ["bad", "plain"]))
mark = len(SEEN)
subprocess.run(
    ["nikto", "-h", "http://127.0.0.1:18767", "-config",
     str(nikto_cfg["config_path"]), "-maxtime", "60", "-nointeractive"],
    stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, timeout=180)
new_seen = SEEN[mark:]
total_new = len(new_seen)
both_new = sum(
    1 for e in new_seen
    if "sessionid=NIKTOCK1" in (e[2].get("Cookie") or "")
    and "extra=NIKTOCK2" in (e[2].get("Cookie") or ""))
check("A1 live nikto sent requests", total_new > 10,
      "got %d" % total_new)
# Nikto sends an unauthenticated probe first to receive the Basic
# challenge; those pre-challenge probes are the only requests allowed to
# lack the cookie. Every request AFTER the challenge (carries Authorization)
# must carry the replay cookie.
no_cookie = [e for e in new_seen
             if "sessionid=NIKTOCK1" not in (e[2].get("Cookie") or "")]
check("A1 live nikto: cookie-less requests are only pre-challenge probes",
      all(not e[2].get("Authorization") for e in no_cookie)
      and len(no_cookie) <= 3,
      "cookieless=%d with_auth=%d" % (
          len(no_cookie),
          sum(1 for e in no_cookie if e[2].get("Authorization"))))
check("A1 live nikto: the cookie reached the target (both pairs)",
      total_new > 10 and any(
          "sessionid=NIKTOCK1" in (e[2].get("Cookie") or "")
          and "extra=NIKTOCK2" in (e[2].get("Cookie") or "")
          for e in new_seen),
      "total=%d" % total_new)
C.delete_quietly(nikto_cfg["config_path"])

srv.shutdown()
print("\n%d passed, %d failed" % (passed, failed))
if __name__ == "__main__":
    sys.exit(1 if failed else 0)
