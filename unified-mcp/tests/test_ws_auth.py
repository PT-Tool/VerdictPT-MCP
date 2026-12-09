#!/usr/bin/env python3
"""WS-AUTH tests: Phase 2 auth mechanisms A1-A4, B1-B8, C1-C5, D1-D6.

Runs against a LOCAL fixture (tests/fixtures/auth_app.py) on 127.0.0.1 over
HTTP and HTTPS with ephemeral ports, inside a temp PIPELINE_DIR. Nothing
touches the live pipeline, real targets, or live state files.

Dry-run rung 2 is covered by the per-credential outcome table in section 4:
every fixture credential gets a named outcome, and the captcha page ends as
Failed(captcha-challenge-present) with no credential submitted into it.

Usage: <hexstrike venv python> -I tests/test_ws_auth.py
"""
import json
import os
import re
import time
import shutil
import socket
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
MCP_DIR = HERE.parent
sys.path.insert(0, str(MCP_DIR))
sys.path.insert(0, str(HERE / "fixtures"))

TMP = Path(tempfile.mkdtemp(prefix="verdict-ws-auth-"))
os.environ["PIPELINE_DIR"] = str(TMP)
(TMP / "runs").mkdir(parents=True, exist_ok=True)

import target_credentials as C  # noqa: E402
import degraded  # noqa: E402
import auth_app  # noqa: E402

PASS = 0
FAIL = 0
ROWS = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        ROWS.append(("PASS", name, ""))
    else:
        FAIL += 1
        ROWS.append(("FAIL", name, str(detail)[:240]))


def write_scope(*lines):
    (TMP / "scope.txt").write_text("# ws-auth fixture scope\n" + "\n".join(lines) + "\n")


def write_env(name, pairs):
    path = TMP / name
    path.write_text("".join("%s=%s\n" % (k, v) for k, v in pairs), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def write_json(name, data):
    path = TMP / name
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def prompts_for(base, roles=None):
    """Human-written login prompts (B1) for the fixture accounts. tls_verify is
    set false only for the https base (self-signed fixture certificate)."""
    tls_off = base.startswith("https://")
    specs = {
        "STUDENT": ("/login", {"status": 302, "url_contains": "/dashboard"}),
        "CITIZEN": ("/login", {"status": 302, "url_contains": "/dashboard"}),
        "ADMIN": ("/login", {"status": 302, "url_contains": "/dashboard"}),
        "MFA_USER": ("/login", {"status": 302, "url_contains": "/dashboard"}),
        "EMAIL_MFA": ("/login", {"status": 302, "url_contains": "/dashboard"}),
        "SMS_MFA": ("/login", {"status": 302, "url_contains": "/dashboard"}),
        "PUSH_MFA": ("/login", {"status": 302, "url_contains": "/dashboard"}),
        "CAPTCHA_USER": ("/captcha-login", {"status": 302, "url_contains": "/dashboard"}),
        "IDP_USER": ("/idp-login", {"status": 302, "url_contains": "/dashboard"}),
    }
    out = {}
    for role, (path, signal) in specs.items():
        if roles and role not in roles:
            continue
        prompt = {"kind": "form", "login_url": base + path,
                  "fields": {"username": "email", "password": "password"},
                  "success_signal": signal, "notes": "fixture prompt"}
        if tls_off:
            prompt["tls_verify"] = False
        out[role] = prompt
    return out


def accounts_env():
    pairs = []
    for role, (email, password, _kind) in auth_app.ACCOUNTS.items():
        pairs.append(("APP_" + role, "%s:%s" % (email, password)))
    pairs.append(("TOTP_MFA_USER", auth_app.TOTP_SECRET))
    return pairs


def setup_target(fx, host_key_scope="127.0.0.1"):
    """Seed scope, credentials and prompts for the fixture host."""
    write_scope(host_key_scope)
    key = C.sanitize_target("127.0.0.1")
    write_env(".target-app-accounts-%s.env" % key, accounts_env())
    write_env(".target-basic-auth-%s.env" % key,
              [("BASIC_AUTH_USER", auth_app.BASIC_USER),
               ("BASIC_AUTH_PASS", auth_app.BASIC_PASS)])
    write_json(".target-login-prompts-%s.json" % key, prompts_for(fx.http_base))
    # Remove learned skills and replay sessions from earlier sections.
    for name in (".target-login-skills-%s.json" % key,
                 ".target-replay-session-%s.json" % key):
        p = TMP / name
        if p.exists():
            p.unlink()


def set_prompts(fx, base):
    key = C.sanitize_target("127.0.0.1")
    write_json(".target-login-prompts-%s.json" % key, prompts_for(base))


def run_attempt(fx, base, role):
    """attempt_login against the given fixture base (http or https)."""
    target = base + "/login"
    set_prompts(fx, base)
    return C.attempt_login(target, role, timeout=20)


def main():
    fx = auth_app.AuthFixture(TMP / "tls")
    try:
        run(fx)
    except Exception as exc:  # an unexpected error is a recorded failure
        check("suite ran to completion", False,
              "%s: %s" % (type(exc).__name__, exc))
    finally:
        fx.close()
        degraded_path = TMP / "runs" / "degraded.json"
        leak = ""
        if degraded_path.exists():
            leak = degraded_path.read_text(encoding="utf-8", errors="replace")
        check("no credential value in degraded records",
              "stud-pass-1" not in leak and "vbasic-secret-10" not in leak
              and "citz-pass-2" not in leak, leak[:120])
        print("")
        for status, name, detail in ROWS:
            print("%s: %s%s" % (status, name, (" :: " + detail) if status == "FAIL" else ""))
        print("")
        print("WS-AUTH TEST: %d passed, %d failed" % (PASS, FAIL))
        shutil.rmtree(TMP, ignore_errors=True)
    return 1 if FAIL else 0


def run(fx):
    http = fx.http_base
    target = http + "/login"

    # ---- 1. Host keys: IPv4 stable, IPv6 distinct (scope/credential bypass) ----
    check("keys: IPv4 keys unchanged (13_206_190_44)",
          C.sanitize_target("13.206.190.44") == "13_206_190_44")
    check("keys: IPv4 with port keeps host key",
          C.sanitize_target("http://127.0.0.1:9000/x") == "127_0_0_1")
    check("keys: IPv6 hosts do not collapse to one key",
          C.sanitize_target("http://[::1]:8080/") != C.sanitize_target("http://[::2]/"))
    write_scope("[::1]")
    write_env(".target-app-accounts-%s.env" % C.sanitize_target("[::1]"),
              [("APP_STUDENT", "v6@fixture.test:v6-pass")])
    check("scope: IPv6 creds NOT served to another IPv6 host",
          C.load_target_credentials("http://[::2]/x")["app_accounts"] == {})
    check("scope: IPv6 creds ARE served to the scoped IPv6 host",
          "STUDENT" in C.load_target_credentials("http://[::1]/x")["app_accounts"])
    write_scope("# nothing")
    write_scope("127.0.0.1")
    setup_target(fx)

    # ---- 2. A4: origin-scoped headers; redirects are never followed ----
    check("A4: same origin (path differs) is the same origin",
          C.same_origin(http + "/a", http + "/b"))
    check("A4: different port is a different origin",
          not C.same_origin(http + "/a", "http://127.0.0.1:1/a"))
    check("A4: different scheme is a different origin",
          not C.same_origin(http + "/a", fx.https_base + "/a"))
    check("A4: different host name (localhost) is a different origin",
          not C.same_origin(http + "/a", "http://localhost:%s/a" % fx.state.port_http))
    basic_hdr = C.auth_headers_for_url(http + "/login", http + "/basic/secret")
    check("A4: same-origin request gets the Authorization header",
          "Authorization" in basic_hdr)
    check("A4: cross-origin request gets NO credential headers",
          C.auth_headers_for_url(http + "/login", "http://localhost:%s/x" % fx.state.port_http) == {})
    st, _h, loc, _b = C._http_request("GET", http + "/leave")
    check("A4: the module does not follow a redirect (302 returned, Location kept)",
          st == 302 and loc and "localhost" in loc, (st, loc))

    # ---- 2b. Bugs hunt (coordinator): BUG-C1 userinfo spoof, BUG-C2 IPv6 keys ----
    check("BUG-C2: two different IPv6 hosts never share a credential key",
          C.sanitize_target("http://[2001:db8::1]/") != C.sanitize_target("http://[2001:db8::99]/"),
          (C.sanitize_target("http://[2001:db8::1]/"), C.sanitize_target("http://[2001:db8::99]/")))
    write_scope("[2001:db8::1]")
    write_env(".target-app-accounts-%s.env" % C.sanitize_target("[2001:db8::1]"),
              [("APP_STUDENT", "v6b@fixture.test:v6b-pass")])
    check("BUG-C2: [2001:db8::1] credentials are NOT served for [2001:db8::99]",
          C.load_target_credentials("http://[2001:db8::99]/x")["app_accounts"] == {})
    check("KEY: foo.bar and foo-bar never share a credential key",
          C.sanitize_target("foo.bar") != C.sanitize_target("foo-bar"),
          (C.sanitize_target("foo.bar"), C.sanitize_target("foo-bar")))
    write_scope("127.0.0.1")
    setup_target(fx)
    spoof = "http://127.0.0.1:%d@127.0.0.2:%d/x" % (fx.state.port_http, fx.state.port_http)
    check("BUG-C1: a userinfo-spoofed URL is detected as userinfo",
          C.url_has_userinfo(spoof) is True)
    check("BUG-C1: a userinfo-spoofed URL is served NO credentials (named host in scope)",
          C.load_target_credentials(spoof) == {"basic_auth": None, "app_accounts": {}},
          C.load_target_credentials(spoof))
    check("BUG-C1: a userinfo-spoofed URL gets NO auth headers from any path",
          C.auth_headers_for(spoof)[0] == {} and C.auth_headers_for_url(target, spoof) == {})
    check("BUG-C1: the genuine URL for the same host still gets its credentials",
          (C.load_target_credentials(target)["basic_auth"] or [None])[0] == auth_app.BASIC_USER)

    # ---- 3. B1: a login with no success signal can never be verified ----
    check("B1: empty success signal never matches",
          C._success_matches({}, 302, "/dashboard", "welcome") is False)
    before = fx.state.hits["POST /login"]
    no_signal = prompts_for(http)
    no_signal["STUDENT"].pop("success_signal")
    write_json(".target-login-prompts-%s.json" % C.sanitize_target("127.0.0.1"), no_signal)
    # Auto mode (2026-11-29): with no success_signal the checker reads the real
    # login form and classifies the response itself. The correct login succeeds
    # on strong evidence; a wrong one is a named failure, never a silent pass.
    r = C.attempt_login(target, "STUDENT", timeout=20)
    check("B1: no success_signal + the real form + correct password: verified by auto mode",
          r.get("ok") is True, r)
    check("B1: the auto-mode login was a single POST to the form action",
          fx.state.hits["POST /login"] == before + 1, fx.state.hits["POST /login"])
    set_prompts(fx, http)

    # ---- 4. Dry-run rung 2: named outcome per credential ----
    outcomes = {}
    for role in auth_app.ACCOUNTS:
        outcomes[role] = run_attempt(fx, http, role)
    rung2_expect = {
        "STUDENT": (True, None), "CITIZEN": (True, None), "ADMIN": (True, None),
        "MFA_USER": (True, None),
        "EMAIL_MFA": (False, "mfa-code-required"),
        "SMS_MFA": (False, "mfa-sms-unsupported"),
        "PUSH_MFA": (False, "mfa-push-unsupported"),
        "CAPTCHA_USER": (False, "captcha-challenge-present"),
        "IDP_USER": (False, "idp-delegated-sign-in"),
    }
    for role, (ok_exp, reason_exp) in rung2_expect.items():
        got = outcomes[role]
        check("rung2: %s -> %s" % (role, reason_exp or "ok"),
              bool(got.get("ok")) == ok_exp and got.get("reason") == reason_exp,
              "ok=%s reason=%s" % (got.get("ok"), got.get("reason")))
    check("rung2: captcha page received NO credential submission",
          fx.state.hits["POST /captcha-login"] == 0,
          fx.state.hits["POST /captcha-login"])
    cap_ev = outcomes["CAPTCHA_USER"].get("evidence", "")
    check("rung2: captcha evidence names the route (human-minted replay), not a bypass",
          "human" in cap_ev and "C4" in cap_ev, cap_ev[:160])
    idp_ev = outcomes["IDP_USER"].get("evidence", "")
    check("rung2: IdP evidence names only the host, never the redirect URL",
          "idp.fixture.invalid" in idp_ev and "client=verdict" not in idp_ev, idp_ev[:160])
    check("rung2: unsupported MFA never attempts a TOTP code",
          all("fresh TOTP" not in " ".join(s.get("note", "") for s in outcomes[r].get("steps", []))
              for r in ("EMAIL_MFA", "SMS_MFA", "PUSH_MFA")))
    check("rung2: TOTP login submits a fresh code and succeeds",
          any("fresh TOTP" in s.get("note", "") for s in outcomes["MFA_USER"].get("steps", [])))
    check("rung2: successful logins return a session cookie",
          bool(outcomes["STUDENT"].get("session_cookie")))
    # wrong password: write a single bad account, then restore
    key = C.sanitize_target("127.0.0.1")
    bad = accounts_env()
    bad = [(k, ("student@fixture.test:wrong-password-xyz" if k == "APP_STUDENT" else v))
           for k, v in bad]
    write_env(".target-app-accounts-%s.env" % key, bad)
    rw = run_attempt(fx, http, "STUDENT")
    check("rung2: wrong password -> login-failed-success-signal-not-met, no cookie",
          rw.get("reason") == "login-failed-success-signal-not-met" and not rw.get("session_cookie"),
          rw.get("reason"))
    check("rung2: wrong-password evidence carries no password text",
          "wrong-password-xyz" not in json.dumps(rw) and "stud-pass-1" not in json.dumps(rw))
    setup_target(fx)

    # ---- 4b. Role gate and session use (B5) ----
    stud = run_attempt(fx, http, "STUDENT")
    admin = run_attempt(fx, http, "ADMIN")
    import urllib.request
    def get(path, cookie):
        req = urllib.request.Request(http + path, headers={"Cookie": cookie})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code
    check("B5: ADMIN session reaches the role-gated page",
          get("/role/admin", admin.get("session_cookie") or "") == 200)
    check("B5: STUDENT session is refused the role-gated page (403)",
          get("/role/admin", stud.get("session_cookie") or "") == 403)

    # ---- 4c. HTTPS: verification ON by default, explicit opt-in per prompt ----
    https = fx.https_base
    strict = prompts_for(https)
    for p in strict.values():
        p.pop("tls_verify", None)
    write_json(".target-login-prompts-%s.json" % key, strict)
    rs = C.attempt_login(https + "/login", "STUDENT", timeout=20)
    check("HTTPS: self-signed certificate is refused by default (verification on)",
          not rs.get("ok") and rs.get("reason") == "login-page-fetch-failed", rs.get("reason"))
    ro = run_attempt(fx, https, "STUDENT")
    check("HTTPS: login succeeds with explicit tls_verify:false opt-in",
          bool(ro.get("ok")) and bool(ro.get("session_cookie")), ro.get("reason"))

    # ---- 5. Basic auth on a protected path (A1) ----
    det = C.detect_basic_auth(http + "/basic/secret")
    check("basic: protected path challenges with Basic",
          det.get("challenged") is True, det)
    check("basic: an unprotected path does not challenge",
          C.detect_basic_auth(http + "/login").get("challenged") is False)

    # ---- 6. B6 replay session lifetime and B5 actor separation ----
    def write_replay(minted_at, actor="STUDENT", cookie="sid=fixture-value"):
        data = {"cookie": cookie, "bearer": None, "expires_at": None,
                "minted_at": minted_at, "minted_by": "auth_verify", "actor": actor}
        return write_json(".target-replay-session-%s.json" % key, data)
    now = datetime.now(timezone.utc)
    write_replay(now.isoformat())
    check("B6: a fresh replay session is valid",
          C.replay_session_valid(target) == (True, "ok"), C.replay_session_valid(target))
    write_replay((now - timedelta(hours=7)).isoformat())
    check("B6: a session older than the max age is refused",
          C.replay_session_valid(target) == (False, "replay-session-max-age-exceeded"),
          C.replay_session_valid(target))
    write_replay("")
    check("B6: a session with no mint time is refused",
          C.replay_session_valid(target)[0] is False)
    write_replay(now.isoformat(), actor="STUDENT")
    mat_other = C.auth_material_for(target, actor="CITIZEN")
    check("B5: a session minted for STUDENT is never CITIZEN's identity",
          mat_other["cookie"] is None and mat_other["replay_reason"] == "replay-session-other-actor",
          mat_other.get("replay_reason"))
    check("B5: the same session still serves STUDENT",
          C.auth_material_for(target, actor="STUDENT")["cookie"] is not None)

    # ---- 7. B7: probe errors do not spend the one re-login; expired -> one login ----
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
    dead = prompts_for("http://127.0.0.1:%d" % closed_port)
    write_json(".target-login-prompts-%s.json" % key, dead)
    write_replay(now.isoformat(), actor="STUDENT")
    status_pe = C.ensure_session(target, "STUDENT")[1]
    check("B7: a transport failure is 'probe-error' (no re-login spent)",
          status_pe == "probe-error", status_pe)
    set_prompts(fx, http)
    write_replay((now - timedelta(hours=2)).isoformat(), actor="STUDENT")
    status_rl = C.ensure_session(target, "STUDENT")[1]
    check("B7: an expired session gets ONE re-login and is persisted",
          status_rl == "relogged-in", status_rl)
    check("B7: the re-login minted a fresh, valid replay session",
          C.replay_session_valid(target)[0] is True)
    check("B7: session probe no longer matches '/authors' as a login page",
          C.LOGIN_PATH_RE.search("/authors") is None
          and C.LOGIN_PATH_RE.search("/login?next=/x") is not None
          and C.LOGIN_PATH_RE.search("http://h/auth/x") is not None)

    # ---- 8. B2 / B8: learned skill holds no secret; CSRF is used ----
    skill_path = TMP / (".target-login-skills-%s.json" % key)
    skill_text = skill_path.read_text() if skill_path.exists() else ""
    check("B2: learned skill file stores steps without a password",
          skill_text and "stud-pass-1" not in skill_text and "steps" in skill_text)
    check("B8: the login page fetch returned a CSRF token and cookies",
          bool(C.csrf_fetch(http + "/login").get("token")))

    # ---- 9. TOTP vectors (RFC 6238, SHA-1, 6 digits) ----
    rfc = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"
    check("TOTP: RFC 6238 vector at T=59 (6-digit tail 287082)",
          C.totp_code(rfc, for_time=59) == "287082", C.totp_code(rfc, for_time=59))
    check("TOTP: an unpadded 26-char secret decodes (padding fix)",
          C.totp_code(auth_app.TOTP_SECRET) is not None)
    check("TOTP: module code matches the independent fixture implementation",
          C.totp_code(auth_app.TOTP_SECRET, for_time=1800000000)
          == auth_app.totp_now(auth_app.TOTP_SECRET, 1800000000))

    # ---- 10. C1/C3/C5 detection and B4 method classification (pure) ----
    check("C1: reCAPTCHA widget -> captcha-challenge-present",
          (C.detect_challenge(200, {}, "<div class=g-recaptcha></div>") or {}).get("reason")
          == "captcha-challenge-present")
    check("C1: hCaptcha widget -> captcha-challenge-present",
          (C.detect_challenge(200, {}, "<div class=h-captcha></div>") or {}).get("reason")
          == "captcha-challenge-present")
    check("C5: Cloudflare challenge script -> waf-challenge-present",
          (C.detect_challenge(403, {}, "<script>cf_chl_opt={}</script>") or {}).get("reason")
          == "waf-challenge-present")
    check("C5: cf-mitigated challenge header -> waf-challenge-present",
          (C.detect_challenge(403, {"cf-mitigated": ["challenge"]}, "") or {}).get("reason")
          == "waf-challenge-present")
    check("C1: an ordinary login page is NOT a challenge",
          C.detect_challenge(200, {}, "<form><input type=password></form>") is None)
    check("C1: challenge evidence names the marker, not the body",
          "<form>" not in (C.detect_challenge(200, {}, "<form><div class=g-recaptcha></form>") or {}).get("evidence", ""))
    check("B4: email code -> email", C.mfa_method("sent a code to your email") == "email")
    check("B4: SMS -> sms", C.mfa_method("we sent a code by text message") == "sms")
    check("B4: push -> push", C.mfa_method("approve the sign-in on your device") == "push")
    check("B4: authenticator app -> totp", C.mfa_method("enter the code from your authenticator app") == "totp")
    check("B4: second-factor URL resolves from the redirect Location",
          C.mfa_action_url(http + "/login", "/mfa/verify", "") == http + "/mfa/verify")
    check("B4: second-factor URL falls back to the form action on the page",
          C.mfa_action_url(http + "/login", None, '<form action="/mfa/verify">') == http + "/mfa/verify")
    check("C3: same-origin redirect is not a delegated sign-in",
          C.external_redirect(http + "/login", "/dashboard") is None)
    check("C3: cross-origin redirect is a delegated sign-in (host only)",
          C.external_redirect(http + "/login", "http://idp.example.invalid/x?t=secret") == "idp.example.invalid")

    # ---- 11. A1 wiring and A3 vault ----
    run_dir = TMP / "runs"
    wired = []
    for tool in C.AUTH_WIRED_TOOLS:
        ch = C.auth_channel_for_tool(target, tool, run_dir)
        if ch.get("kind") in ("config", "wrapper"):
            wired.append(tool)
    check("A1: every AUTH_WIRED_TOOLS entry gets an auth channel",
          set(wired) == set(C.AUTH_WIRED_TOOLS), sorted(set(C.AUTH_WIRED_TOOLS) - set(wired)))
    wp = C.auth_channel_for_tool(target, "wpscan", run_dir)
    check("A1: wpscan refuses with tool-auth-channel-unverified (no silent unauthenticated run)",
          wp.get("kind") == "none" and wp.get("reason") == "tool-auth-channel-unverified", wp)
    check("A1: katana uses the -H header flag", C.auth_channel_for_tool(target, "katana", run_dir).get("flag") == "-H")
    check("A1: arjun uses --headers", C.auth_channel_for_tool(target, "arjun", run_dir).get("flag") == "--headers")
    pol = C.TOOL_REDIRECT_POLICY
    check("A4: katana and arjun carry an explicit no-redirect flag",
          pol["katana"]["no_follow_flag"] == "-dr" and pol["arjun"]["no_follow_flag"] == "--disable-redirects")
    check("A4: dalfox and sqlmap redirect defaults recorded as unverified (residual risk)",
          pol["dalfox"]["verified"] is False and pol["sqlmap"]["verified"] is False)
    weak = TMP / (".target-app-accounts-%s.env" % key)
    os.chmod(weak, 0o644)
    C._MODE_WARNED.discard(str(weak))
    C._read_env_file(weak)
    rows = degraded.read_rows()
    check("A3: a group/world-readable credential file is recorded (not silent)",
          any("mode 644" in json.dumps(r) for r in rows), json.dumps(rows)[-160:])
    os.chmod(weak, 0o600)

    # ---- 12. D1-D4: status reports named states ----
    st2 = C.auth_status_v2(target)
    check("D4: auth status reports replay session state", "replay_session" in st2)
    email_mfa_section(fx, http, target)

# ---------------------------------------------------------------------------
# Email MFA (B4 full form): Mode 1 mailbox read, Mode 2 manual code.
# ---------------------------------------------------------------------------
MBOX_FILE = ".target-mailbox-%s.env" % C.sanitize_target("127.0.0.1")
PENDING_FILE = ".target-mfa-pending-%s.json" % C.sanitize_target("127.0.0.1")
SEEN_CODES = []   # every email code the fixture issued during these checks
CAPTURED = []     # every dict the email MFA functions returned (hygiene grep)


def set_mailbox(fx, **over):
    pairs = {"MAILBOX_HOST": "127.0.0.1", "MAILBOX_PORT": str(fx.imap.port),
             "MAILBOX_USER": auth_app.MAILBOX_USER, "MAILBOX_PASS": auth_app.MAILBOX_PASS,
             "MAILBOX_SENDER": auth_app.MAILBOX_SENDER, "MAILBOX_TLS": "false"}
    pairs.update(over)
    write_env(MBOX_FILE, list(pairs.items()))


def clear_mailbox():
    p = TMP / MBOX_FILE
    if p.exists():
        p.unlink()


def clear_pending():
    p = TMP / PENDING_FILE
    if p.exists():
        p.unlink()


class Env:
    """Temporary os.environ overrides, restored on exit."""

    def __init__(self, **kv):
        self.kv = {k: str(v) for k, v in kv.items()}
        self.old = {}

    def __enter__(self):
        for k, v in self.kv.items():
            self.old[k] = os.environ.get(k)
            os.environ[k] = v

    def __exit__(self, *_exc):
        for k, old in self.old.items():
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old


def email_mfa_section(fx, http, target):
    fast = dict(VERDICT_MFA_MAILBOX_TIMEOUT="1", VERDICT_MFA_POLL_SECONDS="0.1")
    sender = auth_app.MAILBOX_SENDER

    def login():
        set_prompts(fx, http)
        r = C.attempt_login(target, "EMAIL_MFA", timeout=20)
        CAPTURED.append(r)
        if fx.state.last_code:
            SEEN_CODES.append(fx.state.last_code)
        return r

    # ---- unit: the arrival rule and the code pattern ----
    def raw_msg(frm, text):
        return ("From: %s\r\nSubject: x\r\nContent-Type: text/plain\r\n\r\n%s\r\n"
                % (frm, text)).encode()
    post = time.time()
    cands = [
        (1, int(post) + 5, raw_msg(sender, "Your verification code is 111111.")),
        (2, int(post) - 3600, raw_msg(sender, "Your verification code is 222222.")),
        (3, int(post) + 5, raw_msg("someone@else.test", "Your verification code is 333333.")),
        (4, int(post) + 5, raw_msg(sender, "Order 2026 ships soon.")),
        (5, int(post) + 5, raw_msg(sender, "Your verification code is 444444.")),
    ]
    hit = C._scan_candidates(cands, baseline=1, post_sent_at=post, sender=sender)
    check("MODE1 rule: only a NEW, post-POST, sender message yields the code",
          hit is not None and hit[0] == "444444", hit)
    check("MODE1 rule: a message at or below the baseline is never read",
          C._scan_candidates(cands[:1], baseline=1, post_sent_at=post, sender=sender) is None)
    check("MODE1 rule: a new UID that arrived before the POST is not read",
          C._scan_candidates(cands[1:2], baseline=1, post_sent_at=post, sender=sender) is None)
    check("MODE1 rule: a bare number is never taken as a code",
          C.CODE_PATTERN.search("Order 2026 ships soon.") is None)

    # ---- MODE 1: end to end on a real IMAP read ----
    set_mailbox(fx)
    clear_pending()
    fx.state.suppress_mail = False
    fx.state.mail_override = None
    before_mail = fx.imap.count()
    before_hits = fx.state.hits["POST /mfa/email"]
    r = login()
    check("MODE1: the code is read from the mailbox and the login succeeds",
          r.get("ok") is True and bool(r.get("session_cookie")) and r.get("reason") is None,
          (r.get("status"), r.get("reason"), r.get("mailbox_reason")))
    check("MODE1: one login POST delivered one mailbox message; the code was submitted once",
          fx.imap.count() == before_mail + 1
          and fx.state.hits["POST /mfa/email"] == before_hits + 1)
    check("MODE1: evidence states the code length and a time, never the code",
          "code length 6" in r.get("evidence", "") and not any(c in json.dumps(r) for c in SEEN_CODES))

    # ---- MODE 1: an older message is never used ----
    set_mailbox(fx)
    fx.state.suppress_mail = True
    old_code = "424242"
    fx.imap.append(sender, "Your verification code is %s." % old_code,
                   arrived=int(time.time()) - 3600)
    hits_before = fx.state.hits["POST /mfa/email"]
    with Env(**fast):
        r = login()
    check("MODE1: an older message is never used (timeout reason, nothing submitted)",
          r.get("mailbox_reason") == "mfa-mailbox-no-code-within-timeout"
          and r.get("status") == "waiting-for-input"
          and fx.state.hits["POST /mfa/email"] == hits_before,
          (r.get("status"), r.get("mailbox_reason")))
    check("MODE1: the old code 424242 never reached the target",
          old_code not in json.dumps(r))
    fx.state.suppress_mail = False

    # ---- MODE 1: a wrong code is rejected ----
    set_mailbox(fx)
    fx.state.mail_override = "000000"
    SEEN_CODES.append("000000")
    r = login()
    check("MODE1: a wrong code gives mfa-code-rejected (failed, not a retry loop)",
          r.get("reason") == "mfa-code-rejected" and r.get("status") == "failed", r.get("reason"))
    fx.state.mail_override = None

    # ---- MODE 1: a missing code gives the timeout reason ----
    set_mailbox(fx)
    clear_pending()
    fx.state.suppress_mail = True
    with Env(**fast):
        r = login()
    check("MODE1: a missing code gives mfa-mailbox-no-code-within-timeout (then Mode 2)",
          r.get("mailbox_reason") == "mfa-mailbox-no-code-within-timeout"
          and r.get("reason") == "mfa-code-required", r.get("mailbox_reason"))
    fx.state.suppress_mail = False

    # ---- MODE 1: named mailbox failures fall back to Mode 2 ----
    set_mailbox(fx, MAILBOX_PASS="wrong-mbox-pass")
    r = login()
    check("MODE1: wrong mailbox password -> mfa-mailbox-auth-failed",
          r.get("mailbox_reason") == "mfa-mailbox-auth-failed"
          and r.get("status") == "waiting-for-input", r.get("mailbox_reason"))
    set_mailbox(fx, MAILBOX_BACKEND="yopmail")
    r = login()
    check("MODE1: a provider backend is a stub -> mfa-provider-terms-restricted",
          r.get("mailbox_reason") == "mfa-provider-terms-restricted", r.get("mailbox_reason"))
    set_mailbox(fx, MAILBOX_HOST="192.0.2.50", MAILBOX_TLS="false")
    r = login()
    check("MODE1: plaintext IMAP to a remote host is refused before any connection",
          r.get("mailbox_reason") == "mfa-mailbox-insecure-transport", r.get("mailbox_reason"))
    clear_mailbox()
    r = login()
    check("MODE1: no mailbox stored -> mfa-mailbox-not-configured (waiting-for-input)",
          r.get("mailbox_reason") == "mfa-mailbox-not-configured"
          and r.get("status") == "waiting-for-input", r.get("mailbox_reason"))
    check("MODE1: the mailbox host is never a scope target",
          C.sanitize_target("192.0.2.50") not in C._scope_hosts())
    set_mailbox(fx)
    summary = C.mailbox_read_summary(target, "EMAIL_MFA")
    check("MODE1: the approval proposal names the provider and the target, never the password",
          "imap" in summary and "127_0_0_1" in summary and auth_app.MAILBOX_PASS not in summary,
          summary[:160])

    # ---- MODE 2: manual code ----
    clear_mailbox()
    clear_pending()
    fx.state.suppress_mail = False
    r = login()
    p = r.get("pending") or {}
    check("MODE2: no mailbox -> waiting-for-input, mfa-code-required, with owner and age",
          r.get("status") == "waiting-for-input" and r.get("reason") == "mfa-code-required"
          and p.get("owner") and isinstance(p.get("age_seconds"), int) and p.get("waiting_since"),
          (r.get("status"), r.get("reason"), p))
    hits_before = fx.state.hits["POST /mfa/email"]
    prop = C.submit_mfa_code(target, "EMAIL_MFA", fx.state.last_code, approved=False)
    check("MODE2: an unapproved submit returns a proposal and sends nothing",
          prop.get("status") == "proposal" and prop.get("pending") is True
          and fx.state.hits["POST /mfa/email"] == hits_before, prop)
    check("MODE2: the proposal never echoes the code",
          fx.state.last_code not in json.dumps(prop))
    bad_code = "000000" if fx.state.last_code != "000000" else "111111"
    SEEN_CODES.append(bad_code)
    bad = C.submit_mfa_code(target, "EMAIL_MFA", bad_code, approved=True)
    CAPTURED.append(bad)
    check("MODE2: an approved wrong code -> mfa-code-rejected, the wait stays open",
          bad.get("reason") == "mfa-code-rejected" and "EMAIL_MFA" in C.mfa_pending(target), bad)
    good = C.submit_mfa_code(target, "EMAIL_MFA", fx.state.last_code, approved=True)
    CAPTURED.append(good)
    check("MODE2: an approved correct code -> ok, session saved, wait closed",
          good.get("status") == "ok" and good.get("session_saved") is True
          and C.load_replay_session(target) is not None and not C.mfa_pending(target), good)

    clear_pending()
    short = None
    with Env(VERDICT_MFA_WAIT_SECONDS="1"):
        login()
    time.sleep(1.3)
    hits_before = fx.state.hits["POST /mfa/email"]
    expired = C.submit_mfa_code(target, "EMAIL_MFA", fx.state.last_code, approved=True)
    CAPTURED.append(expired)
    check("MODE2: an expired code -> mfa-code-expired, nothing sent, wait dropped",
          expired.get("reason") == "mfa-code-expired"
          and fx.state.hits["POST /mfa/email"] == hits_before
          and "EMAIL_MFA" not in C.mfa_pending(target), expired)

    clear_pending()
    nop = C.submit_mfa_code(target, "EMAIL_MFA", "123456", approved=True)
    check("MODE2: no open wait -> mfa-no-pending-challenge",
          nop.get("reason") == "mfa-no-pending-challenge", nop)

    login()
    hits_before = fx.state.hits["POST /mfa/email"]
    short = C.submit_mfa_code(target, "EMAIL_MFA", "12", approved=True)
    check("MODE2: a malformed code is refused before any request",
          short.get("reason") == "mfa-code-rejected"
          and fx.state.hits["POST /mfa/email"] == hits_before, short)

    pf = TMP / PENDING_FILE
    data = json.loads(pf.read_text(encoding="utf-8"))
    data["EMAIL_MFA"]["mfa_url"] = "http://localhost:%d/mfa/email" % fx.state.port_http
    pf.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(pf, 0o600)
    hits_before = fx.state.hits["POST /mfa/email"]
    moved = C.submit_mfa_code(target, "EMAIL_MFA", fx.state.last_code, approved=True)
    check("MODE2: a stored code URL moved to another origin is refused, nothing sent",
          moved.get("reason") == "idp-delegated-sign-in"
          and fx.state.hits["POST /mfa/email"] == hits_before, moved)
    clear_pending()

    # ---- HYGIENE: a grep over every output ----
    secrets_list = ["stud-pass-1", "citz-pass-2", "adm-pass-3", "mfa-pass-4",
                    auth_app.MAILBOX_PASS, "wrong-mbox-pass", auth_app.BASIC_PASS,
                    "Your verification code is"]
    results_blob = json.dumps(CAPTURED, default=str)
    code_hits = [c for c in set(SEEN_CODES)
                 if re.search(r"(?<!\d)%s(?!\d)" % c, results_blob)]
    check("HYGIENE: no password, code or message body in any returned dict",
          not any(sv in results_blob for sv in secrets_list) and not code_hits,
          code_hits or [sv for sv in secrets_list if sv in results_blob])
    haystack = []
    for path in TMP.rglob("*"):
        if (path.is_file() and "tls" not in path.parts
                and not path.name.startswith((".target-mailbox", ".target-app-accounts",
                                              ".target-basic-auth"))):
            haystack.append(path.read_text(encoding="utf-8", errors="replace"))
    text = "\n".join(haystack)
    leaked = [sv for sv in secrets_list if sv in text]
    leaked += [c for c in set(SEEN_CODES) if re.search(r"(?<!\d)%s(?!\d)" % c, text)]
    check("HYGIENE: no password, code or message body in any file (pending, skills, degraded log)",
          not leaked, leaked)


if __name__ == "__main__":
    sys.exit(main())
