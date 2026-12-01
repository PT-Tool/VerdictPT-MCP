#!/usr/bin/env python3
"""Offline proof for the STUDENT login 403 (2026-11-29).

Diagnosis being tested:
  runs/auth-verification.json recorded app:STUDENT = 403 at 08:15:12.
  target_credentials.py.bak-csrf-0745 / the live file (08:16:02) added the
  SPA CSRF step (fetch csrf_url, send x-csrf-token header + _csrf body field,
  carry the __csrf cookie). The 403 came from the pre-fix code.

This test drives attempt_login() with ALL network I/O mocked. It sends no
traffic anywhere. Credentials are fixture values, not the stored ones.
Runs entirely inside a fresh temp dir; the real pipeline files are not read
or written. Usage: <hexstrike venv python> tests/test_student_login_csrf.py
"""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
HERE = Path(tempfile.mkdtemp(prefix="verdict-student-login-"))
os.environ["PIPELINE_DIR"] = str(HERE)
sys.path.insert(0, str(UNIFIED_MCP))
import target_credentials as tc  # noqa: E402

PASS = 0
FAIL = 0
TARGET = "http://192.0.2.10/login"          # TEST-NET-1, fixture only
LOGIN_URL = "http://192.0.2.10/api/auth/login"
CSRF_URL = "http://192.0.2.10/api/csrf-token"
FIXTURE_EMAIL = "student@fixture.invalid"
FIXTURE_PASS = "fixture-pass-not-real"


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name} :: {extra}")


def student_prompt(with_csrf=True):
    """Same shape as the STUDENT entry in .target-login-prompts-*.json."""
    p = {
        "kind": "api",
        "login_url": LOGIN_URL,
        "method": "POST",
        "fields": {"username": "email", "password": "password", "totp": "otp"},
        "success_signal": {"status": 200, "body_contains": "accessToken"},
        "notes": "fixture",
    }
    if with_csrf:
        p["csrf_url"] = CSRF_URL
    return p


class Fake:
    """Replaces _http_request. Records every call; answers by URL+method."""

    def __init__(self, csrf_resp, post_resp):
        self.csrf_resp = csrf_resp
        self.post_resp = post_resp
        self.calls = []

    def __call__(self, method, url, body=None, headers=None, timeout=60,
                 tls_verify=True):
        self.calls.append({"method": method, "url": url,
                           "body": body, "headers": dict(headers or {})})
        if method == "GET" and url == CSRF_URL:
            return self.csrf_resp
        if method == "POST" and url == LOGIN_URL:
            return self.post_resp
        raise AssertionError(f"unexpected request {method} {url}")


def install(prompt, fake):
    tc.load_target_credentials = lambda target: {
        "app_accounts": {"STUDENT": (FIXTURE_EMAIL, FIXTURE_PASS)}}
    tc.login_prompt_for = lambda target, role: prompt
    tc.login_skill_for = lambda target, role: None
    tc.auth_headers_for = lambda target, actor=None: ({}, None)
    tc.csrf_fetch = lambda url, timeout=30, headers=None, tls_verify=True: {
        "error": None, "cookies": "", "token": None}
    tc.record_login_skill = lambda *a, **k: None
    tc._http_request = fake


def run():
    # 1. Success path, current code: CSRF fetched, token + cookie carried.
    fake = Fake(
        csrf_resp=(200, {"set-cookie": ["__csrf=C1; Path=/; HttpOnly"]},
                   None, json.dumps({"token": "TOK123"})),
        post_resp=(200, {"set-cookie": ["session=S1; Path=/"]},
                   None, json.dumps({"accessToken": "fixture-access"})))
    install(student_prompt(with_csrf=True), fake)
    res = tc.attempt_login(TARGET, "STUDENT", timeout=5)
    check("success path reports ok", res.get("ok") is True, str(res))
    check("success path has no reason", res.get("reason") is None, str(res))
    check("CSRF GET happens before the login POST",
          [c["method"] + " " + c["url"] for c in fake.calls[:2]]
          == ["GET " + CSRF_URL, "POST " + LOGIN_URL],
          str([c["method"] + " " + c["url"] for c in fake.calls]))
    post = fake.calls[-1]
    body = json.loads(post["body"])
    check("body uses the SPA field 'email' (not 'username')",
          body.get("email") == FIXTURE_EMAIL and "username" not in body,
          str(sorted(body.keys())))
    check("body carries the password field", body.get("password") == FIXTURE_PASS)
    check("body carries _csrf token from csrf_url", body.get("_csrf") == "TOK123")
    check("x-csrf-token header carries the token",
          post["headers"].get("x-csrf-token") == "TOK123",
          str(sorted(post["headers"].keys())))
    check("__csrf cookie is sent with the login POST",
          "__csrf=C1" in post["headers"].get("Cookie", ""),
          post["headers"].get("Cookie", "<none>"))
    check("session cookie is returned in memory",
          res.get("session_cookie") and "session=S1" in res["session_cookie"],
          str(res.get("session_cookie")))
    check("content type is JSON", post["headers"].get("Content-Type") == "application/json")

    # 2. CSRF endpoint fails -> stop before any POST (no silent 403).
    fake = Fake(
        csrf_resp=(500, {}, None, "{}"),
        post_resp=(200, {}, None, "{}"))
    install(student_prompt(with_csrf=True), fake)
    res = tc.attempt_login(TARGET, "STUDENT", timeout=5)
    check("csrf endpoint failure reports csrf-token-fetch-failed",
          res.get("reason") == "csrf-token-fetch-failed", str(res))
    check("no login POST when the CSRF fetch fails",
          all(c["method"] == "GET" for c in fake.calls), str(fake.calls))

    # 3. Reproduce the STALE 403: prompt without csrf_url, server says 403.
    fake = Fake(
        csrf_resp=(200, {}, None, "{}"),
        post_resp=(403, {}, None, "Forbidden"))
    install(student_prompt(with_csrf=False), fake)
    res = tc.attempt_login(TARGET, "STUDENT", timeout=5)
    check("pre-fix path reproduces login-failed-success-signal-not-met",
          res.get("reason") == "login-failed-success-signal-not-met", str(res))
    check("pre-fix path evidence records status 403",
          "status 403" in (res.get("evidence") or ""), str(res.get("evidence")))

    # 4. 200 without accessToken is NOT a success (signal must match).
    fake = Fake(
        csrf_resp=(200, {"set-cookie": ["__csrf=C2; Path=/"]}, None,
                   json.dumps({"token": "TOK9"})),
        post_resp=(200, {}, None, json.dumps({"message": "invalid credentials"})))
    install(student_prompt(with_csrf=True), fake)
    res = tc.attempt_login(TARGET, "STUDENT", timeout=5)
    check("200 without accessToken is a failure, not a success",
          res.get("ok") is False and
          res.get("reason") == "login-failed-success-signal-not-met", str(res))


def run_2fa_regressions():
    # 5. REGRESSION (2026-11-29): a valid login whose JWT contains "2fa"
    #    must succeed, not be refused as needing a TOTP secret.
    jwt_like = "eyJhbGciOi.2fa9Xk3Lp0QaZ.sig"
    fake = Fake(
        csrf_resp=(200, {"set-cookie": ["__csrf=C3; Path=/"]}, None,
                   json.dumps({"token": "TOK7"})),
        post_resp=(200, {}, None, json.dumps(
            {"success": True, "data": {"accessToken": jwt_like}})))
    install(student_prompt(with_csrf=True), fake)
    res = tc.attempt_login(TARGET, "STUDENT", timeout=5)
    check("valid login with '2fa' inside a token succeeds",
          res.get("ok") is True and res.get("reason") is None, str(res))

    # 6. A real 2FA prompt (no success signal) still triggers the TOTP path.
    fake = Fake(
        csrf_resp=(200, {"set-cookie": ["__csrf=C4; Path=/"]}, None,
                   json.dumps({"token": "TOK8"})),
        post_resp=(200, {}, None, "Enter your 2FA code to continue"))
    install(student_prompt(with_csrf=True), fake)
    res = tc.attempt_login(TARGET, "STUDENT", timeout=5)
    check("real 2FA prompt still reports totp-needed-no-secret",
          res.get("reason") == "totp-needed-no-secret", str(res))

    # 7. Detector: token-like text is not 2FA; genuine prompts are.
    check("detector ignores '2fa' inside a token",
          tc._is_2fa_response(200, None, '{"accessToken":"abc2fa9x"}') is False)
    check("detector accepts a standalone '2FA' prompt",
          tc._is_2fa_response(200, None, "Enter your 2FA code") is True)
    check("detector accepts a /2fa redirect",
          tc._is_2fa_response(302, "/2fa/verify", "") is True)


if __name__ == "__main__":
    try:
        run()
        run_2fa_regressions()
    finally:
        shutil.rmtree(HERE, ignore_errors=True)
    print(f"\nSTUDENT LOGIN CSRF TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
