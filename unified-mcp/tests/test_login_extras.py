"""Login-prompt extras: a constant form field (e.g. DVWA 1.0.7's "Login=Login"
submit field) and extra cookies on the login request (e.g. security=low).

Offline: csrf_fetch and _http_request are replaced by fakes, and every file
lives in a temp PIPELINE_DIR. Nothing leaves the machine.
Usage: <hexstrike venv python> tests/test_login_extras.py
"""
import json
import os
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))          # _harness
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))     # target_credentials
from _harness import new_run_dir as _new_run_dir  # noqa: E402

TMP = _new_run_dir("verdict-login-extras-")
os.environ["PIPELINE_DIR"] = str(TMP)
import target_credentials as C  # noqa: E402

TARGET = "http://192.0.2.60/dvwa/"
LOGIN_URL = "http://192.0.2.60/dvwa/login.php"
HOST = C.sanitize_target(TARGET)

acc = TMP / (".target-app-accounts-%s.env" % HOST)
acc.write_text("APP_ADMIN=admin:password\n", encoding="utf-8")
acc.chmod(0o600)
# Credentials are only served for a target in scope (the scope check is part
# of the credential store), so the temp pipeline needs its own scope file.
(TMP / "scope.txt").write_text(TARGET + "\n", encoding="utf-8")

FAKE = {"status": 302, "location": "http://192.0.2.60/dvwa/index.php"}
PAGE = {"body": ""}
CAPTURED = {}
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS %s" % name)
    else:
        failed += 1
        print("FAIL %s :: %s" % (name, str(detail)[:300]))


def fake_csrf_fetch(login_url, timeout=30, headers=None, tls_verify=True, **kw):
    return {"token": None, "token_field": None, "cookies": "PHPSESSID=abc123",
            "status": 200, "body": PAGE["body"], "resp_headers": {}, "error": None}


def fake_http(method, url, body=None, headers=None, timeout=30, **kw):
    CAPTURED.clear()
    CAPTURED.update(method=method, url=url, body=body, headers=dict(headers or {}))
    return FAKE["status"], {}, FAKE["location"], FAKE.get("body", "")


C.csrf_fetch = fake_csrf_fetch
C._http_request = fake_http


def run_case(form_prompt, status=302, location=None, page=None, body=""):
    """Write the prompt for the ADMIN role, fake the page and response, run one login."""
    CAPTURED.clear()
    # Each case starts clean: a learned skill or saved session from an earlier case
    # would be replayed first and hide the detection path under test.
    for _stale in list(TMP.glob(".target-login-skills*")) + list(TMP.glob(".target-replay-session*")):
        _stale.unlink()
    PAGE["body"] = page or ""
    FAKE["status"] = status
    FAKE["body"] = body
    FAKE["location"] = location or "http://192.0.2.60/dvwa/index.php"
    prompt = {"ADMIN": dict({"kind": "form", "login_url": LOGIN_URL,
                             "method": "POST",
                             "fields": {"username": "username",
                                        "password": "password"},
                             "notes": "offline test"}, **form_prompt)}
    p = TMP / (".target-login-prompts-%s.json" % HOST)
    p.write_text(json.dumps(prompt), encoding="utf-8")
    p.chmod(0o600)
    return C.attempt_login(TARGET, "ADMIN", timeout=5)


# 1. Constant field and extra cookie are sent with the credentials.
res = run_case({"extra_fields": {"Login": "Login"},
                "extra_cookies": {"security": "low"},
                "success_signal": {"status": 302, "url_contains": "index.php"}})
body = urllib.parse.parse_qs(CAPTURED.get("body") or "")
cookie = (CAPTURED.get("headers") or {}).get("Cookie", "")
check("login POST carries Login=Login with the credentials",
      body.get("Login") == ["Login"] and body.get("username") == ["admin"]
      and body.get("password") == ["password"], body)
check("login request carries security=low and the session cookie",
      "security=low" in cookie and "PHPSESSID=abc123" in cookie, cookie)
check("302 to index.php with a matching signal is a login success",
      res.get("ok") is True, res)
check("the saved session keeps security=low for every later request",
      "security=low" in (res.get("session_cookie") or "") and "PHPSESSID=abc123" in (res.get("session_cookie") or ""),
      res.get("session_cookie"))

# 2. A prompt cannot override the credential fields.
res = run_case({"extra_fields": {"username": "evil", "password": "evil",
                                 "Login": "Login"},
                "success_signal": {"status": 302, "url_contains": "index.php"}})
body = urllib.parse.parse_qs(CAPTURED.get("body") or "")
check("extra_fields cannot replace username or password",
      body.get("username") == ["admin"] and body.get("password") == ["password"],
      body)

# 3. A cookie value that tries to inject a header is refused, not sent.
res = run_case({"extra_cookies": {"security": "low; evil=1"},
                "success_signal": {"status": 302, "url_contains": "index.php"}})
cookie = (CAPTURED.get("headers") or {}).get("Cookie", "")
check("unsafe cookie value is refused (no header injection)",
      "evil" not in cookie and "security=" not in cookie, cookie)

# 4. The success status must match exactly: a 200 with no redirect is not a login.
res = run_case({"extra_fields": {"Login": "Login"},
                "success_signal": {"status": 302, "url_contains": "index.php"}},
               status=200, location="")
check("200 with no redirect fails a 302 success signal (the DVWA 1.0.7 symptom)",
      res.get("ok") is False
      and res.get("reason") == "login-failed-success-signal-not-met", res)


DVWA_FORM = ('<html><body><form action="login.php" method="post">'
             'Username <input type="text" name="username">'
             'Password <input type="password" name="password">'
             '<input type="hidden" name="user_token" value="tok123">'
             '<input type="submit" name="Login" value="Login">'
             '</form></body></html>')
NOFIELD = {"fields": {}, "extra_cookies": {"security": "low"}}

# ---- Auto mode: the checker reads the login form itself (no fields, no signal) ----
# A. DVWA-style form: fields, hidden token and submit button come from the page.
res = run_case(NOFIELD, page=DVWA_FORM, status=302,
               location="http://192.0.2.60/dvwa/index.php")
body = urllib.parse.parse_qs(CAPTURED.get("body") or "")
check("auto: username, password, hidden token and Login=Login are read from the form",
      body.get("username") == ["admin"] and body.get("password") == ["password"]
      and body.get("user_token") == ["tok123"] and body.get("Login") == ["Login"], body)
check("auto: the form's relative action is the POST target",
      CAPTURED.get("url") == "http://192.0.2.60/dvwa/login.php", CAPTURED.get("url"))
check("auto: redirect away from login.php is a success, no signal configured",
      res.get("ok") is True and "redirect" in res.get("evidence", ""), res)

# B. Failed login: the form is shown again with failure text. Named reason; the
# evidence names fields but never a value.
res = run_case(NOFIELD, page=DVWA_FORM, status=200, location="",
               body=DVWA_FORM + "<p>Login failed</p>")
check("auto: a re-rendered form with failure text is a named failure",
      res.get("ok") is False and res.get("reason") == "login-failed-form-rerendered"
      and "failure text present" in res.get("evidence", ""), res)
ev = res.get("evidence", "")
check("auto: failure evidence names the sent fields and never their values",
      "username" in ev and "admin" not in ev and "tok123" not in ev
      and "password=" not in ev, ev)

# C. The form posts to another host: refused before any credential is sent.
res = run_case(NOFIELD, page=DVWA_FORM.replace('action="login.php"',
                                               'action="http://evil.example.com/collect"'))
check("auto: a form posting to another origin is refused, nothing sent",
      res.get("reason") == "login-form-action-cross-origin" and not CAPTURED, res)

# D. No login form on the page and no fields named: refused, nothing sent.
res = run_case(NOFIELD, page="<html><body>no form here</body></html>")
check("auto: no login form on the page is a named refusal, nothing sent",
      res.get("reason") == "login-form-not-found" and not CAPTURED, res)

# E. A GET login form is refused (only POST forms are supported).
res = run_case(NOFIELD, page=DVWA_FORM.replace('method="post"', 'method="get"'))
check("auto: a GET login form is a named refusal",
      res.get("reason") == "login-form-method-unsupported" and not CAPTURED, res)

# F. 200 with a logout link and no login form: success on strong evidence.
res = run_case(NOFIELD, page=DVWA_FORM, status=200, location="",
               body="<html><a href='logout.php'>Logout</a></html>")
check("auto: 200 with a logout link and no login form is a success",
      res.get("ok") is True, res)

# G. 200 with no redirect, no login form, no logout link: unclear, never success.
res = run_case(NOFIELD, page=DVWA_FORM, status=200, location="",
               body="<html>something</html>")
check("auto: an unclear outcome is never a success",
      res.get("ok") is False and res.get("reason") == "login-outcome-unclear", res)

print("TOTAL: %d passed, %d failed" % (passed, failed))
if __name__ == "__main__":
    sys.exit(0 if failed == 0 else 1)
