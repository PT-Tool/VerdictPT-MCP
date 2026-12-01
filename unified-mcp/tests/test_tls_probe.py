#!/usr/bin/env python3
"""TLS verification opt-in and replay-probe origin (2026-11-29).

Regressions covered:
  1. TLS verification stays ON by default (no silent insecure login).
  2. "tls_verify": false in a login prompt disables verification for that
     login only; the helpers honor it.
  3. The replay session probe uses the origin of the LOGIN URL (where the
     session was minted), not the scope target's port/scheme.
Fully offline: no sockets are opened. Usage: <hexstrike venv python> tests/test_tls_probe.py
"""
import os
import shutil
import ssl
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
HERE = Path(tempfile.mkdtemp(prefix="verdict-tls-probe-"))
os.environ["PIPELINE_DIR"] = str(HERE)
sys.path.insert(0, str(UNIFIED_MCP))
import target_credentials as tc  # noqa: E402

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name} :: {extra}")


def run():
    # 1. Default verifies certificates.
    ctx_default = tc._tls_context(True)
    check("default TLS context verifies certificates",
          ctx_default.verify_mode == ssl.CERT_REQUIRED and ctx_default.check_hostname,
          str(ctx_default.verify_mode))
    check("tls_verify default in csrf_fetch is True",
          tc.csrf_fetch.__defaults__[-1] is True)
    check("tls_verify default in _http_request is True",
          tc._http_request.__defaults__[-1] is True)

    # 2. Opt-in disables verification.
    ctx_off = tc._tls_context(False)
    check("tls_verify False yields an unverified context",
          ctx_off.verify_mode == ssl.CERT_NONE and not ctx_off.check_hostname)

    # 3. Replay probe origin follows the login URL, not the scope target.
    tc.login_prompt_for = lambda target, role: {
        "login_url": "https://demo.example.test/doLogin",
        "success_signal": {"status": 302, "url_contains": "/bank/main.jsp"},
        "tls_verify": False,
    }
    url = tc._session_probe_url("http://demo.example.test:8080/login.jsp", "CUSTOMER")
    check("replay probe uses the login URL origin (https, no :8080)",
          url == "https://demo.example.test/bank/main.jsp", url)

    # 4. session_tls_verify follows the prompt.
    check("session_tls_verify False when the prompt opts out",
          tc.session_tls_verify("http://demo.example.test:8080/login.jsp", "CUSTOMER") is False)
    tc.login_prompt_for = lambda target, role: {"login_url": "https://x.test/doLogin"}
    check("session_tls_verify True when the prompt does not opt out",
          tc.session_tls_verify("https://x.test/login", "CUSTOMER") is True)


if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(HERE, ignore_errors=True)
    print(f"\nTLS PROBE TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
