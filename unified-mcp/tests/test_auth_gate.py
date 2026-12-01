#!/usr/bin/env python3
"""auth_verify approval gate (2026-11-29, readiness item P1).

auth_verify POSTs real logins to the target, so it must NEVER send a login
unless approved=true. This test runs against a TEMP PIPELINE_DIR, and
attempt_login is replaced with a recorder that fails the test if called.
No network traffic is generated. Usage: <hexstrike venv python> tests/test_auth_gate.py
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-auth-gate-"))
(TMP / "scope.txt").write_text("# scope\nhttp://192.0.2.10/login\n")
os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(UNIFIED_MCP))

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
    import server as S  # noqa: E402

    calls = []

    def recorder(target, role, timeout=120):
        calls.append((target, role))
        raise AssertionError("attempt_login must not run without approval")

    S._creds.attempt_login = recorder
    TARGET = "http://192.0.2.10/login"

    # 1. No approval -> proposal only, zero login attempts.
    r = S.auth_verify(TARGET)
    check("unapproved auth_verify returns proposal_only",
          r.get("status") == "proposal_only", str(r)[:300])
    check("unapproved auth_verify attempts no login", calls == [], str(calls))
    check("proposal names the live-login nature",
          "LIVE LOGIN" in (r.get("note") or ""), str(r.get("note"))[:200])
    check("proposal states nothing was executed",
          "Nothing has been executed" in (r.get("note") or ""))

    # 2. Explicit approved=False is also a proposal.
    r2 = S.auth_verify(TARGET, role="STUDENT", approved=False)
    check("approved=False is a proposal too",
          r2.get("status") == "proposal_only" and calls == [], str(r2)[:200])

    # 3. Out-of-scope target is refused before the gate, never proposed as live.
    r3 = S.auth_verify("http://198.51.100.7/login")
    check("out-of-scope target refused", r3.get("status") == "refused", str(r3)[:200])
    check("out-of-scope target attempts no login", calls == [], str(calls))

    # 4. Approved on an in-scope target with no stored accounts: runs, no login.
    r4 = S.auth_verify(TARGET, approved=True)
    check("approved run with no accounts completes",
          r4.get("status") == "ok", str(r4)[:200])
    check("approved run with no accounts attempts no login", calls == [], str(calls))

    # 5. Gate is applied before any credential is read for the proposal text.
    check("gate note lists no credential values",
          "password" not in (r.get("note") or "").lower())


if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nAUTH GATE TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
