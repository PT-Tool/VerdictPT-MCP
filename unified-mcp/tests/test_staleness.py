#!/usr/bin/env python3
"""Credential staleness test (F-11) against the TEMP pipeline copy
(/tmp/test-verdict-impl). The real ~/tools/verdict files and the
real stored credentials are NEVER touched. Scope is TEST-NET-1.
Usage: <hexstrike venv python> test_staleness.py
"""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, "/tmp/test-verdict-impl/unified-mcp")
import target_credentials as tc

HERE = Path("/tmp/test-verdict-impl")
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


def main():
    # Fresh scope file (mtime = now); creds file predating the scope.
    scope = HERE / "scope.txt"
    scope.write_text("192.0.2.1\n")
    now = time.time()
    os.utime(scope, (now, now))
    basic = HERE / ".target-basic-auth.env"
    basic.write_text("BASIC_AUTH_USER=testuser\nBASIC_AUTH_PASS=testpass\n")
    os.chmod(basic, 0o600)
    old = now - 3600
    os.utime(basic, (old, old))

    st = tc.auth_status("192.0.2.1")
    check("stale shared creds: basic_auth False", st["basic_auth"] is False, str(st))
    check("stale shared creds: shared_stale True", st["shared_stale"] is True, str(st))
    check("stale shared creds: source is shared-stale",
          st.get("basic_auth_source") == "shared-stale", str(st))
    creds = tc.load_target_credentials("192.0.2.1")
    check("load_target_credentials refuses stale creds",
          creds.get("basic_auth") is None, str({k: bool(v) for k, v in creds.items()}))
    hdr = tc.basic_auth_header("192.0.2.1")
    check("basic_auth_header refuses stale creds", hdr is None, str(hdr))

    # Fresh creds (mtime after scope) -> served as shared-fresh.
    os.utime(basic, (now + 10, now + 10))
    st2 = tc.auth_status("192.0.2.1")
    check("fresh shared creds: basic_auth True", st2["basic_auth"] is True, str(st2))
    check("fresh shared creds: source shared-fresh",
          st2.get("basic_auth_source") == "shared-fresh", str(st2))
    hdr2 = tc.basic_auth_header("192.0.2.1")
    check("fresh creds produce an Authorization header",
          isinstance(hdr2, str) and hdr2.startswith("Basic "), "(value not printed)")

    # Scope replace quarantines the shared file to the old target's
    # per-target name; it is never deleted, never served afterwards.
    moved = tc.invalidate_shared_creds(["192.0.2.1"])
    # Return is {kind: filename}; the host is sanitized (dots -> _).
    check("invalidate moves the shared file (never deletes)",
          moved.get("basic_auth", "") == ".target-basic-auth-192_0_2_1.env",
          str(moved))
    check("shared file gone after quarantine", not basic.exists())
    per_target = HERE / ".target-basic-auth-192_0_2_1.env"
    check("per-target file exists after quarantine",
          per_target.exists(),
          str(list(HERE.glob(".target-basic-auth*"))))
    st3 = tc.auth_status("192.0.2.1")
    check("after quarantine: per-target creds served",
          st3["basic_auth"] is True and st3.get("basic_auth_source") == "per-target",
          str(st3))

    # Cleanup: remove the temp cred files (they live only in /tmp).
    for p in HERE.glob(".target-basic-auth*"):
        p.unlink()
    for p in HERE.glob(".target-app-accounts*"):
        p.unlink()
    print(f"\nSTALENESS TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
