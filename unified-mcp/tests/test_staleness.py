#!/usr/bin/env python3
"""Credential staleness test (F-11).

Runs entirely inside a fresh temp directory (tempfile.mkdtemp). PIPELINE_DIR
is pointed at that directory BEFORE target_credentials is imported, so the
module and the test always read/write the same files. The real pipeline
dir, its scope.txt and its stored credentials are NEVER touched, and the
temp dir is removed at the end. Scope is TEST-NET-1 (192.0.2.0/24).
Usage: <hexstrike venv python> tests/test_staleness.py
"""
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
HERE = Path(tempfile.mkdtemp(prefix="verdict-staleness-"))
# Must be set before import: target_credentials reads PIPELINE_DIR at import.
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
    # Sanity: the module must be reading the temp dir, not a real pipeline.
    check("module PIPELINE_DIR is the temp dir",
          Path(tc.PIPELINE_DIR).resolve() == HERE.resolve(),
          str(tc.PIPELINE_DIR))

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


def main():
    try:
        run()
    finally:
        # Whole temp dir is ours; remove it entirely.
        shutil.rmtree(HERE, ignore_errors=True)
    print(f"\nSTALENESS TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
