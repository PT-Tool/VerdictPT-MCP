"""require_verified(target, role=None): the test-side gate for authenticated probes.

The server's A2 gate (Option A, decided by the user) refuses an authenticated stage
unless the current run holds a FRESH auth_verify result in which every configured
credential is Success. Any test that sends authenticated traffic calls this helper
first. It runs auth_verify through the same registered tool the MCP serves
(approved=True), against a loopback fixture only, and checks the result.

If anything is not Success it exits the test process with status 2 and a message
that names the credential and the reason. It never skips, never passes silently,
and never falls through. "Not required" (the target does not challenge with Basic)
is NOT Success: a stored credential the target does not require is a
configuration mismatch, and the gate refuses it as well.
"""
import ipaddress
import sys
import urllib.parse
from pathlib import Path

_MCP_DIR = Path(__file__).resolve().parent.parent
if str(_MCP_DIR) not in sys.path:
    sys.path.insert(0, str(_MCP_DIR))


def _fail(message):
    sys.stderr.write("require_verified FAILED: %s\n" % message)
    sys.stderr.flush()
    sys.exit(2)


def _is_loopback(target):
    raw = target if "://" in target else "//" + target
    host = (urllib.parse.urlsplit(raw).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def require_verified(target, role=None):
    """Verify every stored credential for `target` and return the auth_verify
    result. Exits non-zero on any failure. The calling test sets PIPELINE_DIR
    before this runs, so the server reads the same temp state."""
    if not _is_loopback(target):
        _fail("refused: require_verified runs only against a loopback fixture, got %s"
              % target)
    import server as S
    import target_credentials as C
    try:
        result = S.auth_verify(target, role=(role or ""), approved=True)
    except Exception as exc:  # loud, not silent
        _fail("auth_verify raised %s for %s: %s" % (type(exc).__name__, target, exc))
    if not isinstance(result, dict) or result.get("status") != "ok":
        why = result.get("reason") if isinstance(result, dict) else result
        _fail("auth_verify did not return ok for %s (%s)" % (target, why))
    states = result.get("states") or {}
    reasons = result.get("reasons") or {}
    creds = C.load_target_credentials(target)
    accounts = creds.get("app_accounts") or {}
    if role and role.upper() not in accounts and not creds.get("basic_auth"):
        _fail("no stored credential for role %s on %s" % (role, target))
    checks = []
    if creds.get("basic_auth"):
        checks.append(("basic", "basic"))
    for name in sorted(accounts):
        if role and name != role.upper():
            continue
        checks.append(("role " + name, "app:" + name))
    if "replay" in states:
        checks.append(("replay session", "replay"))
    problems = []
    for label, key in checks:
        state = states.get(key)
        if state != "Success":
            problems.append("%s is %s (%s)" % (label, state or "absent",
                                              reasons.get(key) or "no reason recorded"))
    if problems:
        _fail("credentials not verified for %s -- %s" % (target, "; ".join(problems)))
    if not checks:
        print("require_verified: no stored credentials for %s; nothing to verify" % target)
    return result
