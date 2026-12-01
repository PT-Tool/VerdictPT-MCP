#!/usr/bin/env python3
"""Basic Auth: the target decides, and stored credentials are used exactly when
it challenges (2026-11-29).

Runs a LOCAL HTTP server on 127.0.0.1 (ephemeral port) with a real Basic
challenge, in a TEMP PIPELINE_DIR. Nothing leaves the machine.
Usage: <hexstrike venv python> tests/test_basic_auth.py
"""
import base64
import http.server
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-basic-auth-"))
GOOD_USER, GOOD_PASS = "labuser", "labpass-fixture"
SEEN_AUTH_ON_OPEN = []  # Authorization headers the server received on /open


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


PORT = free_port()
PROTECTED = f"http://127.0.0.1:{PORT}/protected"
OPEN = f"http://127.0.0.1:{PORT}/open"
(TMP / "scope.txt").write_text(f"# scope\n{PROTECTED}\n")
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


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _expected(self):
        return "Basic " + base64.b64encode(
            f"{GOOD_USER}:{GOOD_PASS}".encode()).decode()

    def _challenge(self, body=b"denied"):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Lab Realm"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        auth = self.headers.get("Authorization")
        if self.path.startswith("/open"):
            if auth:
                SEEN_AUTH_ON_OPEN.append(auth)
            body = b"public page"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if auth == self._expected():
            body = b"welcome"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._challenge()


def start_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def run():
    import target_credentials as tc  # noqa: E402

    srv = start_server()
    try:
        # 1. The target's own challenge is detected.
        det = tc.detect_basic_auth(PROTECTED)
        check("detect: protected path is challenged",
              det["challenged"] is True and det["realm"] == "Lab Realm", str(det))
        det_open = tc.detect_basic_auth(OPEN)
        check("detect: open path is not challenged",
              det_open["challenged"] is False and det_open["status"] == 200, str(det_open))

        # 2. Challenged, no credentials stored -> Failed, precise reason.
        st = tc.basic_auth_state(PROTECTED)
        check("challenged + no credentials -> Failed basic-auth-required-no-credentials",
              st["state"] == "Failed" and st["reason"] == "basic-auth-required-no-credentials",
              str(st)[:200])
        check("that evidence names the realm",
              "Lab Realm" in st["evidence"], st["evidence"])

        # 3. Credentials stored per-target (never shared with another host).
        (TMP / ("." + "target-basic-auth-127_0_0_1.env")).write_text(
            f"BASIC_AUTH_USER={GOOD_USER}\nBASIC_AUTH_PASS={GOOD_PASS}\n")
        os.chmod(TMP / ".target-basic-auth-127_0_0_1.env", 0o600)

        # 4. Challenged + correct credentials -> Success.
        st = tc.basic_auth_state(PROTECTED)
        check("challenged + correct credentials -> Success",
              st["state"] == "Success" and st["reason"] is None, str(st)[:200])

        # 5. Challenged + wrong credentials -> Failed basic-auth-rejected.
        (TMP / ".target-basic-auth-127_0_0_1.env").write_text(
            f"BASIC_AUTH_USER={GOOD_USER}\nBASIC_AUTH_PASS=wrong-fixture\n")
        os.chmod(TMP / ".target-basic-auth-127_0_0_1.env", 0o600)
        st = tc.basic_auth_state(PROTECTED)
        check("challenged + wrong credentials -> Failed basic-auth-rejected",
              st["state"] == "Failed" and st["reason"] == "basic-auth-rejected",
              str(st)[:200])
        (TMP / ".target-basic-auth-127_0_0_1.env").write_text(
            f"BASIC_AUTH_USER={GOOD_USER}\nBASIC_AUTH_PASS={GOOD_PASS}\n")
        os.chmod(TMP / ".target-basic-auth-127_0_0_1.env", 0o600)

        # 6. Credentials stored, target does NOT challenge -> Not required,
        #    and the credentials are never sent to that path.
        SEEN_AUTH_ON_OPEN.clear()
        st_open = tc.basic_auth_state(OPEN)
        check("stored creds + no challenge -> Not required",
              st_open["state"] == "Not required", str(st_open)[:200])
        check("stored creds are NOT sent to an unchallenged path",
              SEEN_AUTH_ON_OPEN == [], str(SEEN_AUTH_ON_OPEN))

        # 7. The acceptance check does not treat a re-challenge as success.
        hdr = {"Authorization": "Basic " + base64.b64encode(b"x:y").decode()}
        acc = tc.probe_basic_auth(PROTECTED, hdr)
        check("probe: bad header is not accepted", acc["accepted"] is False, str(acc))
        good = {"Authorization": "Basic " + base64.b64encode(
            f"{GOOD_USER}:{GOOD_PASS}".encode()).decode()}
        acc = tc.probe_basic_auth(PROTECTED, good)
        check("probe: good header is accepted", acc["accepted"] is True, str(acc))

        # 7b. Server-level guards (no false clean results).
        import server as S  # noqa: E402
        # Stage order (A, B before C) is a separate gate: mark them done so these
        # checks exercise only the auth guard.
        _st = S._default_stage_state(PROTECTED)
        _st["stages"]["A"]["status"] = "done"
        _st["stages"]["B"]["status"] = "done"
        S.save_stage_state(_st)
        cred_file = TMP / ".target-basic-auth-127_0_0_1.env"
        cred_file.unlink(missing_ok=True)
        r = S.deterministic_probe(PROTECTED, path="/", approved=True)
        check("probe refused on a challenged target with NO credentials",
              r.get("status") == "refused" and "auth guard" in r.get("reason", ""),
              str(r)[:200])
        r = S.hexstrike_tool("nmap", PROTECTED, approved=True)
        check("hexstrike nmap refused on a challenged target with NO credentials",
              r.get("status") == "refused" and "auth guard" in r.get("reason", ""),
              str(r)[:200])
        r = S.hexstrike_tool("nmap", OPEN)
        check("hexstrike nmap is NOT auth-guarded on an unchallenged target",
              "auth guard" not in str(r.get("reason", "")), str(r)[:200])
        cred_file.write_text(f"BASIC_AUTH_USER={GOOD_USER}\nBASIC_AUTH_PASS={GOOD_PASS}\n")
        os.chmod(cred_file, 0o600)
        # Stage order (A, B before C) is a separate gate; mark them done here so
        # this check exercises only the credential path.
        _st = S._default_stage_state(PROTECTED)
        _st["stages"]["A"]["status"] = "done"
        _st["stages"]["B"]["status"] = "done"
        S.save_stage_state(_st)
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from _auth_verified import require_verified  # noqa: E402
        require_verified(PROTECTED)  # verification first; exits non-zero on failure
        r = S.deterministic_probe(PROTECTED, path="/", approved=True)
        check("probe with correct credentials runs and gets the protected page (200)",
              r.get("status") == "ok" and r.get("status_code") == 200
              and r.get("body") == "welcome",
              str(r)[:300])
        r = S.hexstrike_tool("nmap", PROTECTED, approved=True)
        check("hexstrike nmap WITH credentials is still refused on a challenged target (no channel to carry them)",
              r.get("status") == "refused" and "cannot receive the stored credentials" in r.get("reason", ""),
              str(r)[:200])
    finally:
        srv.shutdown()
        srv.server_close()

    # 8. Unreachable target -> Unverified, never a fake Failed/Success.
    dead = f"http://127.0.0.1:{free_port()}/protected"
    st = tc.basic_auth_state(dead)
    check("unreachable target -> Unverified basic-detect-failed",
          st["state"] == "Unverified" and st["reason"] == "basic-detect-failed", str(st)[:200])

    # 9. TLS setting: default verifies; per-target file can opt out.
    check("target_tls_verify defaults to True", tc.target_tls_verify(PROTECTED) is True)
    (TMP / ".target-settings.json").write_text(
        json.dumps({"127_0_0_1": {"tls_verify": False}}))
    check("target_tls_verify honours tls_verify:false for that host",
          tc.target_tls_verify(PROTECTED) is False)
    check("tls opt-out does not leak to another host",
          tc.target_tls_verify("http://other.example.test/") is True)


if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nBASIC AUTH TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
