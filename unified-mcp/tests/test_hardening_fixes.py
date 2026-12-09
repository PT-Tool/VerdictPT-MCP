"""Regression checks for the 2026-11-30 hardening fixes (run standalone).

Covers, generically (not tied to any one target):
  * the probe judge does not confirm a marker that appears only in
    HTML-escaped output (the reflected/stored XSS false positive);
  * the nuclei template count is read from the -stats-json lines when
    -silent suppresses the [INF] "Templates loaded" line;
  * dalfox 3.x receives auth headers under scan.headers (a top-level
    header/headers key is ignored by dalfox and sends no auth);
  * the per-run wrapper header file carries a Cookie-only session, so
    sqlmap/ffuf/gobuster authenticate with a session cookie too.
"""
import json
import os
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
os.environ.setdefault("VERDICT_TEST_MODE", "1")

import server as S  # noqa: E402
import target_credentials as TC  # noqa: E402

FAILS = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else " :: " + str(detail)))
    if not ok:
        FAILS.append(name)


# 1. Escaped output does not confirm an injection marker.
esc_body = "<pre>Hello &lt;img src=x onerror=VERDICTXSS4421&gt;</pre>"
v, why = S._judge_probe("onerror=VERDICTXSS4421", esc_body, [])
check("judge: marker only in &lt;...&gt; output is not-confirmed",
      v == "not-confirmed" and "HTML-escaped" in why, (v, why))

raw_body = "<pre>Hello <img src=x onerror=VERDICTXSS4421></pre>"
v, _ = S._judge_probe("onerror=VERDICTXSS4421", raw_body, [])
check("judge: marker after a raw '<' is confirmed", v == "confirmed", v)

v, _ = S._judge_probe("VERDICTHDR9", "body", [("X-Verdict", "VERDICTHDR9")])
check("judge: marker in a response header is confirmed", v == "confirmed", v)

v, _ = S._judge_probe("29004", "ID: 30004", [])
check("judge: absent marker is not-confirmed", v == "not-confirmed", v)

# 2. nuclei template count with -silent (no [INF] line, only stats JSON).
silent = {"stdout": "", "stderr": (
    '{"duration":"0:05:15","errors":"193","hosts":"1","matched":"30",'
    '"percent":"98","requests":"21289","rps":"67","startedAt":"x",'
    '"templates":"11586","total":"21571"}\n')}
check("nuclei: template count read from stats JSON when -silent",
      S._parse_templates_loaded(silent) == 11586,
      S._parse_templates_loaded(silent))
verbose = {"stdout": "", "stderr": "[INF] Templates loaded for current scan: 11586\n"}
check("nuclei: template count still read from the INF line",
      S._parse_templates_loaded(verbose) == 11586)
check("nuclei: no count anywhere gives None (never guessed)",
      S._parse_templates_loaded({"stdout": "x", "stderr": ""}) is None)

# 3. dalfox config: headers under the `scan` table.
td = Path(tempfile.mkdtemp(prefix="verdict-hardening-"))
orig_list = TC._auth_header_list
TC._auth_header_list = lambda target, actor=None: ["Cookie: PHPSESSID=abc; security=high"]
try:
    cfg_path = TC.dalfox_config_with_auth("https://t.example/x", td / "dalfox.json")
    cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    check("dalfox: headers sit under scan.headers",
          (cfg.get("scan") or {}).get("headers") == ["Cookie: PHPSESSID=abc; security=high"], cfg)
    check("dalfox: no top-level header/headers key (dalfox ignores them)",
          "header" not in cfg and "headers" not in cfg, cfg)
    check("dalfox: config file is 0600",
          oct(Path(cfg_path).stat().st_mode & 0o777) == "0o600")
finally:
    TC._auth_header_list = orig_list

# 4. Wrapper header file for a cookie-only session (sqlmap, ffuf, gobuster).
orig_hdrs = TC.auth_headers_for
TC.auth_headers_for = lambda target, actor=None: ({"Cookie": "PHPSESSID=abc; security=high"}, {})
try:
    wpath, hpath, _hint = TC.auth_wrapper_with_auth(
        "https://t.example/x", td / "sqlmap-auth-wrapper.sh", td / "sqlmap-auth-header.txt")
    body = Path(hpath).read_text(encoding="utf-8")
    check("wrapper: cookie-only session produces a header file",
          wpath is not None and "Cookie: PHPSESSID=abc; security=high" in body, body)
    check("wrapper: header file is 0600",
          oct(Path(hpath).stat().st_mode & 0o777) == "0o600")
finally:
    TC.auth_headers_for = orig_hdrs

# 5. No auth material still returns None (no empty file, no wrapper).
TC.auth_headers_for = lambda target, actor=None: ({}, {})
try:
    w, h, _ = TC.auth_wrapper_with_auth(
        "https://t.example/x", td / "none-wrapper.sh", td / "none-header.txt")
    check("wrapper: no auth material returns None", w is None and h is None)
finally:
    TC.auth_headers_for = orig_hdrs

# 6. A session the SERVER rejected is refused, even when its expiry is in the
#    future, until a fresh login replaces it. Stubbed to a temp file: the real
#    lab session file is never touched.
from datetime import datetime, timedelta, timezone  # noqa: E402
sess_file = td / "replay-session.json"
sess_file.write_text(json.dumps({
    "cookie": "PHPSESSID=secretvalue; security=high",
    "minted_at": datetime.now(timezone.utc).isoformat(),
    "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
    "minted_by": "auth_verify", "actor": "ADMIN"}), encoding="utf-8")
os.chmod(sess_file, 0o600)
orig_scope, orig_src = TC._creds_scope_ok, TC._json_source_for
TC._creds_scope_ok = lambda target: True
TC._json_source_for = lambda base, target: (sess_file, "per-target")
try:
    v0, r0 = TC.replay_session_valid("https://t.example/x")
    check("replay: a fresh session is valid before any rejection", v0, r0)
    ok_mark = TC.mark_replay_rejected("https://t.example/x",
                                      "probe GET /x -> 302 Location=login.php")
    v1, r1 = TC.replay_session_valid("https://t.example/x")
    check("replay: server-rejected session is refused despite a future expiry",
          ok_mark and (not v1) and r1 == "replay-server-rejected", (ok_mark, v1, r1))
    raw = sess_file.read_text(encoding="utf-8")
    check("replay: the rejection record never stores the cookie value",
          "secretvalue" not in json.dumps(
              json.loads(raw).get("server_rejected_evidence", "")) and
          "server_rejected_at" in raw)
    # A fresh save rewrites the file, so the marker is cleared.
    sess_file.write_text(json.dumps({
        "cookie": "PHPSESSID=fresh; security=high",
        "minted_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
        "minted_by": "auth_verify", "actor": "ADMIN"}), encoding="utf-8")
    v2, r2 = TC.replay_session_valid("https://t.example/x")
    check("replay: a fresh login clears the rejection", v2, r2)
finally:
    TC._creds_scope_ok, TC._json_source_for = orig_scope, orig_src

# 7. Per-tool execution measures for Stage C sweep rows (generic).
nuc_done = {"stdout": "", "return_code": 0, "stderr": (
    "[INF] Templates loaded for current scan: 11586\n"
    "[INF] Scan completed in 5m. 30 matches found.\n"
    '{"total":"21571","requests":"21043","templates":"11586"}\n')}
m = S._tool_measure("nuclei", {"result": nuc_done, "auth_attached": True})
check("measure: a finished nuclei scan counts as complete coverage",
      m and m.get("kind") == "nuclei-completed", m)
m = S._tool_measure("nuclei", {"result": {"stderr": '{"total":"5","requests":"2"}'},
                               "auth_attached": True})
check("measure: an unfinished nuclei run has no completion measure", m is None, m)
sq = {"result": {"return_code": 0, "stdout": "[INFO] testing 'AND boolean-based blind'\n"
                 "[INFO] testing 'MySQL error-based'\n"}, "auth_attached": True}
m = S._tool_measure("sqlmap", sq)
check("measure: sqlmap counts the tests it ran (authenticated)",
      m and m.get("kind") == "sqlmap-tests" and m.get("tests_run") == 2, m)
sq["auth_attached"] = False
_orig_hdrs_m = S._creds.auth_headers_for
S._creds.auth_headers_for = lambda target, actor=None: ({"Cookie": "PHPSESSID=abc"}, {})
try:
    check("measure: an unauthenticated run against a target WITH stored auth is not coverage",
          S._tool_measure("sqlmap", sq, "https://t.example/x") is None)
finally:
    S._creds.auth_headers_for = _orig_hdrs_m
S._creds.auth_headers_for = lambda target, actor=None: ({}, {})
try:
    check("measure: an unauthenticated run against a PUBLIC target (no stored auth) counts",
          (S._tool_measure("sqlmap", sq, "https://public.example/x") or {}).get("kind") == "sqlmap-tests")
finally:
    S._creds.auth_headers_for = _orig_hdrs_m
dfx = {"result": {"return_code": 0}, "auth_attached": True}
check("measure: a completed authenticated dalfox run is measured",
      (S._tool_measure("dalfox", dfx) or {}).get("kind") == "dalfox-completed")

# 8. nuclei completion: a normal exit counts, a truncated stderr still counts,
#    and an unresponsive host during the run is a real shortfall.
m = S._tool_measure("nuclei", {"result": {"return_code": 0, "timed_out": False,
                                          "partial_results": False,
                                          "stderr": '{"total":"10","requests":"6"}'},
                               "auth_attached": False}, "https://public.example/x")
check("nuclei: a normal exit (rc 0, not partial) counts as completed",
      m and m.get("kind") == "nuclei-completed", m)
m = S._tool_measure("nuclei", {"result": {"return_code": 0, "partial_results": False,
                                          "stderr": "[INF] Skipped public.example:443 from target list as found unresponsive permanently"},
                               "auth_attached": False}, "https://public.example/x")
check("nuclei: the SCOPE target going unresponsive stays a shortfall", m is None, m)
m = S._tool_measure("nuclei", {"result": {"return_code": 0, "partial_results": False,
                                          "stderr": "[INF] Skipped public.example:4040 from target list as found unresponsive permanently\n[INF] Scan completed in 1m. 0 matches found."},
                               "auth_attached": False}, "https://public.example/x")
check("nuclei: a skipped OTHER port on the same host does not block completion",
      m and m.get("kind") == "nuclei-completed", m)
m = S._tool_measure("nuclei", {"result": {"return_code": 1, "stderr": "boom"},
                               "auth_attached": False}, "https://public.example/x")
check("nuclei: a failed exit is not completed", m is None, m)

# 9. Regression: the sweep row must be measured under the SWEEP tool name
#    (nuclei, sqlmap, dalfox), not the MCP wrapper name "hexstrike_tool".
src = (Path(__file__).resolve().parent.parent / "server.py").read_text(encoding="utf-8")
check("manifest: the measure is taken from the sweep tool, not the wrapper name",
      re.search(r"_tool_measure\(tool, result, target", src) is not None
      and "_tool_measure(tool_name, result, target" not in src)

# 10. dalfox exits 1 when it reported findings; that run still completed.
m = S._tool_measure("dalfox", {"result": {"return_code": 1, "stdout": "[POC][V][GET]"},
                               "auth_attached": True}, "https://t.example/x")
check("dalfox: exit 1 (findings reported) counts as a completed run",
      m and m.get("kind") == "dalfox-completed", m)

print("")
print("hardening checks: %d failed" % len(FAILS))
if __name__ == "__main__":
    sys.exit(1 if FAILS else 0)
