#!/usr/bin/env python3
"""Scope-smart unit tests for the Verdict MCP (2026-11-29).

Covers the 2026-11-29 scope-smart fix in server.py:
  (i)   full-URL {url, method} endpoints are probed exactly as given
        (no /login re-prefix -- probe a local 127.0.0.1 server with a
        target whose path differs from the endpoint URLs and assert
        the requested URLs are the full ones);
  (ii)  host-based scope (a scope entry with a path, e.g. /login,
        authorizes its host; a different host is refused; empty
        scope refuses);
  (iii) 404 = dead while 401/403/405 (and 200/301/5xx) = live;
        connection error / timeout = dead; status_breakdown reported;
  (iv)  per-endpoint scope enforcement in deterministic_probe bulk
        mode (an out-of-scope endpoint refuses the whole call).

Runs against a TEMP PIPELINE_DIR (never the real one). The only
network traffic is to a LOCAL HTTP server on 127.0.0.1:8767.
Usage: <hexstrike venv python> test_scopesmart.py
"""
import json
import os
import sys
import threading
import time
import http.server
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import new_run_dir as _new_run_dir  # noqa: E402
TMP = _new_run_dir("verdict-scopesmart-")
TMP.mkdir(parents=True, exist_ok=True)
(TMP / "runs").mkdir(exist_ok=True)
# Scope entry WITH a path: authorizes the host, not just /login.
(TMP / "scope.txt").write_text(
    "# scope\nhttp://127.0.0.1:8767/login\nexample.com/app\n")
(TMP / "findings.json").write_text(json.dumps({"findings": [], "runs": []}))
(TMP / "stages_state.json").write_text(json.dumps(
    {"version": 1, "target": "http://127.0.0.1:8767/login",
     "stages": {s: {"status": "pending", "ts": None, "how": None, "reason": None}
                for s in "ABCDEFG R".split()}}))
(TMP / "approvals.log").write_text("")
(TMP / "ports.json").write_text(json.dumps({
    "redamon_webapp": 3000, "redamon_agent": 8090, "redamon_postgres": 5432,
    "redamon_neo4j_bolt": 7687, "recon_orchestrator": 8010,
    "capture_proxy": 8889, "pentagi_ui_api": 8443, "pentagi_postgres": 5433,
    "hexstrike_mcp": 8888, "unified_mcp_http": 8899}))

os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import server as S

passed, failed = 0, 0
def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS {name}")
    else:
        failed += 1
        print(f"  FAIL {name} :: {detail}")

# ---------------------------------------------------------------- local server
SEEN = []  # request paths actually received, in order

class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code):
        body = b"ok"
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        SEEN.append(self.path)
        routes = {"/ok": 200, "/needs-auth": 401, "/forbidden": 403,
                  "/wrong-method": 405, "/error": 500, "/moved": 301,
                  "/assets/app.js": 200, "/api/data": 200}
        self._send(routes.get(self.path, 404))
    def do_POST(self):
        SEEN.append(self.path)
        self._send(200)
    def log_message(self, *a):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8767), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
time.sleep(0.5)

BASE = "http://127.0.0.1:8767"
TARGET_WITH_PATH = BASE + "/login"  # scope entry; NOT the endpoint base

print("== (ii) host-based target_in_scope ==")
ok, why = S.target_in_scope(TARGET_WITH_PATH)
check("scope entry /login authorizes itself", ok, why)
ok, why = S.target_in_scope(BASE + "/assets/app.js")
check("scope entry /login authorizes another path on same host", ok, why)
ok, why = S.target_in_scope(BASE + "/api/data")
check("scope entry /login authorizes /api on same host", ok, why)
ok, why = S.target_in_scope("http://127.0.0.2:8767/x")
check("different host refused", not ok, why)
ok, why = S.target_in_scope("http://other-example.com/x")
check("unrelated host refused", not ok, why)
ok, why = S.target_in_scope("http://sub.example.com/x")
check("subdomain of a scope host authorized", ok, why)
ok, why = S.target_in_scope("http://example.com.evil.com/x")
check("lookalike suffix host refused", not ok, why)
_scope_saved = (TMP / "scope.txt").read_text()
(TMP / "scope.txt").write_text("# no targets here\n")
ok, why = S.target_in_scope(BASE + "/ok")
check("empty scope refuses", not ok, why)
(TMP / "scope.txt").write_text(_scope_saved)

print("== (i)+(iii) _liveness_probe with full-URL endpoints ==")
SEEN.clear()
eps = [{"url": BASE + "/assets/app.js", "method": "GET"},
       {"url": BASE + "/api/data", "method": "GET"},
       {"url": BASE + "/needs-auth", "method": "GET"},
       {"url": BASE + "/forbidden", "method": "GET"},
       {"url": BASE + "/wrong-method", "method": "GET"},
       {"url": BASE + "/error", "method": "GET"},
       {"url": BASE + "/moved", "method": "GET"},
       {"url": BASE + "/missing", "method": "GET"}]
res = S._liveness_probe(TARGET_WITH_PATH, eps, rate_rps=50)
check("full URLs requested as-is (no /login prefix)",
      SEEN == ["/assets/app.js", "/api/data", "/needs-auth", "/forbidden",
               "/wrong-method", "/error", "/moved", "/missing"], str(SEEN))
check("no requested path starts with /login",
      not any(p.startswith("/login") for p in SEEN), str(SEEN))
check("live_urls are the full URLs (no /login in any)",
      res["live_urls"] == [BASE + "/assets/app.js", BASE + "/api/data",
                           BASE + "/needs-auth", BASE + "/forbidden",
                           BASE + "/wrong-method", BASE + "/error",
                           BASE + "/moved"]
      and not any("/login" in u for u in res["live_urls"]),
      str(res["live_urls"]))
check("200 counts as live", any(e["url"].endswith("/assets/app.js") for e in res["live"]))
check("401 counts as live", any(e["status"] == 401 for e in res["live"]), str(res["live"]))
check("403 counts as live", any(e["status"] == 403 for e in res["live"]), str(res["live"]))
check("405 counts as live", any(e["status"] == 405 for e in res["live"]), str(res["live"]))
check("500 counts as live", any(e["status"] == 500 for e in res["live"]), str(res["live"]))
check("301 counts as live", any(e["status"] == 301 for e in res["live"]), str(res["live"]))
check("404 counts as DEAD", any(e["status"] == 404 for e in res["dead"])
      and not any(e["status"] == 404 for e in res["live"]), str(res))
check("live_count is 7 (404 excluded)", res["live_count"] == 7, str(res["live_count"]))
check("dead_count is 1", res["dead_count"] == 1, str(res["dead_count"]))
check("status_breakdown reported honestly",
      res.get("status_breakdown") == {"200": 2, "401": 1, "403": 1,
                                      "405": 1, "500": 1, "301": 1, "404": 1},
      str(res.get("status_breakdown")))
check("live_hosts is the endpoint host", res["live_hosts"] == ["127.0.0.1"], str(res["live_hosts"]))

print("== (i) _liveness_probe with {path} endpoints still joins onto target ==")
SEEN.clear()
res2 = S._liveness_probe(BASE + "/", [{"path": "/ok", "method": "GET"},
                                     {"path": "/missing", "method": "GET"}],
                         rate_rps=50)
check("path endpoints joined onto target base", SEEN == ["/ok", "/missing"], str(SEEN))
check("path mode: 200 live, 404 dead",
      res2["live_count"] == 1 and res2["dead_count"] == 1, str(res2))
check("path mode live_urls joined correctly",
      res2["live_urls"] == [BASE + "/ok"], str(res2["live_urls"]))

print("== (iii) connection error = error, not dead (BUG-F1) ==")
res3 = S._liveness_probe(BASE + "/", [{"url": "http://127.0.0.1:9/x", "method": "GET"}],
                         rate_rps=50, timeout=5)
# BUG-F1 (2026-11-29): a transport failure is NOT a dead endpoint. A dead
# endpoint answered 404; a refused connection is an error, recorded visibly.
check("connection-refused endpoint is an error, not dead",
      res3["dead_count"] == 0 and res3["live_count"] == 0
      and res3["error_count"] == 1, str(res3))
check("connection error counted in breakdown as 'error'",
      res3.get("status_breakdown") == {"error": 1}, str(res3.get("status_breakdown")))

print("== (iv) deterministic_probe bulk per-endpoint scope enforcement ==")
bad = json.dumps([{"url": BASE + "/ok", "method": "GET"},
                  {"url": "http://127.0.0.2:8767/evil", "method": "GET"}])
ref = S.deterministic_probe(target=TARGET_WITH_PATH, stage="A", approved=True,
                            endpoints=bad)
check("out-of-scope endpoint refuses whole call (approved)",
      ref.get("status") == "refused"
      and "127.0.0.2" in str(ref.get("reason", "")), str(ref)[:300])
ref2 = S.deterministic_probe(target=TARGET_WITH_PATH, stage="A", approved=False,
                             endpoints=bad)
check("out-of-scope endpoint refuses before proposal (not approved)",
      ref2.get("status") == "refused", str(ref2)[:200])
good = json.dumps([{"url": BASE + "/ok", "method": "GET"},
                   {"url": BASE + "/missing", "method": "GET"},
                   {"url": BASE + "/needs-auth", "method": "GET"}])
prop = S.deterministic_probe(target=TARGET_WITH_PATH, stage="A", approved=False,
                             endpoints=good)
check("in-scope bulk probe still proposes when not approved",
      prop.get("status") == "proposal_only", str(prop)[:200])
SEEN.clear()
run = S.deterministic_probe(target=TARGET_WITH_PATH, stage="A", approved=True,
                            endpoints=good)
check("in-scope approved bulk probe runs ok", run.get("status") == "ok", str(run)[:300])
check("approved probe: 200+401 live, 404 dead",
      run.get("live_count") == 2 and run.get("dead_count") == 1, str(run)[:300])
check("approved probe: no /login prefix in live_urls",
      run.get("live_urls") == [BASE + "/ok", BASE + "/needs-auth"],
      str(run.get("live_urls")))
check("approved probe: status_breakdown returned",
      run.get("status_breakdown") == {"200": 1, "404": 1, "401": 1},
      str(run.get("status_breakdown")))
# The auth guard makes ONE unauthenticated detection request to the scope URL
# first (no fresh auth_verify record exists in this temp run), so "/login" leads.
check("approved probe: requested paths are the full URLs (+ one auth-detection request)",
      SEEN == ["/login", "/ok", "/missing", "/needs-auth"], str(SEEN))
saved = TMP / "runs" / "liveness-127.0.0.1.json"
check("approved probe: result saved to runs/liveness-127.0.0.1.json",
      saved.exists(), str(saved))
if saved.exists():
    sd = json.loads(saved.read_text())
    check("saved result has honest counts + breakdown",
          sd.get("live_count") == 2 and sd.get("status_breakdown") == {"200": 1, "404": 1, "401": 1},
          str(sd)[:200])

srv.shutdown()
print(f"\n{passed} passed, {failed} failed")
if __name__ == "__main__":
    sys.exit(1 if failed else 0)
