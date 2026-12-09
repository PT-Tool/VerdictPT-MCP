#!/usr/bin/env python3
"""WS-CONTEXT tests (2026-11-29): Phase 3 gaps closed on top of
test_phase3.py. Covers:
  * #14 ownership: navigation to an unlisted host is refused when no
    classification exists (scope.txt is the authorization bound);
  * #16 session record: head anchor catches a truncated tail and a
    wholesale re-hashed rewrite; legacy records still verify;
  * #1 context graph: schema id, trust boundaries, data flows, owners
    (only from input), OpenAPI ingestion (documented, not probed);
  * #6 guided tasks: content-hashed chain ids, post-sweep refresh adds
    only new candidates and keeps existing statuses (idempotent);
  * #7 STRIDE from code: routes/auth/datastore from a local tree, no
    secret values, symlinks outside the root skipped, bad path refused;
  * #18 least-privilege stage identity: declared actions allowed,
    everything else fails closed with a named code;
  * #15 playbook contract: stage inputs produced upstream, out-of-order
    playbook refused, readiness preflight includes the contract;
  * #22 threat intel: no feed = not-established; matches are
    unvalidated candidates written only to runs/, never findings.json.
Runs against a TEMP PIPELINE_DIR. No network, no sockets, no targets.
Usage: <hexstrike venv python> test_ws_context.py
"""
import copy
import json
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import new_run_dir as _new_run_dir  # noqa: E402

TMP = _new_run_dir("verdict-ws-context-")
if TMP.exists():
    shutil.rmtree(TMP)
(TMP / "runs").mkdir(parents=True, exist_ok=True)
TARGET = "http://127.0.0.1:8767/login"
(TMP / "scope.txt").write_text("# scope\n%s\n" % TARGET)
(TMP / "findings.json").write_text(json.dumps({"findings": [], "runs": []}))
os.environ["PIPELINE_DIR"] = str(TMP)

UNIFIED = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(UNIFIED))
import context_planning as CP  # noqa: E402

passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print("PASS: %s" % name)
    else:
        failed += 1
        print("FAIL: %s :: %s" % (name, str(detail)[:300]))


def reset_findings(findings=None):
    (TMP / "findings.json").write_text(
        json.dumps({"findings": findings or [], "runs": []}))


# ---------------------------------------------------------------- #14
reset_findings()
url_unlisted = "http://10.99.99.9/admin"
url_scope = "http://127.0.0.1:8767/login"
r = CP.verified_domain_check_scope(TMP, [TARGET], url_unlisted, "navigation")
check("#14 navigation to unlisted host refused with no classification",
      r["allowed"] is False and r["code"] == "domain-out-of-scope", r)
r = CP.verified_domain_check_scope(TMP, [TARGET], url_unlisted, "attack")
check("#14 attack on unlisted host refused with no classification",
      r["allowed"] is False, r)
r = CP.verified_domain_check_scope(TMP, [TARGET], url_scope, "navigation")
check("#14 navigation to the scope.txt host still allowed (not-established)",
      r["allowed"] is True, r)
r = CP.verified_domain_check(TMP, TARGET, url_unlisted, "navigation")
check("#14 single-file check also bounds unlisted navigation",
      r["allowed"] is False and r["code"] == "domain-out-of-scope", r)
r = CP.verified_domain_check(TMP, TARGET, url_scope, "navigation")
check("#14 single-file check keeps scope-host navigation",
      r["allowed"] is True, r)

# ---------------------------------------------------------------- #16
sess = CP.create_session(TMP, TARGET, "verdict-standard", "1.0",
                         {"ready": True, "checks": [], "missing": []})
sid = sess.get("session_id") or sess.get("id")
for i in range(3):
    ok, why = CP.append_session_event(TMP, sid, "console",
                                      "event %d" % i, actor="test")
    assert ok, why
v = CP.verify_session_record(TMP, sid)
check("#16 intact record verifies and is anchored",
      v["valid"] is True and v.get("anchored") is True, v)
sess_path = CP._session_file(TMP, sid)
data = json.loads(sess_path.read_text())
tail_removed = copy.deepcopy(data)
tail_removed["events"] = tail_removed["events"][:-1]
sess_path.write_text(json.dumps(tail_removed))
v = CP.verify_session_record(TMP, sid)
check("#16 truncated tail is detected by the head anchor",
      v["valid"] is False and "anchor mismatch" in v["reason"], v)
# wholesale rewrite: change an event, re-hash the whole chain, leave anchor
rewritten = copy.deepcopy(data)
prev = "0" * 64
for ev in rewritten["events"]:
    ev["summary"] = "forged"
    body = {k: w for k, w in ev.items() if k != "hash"}
    ev["prev_hash"] = prev
    ev["hash"] = CP._event_hash(prev, body)
    prev = ev["hash"]
sess_path.write_text(json.dumps(rewritten))
v = CP.verify_session_record(TMP, sid)
check("#16 re-hashed rewrite is detected (anchor still holds the old head)",
      v["valid"] is False, v)
sess_path.write_text(json.dumps(data))
v = CP.verify_session_record(TMP, sid)
check("#16 restoring the genuine record verifies again",
      v["valid"] is True, v)
head_path = CP._head_file(TMP, sid)
head_path.unlink()
v = CP.verify_session_record(TMP, sid)
check("#16 record without an anchor still verifies, marked unanchored",
      v["valid"] is True and v.get("anchored") is False, v)
ok, why = CP.append_session_event(TMP, sid, "console", "after anchor loss")
check("#16 appends re-create the anchor", ok and CP._head_file(TMP, sid).exists(),
      why)
check("#16 atomic writes leave no .tmp files behind",
      not list((TMP / "runs").glob("*.tmp")), list((TMP / "runs").glob("*.tmp")))

# ---------------------------------------------------------------- #1
reset_findings()
graph_eps = [{"url": "http://127.0.0.1:8767/api/users", "method": "GET"},
             {"url": "http://127.0.0.1:8767/api/orders", "method": "POST"}]
spec = {"openapi": "3.0.1",
        "security": [{"bearer": []}],
        "paths": {"/api/users": {"get": {"summary": "list"}},
                  "/api/orders": {"post": {"security": []}},
                  "/api/users/{id}": {"delete": {}}}}
g = CP.build_context_graph(TMP, TARGET, endpoints=graph_eps,
                           repo_info=None, openapi=spec)
check("#1 graph carries the schema id",
      g.get("schema") == CP.GRAPH_SCHEMA, g.get("schema"))
check("#1 graph has trust boundaries, data flows and owners keys",
      all(k in g for k in ("trust_boundaries", "data_flows", "owners")), list(g))
check("#1 internet edge trust boundary present with evidence",
      any(t.get("id") == "tb-internet-edge" and t.get("evidence")
          for t in g["trust_boundaries"]), g["trust_boundaries"])
check("#1 POST endpoint yields an untrusted-input data flow",
      any(f.get("kind") == "input" and f["to"].endswith("/api/users") is False
          and "untrusted" in f.get("carries", "")
          for f in g["data_flows"]), g["data_flows"])
check("#1 owners are empty and noted when none supplied (never guessed)",
      g["owners"] == [] and any("no owners" in n for n in g["notes"]),
      g.get("notes"))
g2 = CP.build_context_graph(
    TMP, TARGET, endpoints=graph_eps,
    repo_info={"owners": [{"name": "team-web", "scope": "/api"}]},
    openapi=None)
check("#1 owners come only from supplied repo_info",
      g2["owners"] == [{"name": "team-web", "scope": "/api",
                        "source": "repo_info"}], g2["owners"])
by_key = {(e["method"], e["url"]): e for e in g["endpoints"]}
new_op = by_key.get(("DELETE", "http://127.0.0.1:8767/api/users/{id}"))
check("#1 an undocumented-live OpenAPI op is added, not probed",
      new_op is not None and new_op.get("source") == "openapi"
      and new_op.get("live") is False and new_op.get("security_required") is True,
      new_op)
get_users = by_key.get(("GET", "http://127.0.0.1:8767/api/users"))
post_orders = by_key.get(("POST", "http://127.0.0.1:8767/api/orders"))
check("#1 a live endpoint the spec also documents is annotated, not duplicated",
      get_users is not None and get_users.get("documented") is True
      and get_users.get("security_required") is True
      and get_users.get("source") != "openapi",
      get_users)
check("#1 per-operation security override (security: []) is honoured",
      post_orders is not None and post_orders.get("security_required") is False,
      post_orders)
check("#1 no OpenAPI endpoint is duplicated",
      len(g["endpoints"]) == len(by_key), g["endpoints"])
bad = CP.build_context_graph(TMP, TARGET, endpoints=None,
                             repo_info=None, openapi={"paths": {}})
check("#1 OpenAPI without a version key is refused with a note",
      any("openapi refused" in n for n in bad["notes"]), bad["notes"])

# ---------------------------------------------------------------- #6
reset_findings()
CP.save_context_graph(TMP, TARGET, CP.build_context_graph(
    TMP, TARGET, endpoints=[{"url": "http://127.0.0.1:8767/api/users",
                             "method": "GET"}]))
plan0 = CP.generate_plan(TMP, TARGET)
guided0 = plan0.get("guided_tasks", [])
check("#6 plan has guided tasks from the graph",
      len(guided0) >= 1, plan0.get("notes"))
plan = CP.load_plan(TMP, TARGET)
plan["guided_tasks"][0]["status"] = "in-progress"
CP._write_json(CP.plan_path(TMP, TARGET), plan)
CP.save_context_graph(TMP, TARGET, CP.build_context_graph(
    TMP, TARGET, endpoints=[{"url": "http://127.0.0.1:8767/api/users",
                             "method": "GET"},
                            {"url": "http://127.0.0.1:8767/new/area",
                             "method": "GET"}]))
res = CP.refresh_guided_tasks(TMP, TARGET)
check("#6 refresh adds the new area and not the old tasks",
      res["status"] == "ok" and res["added"] >= 1
      and all(i not in [t["id"] for t in guided0] for i in res["ids_added"]),
      res)
plan_after = CP.load_plan(TMP, TARGET)
check("#6 existing task status survives the refresh",
      plan_after["guided_tasks"][0]["status"] == "in-progress",
      plan_after["guided_tasks"][0].get("status"))
again = CP.refresh_guided_tasks(TMP, TARGET)
check("#6 refresh is idempotent (second run adds nothing)",
      again["status"] == "ok" and again["added"] == 0, again)
check("#6 chain ids are content-hashed (stable, pair-specific)",
      CP._guided_chain_id("f1", "a1") == CP._guided_chain_id("f1", "a1")
      and CP._guided_chain_id("f1", "a1") != CP._guided_chain_id("f1", "a2"))
reset_findings()
shutil.rmtree(CP.plan_path(TMP, TARGET), ignore_errors=True)
CP.plan_path(TMP, TARGET).unlink(missing_ok=True)
check("#6 refresh without a plan is not-established, nothing invented",
      CP.refresh_guided_tasks(TMP, TARGET)["status"] == "not-established")

# ---------------------------------------------------------------- #7
code = TMP / "codetree"
(code / "app").mkdir(parents=True, exist_ok=True)
(code / "app" / "views.py").write_text(
    "from flask import Flask\napp = Flask(__name__)\n\n"
    "@app.route('/api/users')\n"
    "@login_required\n"
    "def users():\n    conn = sqlite3.connect('db.sqlite')\n    return []\n")
(code / "server.js").write_text(
    "const app = require('express')();\n"
    "app.get('/status', (req, res) => res.send('ok'));\n")
(code / ".env").write_text("API_TOKEN=SUPERSECRETVALUE123\n")
(code / "config_secrets.py").write_text("PASSWORD = 'SUPERSECRETVALUE123'\n")
outside = TMP / "outside.txt"
outside.write_text("OUTSIDE-SECRET-CONTENT\n")
try:
    os.symlink(outside, code / "link.py")
except OSError:
    pass
scan = CP.scan_code_components(code)
blob = json.dumps(scan)
names = [c["name"] for c in scan["components"]]
check("#7 code scan finds routes, auth checks and data-store access",
      scan["status"] == "ok" and "/api" in names and "/status" in names
      and "auth-checks" in names and "datastore-access" in names, names)
check("#7 code scan never includes secret values or secret-named files",
      "SUPERSECRETVALUE123" not in blob and ".env" not in blob
      and "config_secrets" not in blob, blob[:300])
check("#7 symlink resolving outside the root is skipped",
      "OUTSIDE-SECRET-CONTENT" not in blob and "link.py" not in blob, blob[:200])
check("#7 bad code path refused with a named reason",
      CP.scan_code_components(TMP / "nope")["status"] == "refused")
empty_dir = TMP / "emptytree"
empty_dir.mkdir(exist_ok=True)
check("#7 empty tree is not-established, never a guess",
      CP.scan_code_components(empty_dir)["status"] == "not-established")
tm = CP.generate_threat_model(TMP, TARGET, code_path=str(code))
check("#7 threat model built from code carries code-sourced components",
      '"source": "code"' in json.dumps(tm) or '"source":"code"' in json.dumps(tm),
      json.dumps(tm)[:300])
tm_bad = CP.generate_threat_model(TMP, TARGET, code_path=str(TMP / "nope"))
check("#7 threat model refuses a bad code path, asserts no threats",
      tm_bad.get("status") == "refused" and tm_bad.get("threats") == [],
      tm_bad)

# ---------------------------------------------------------------- #18
ok_cases = [("A", "probe:read"), ("B", "probe:payload"), ("E", "probe:poc"),
            ("D", "source:read"), ("G", "pr:open-draft"), ("R", "report:write")]
for s, a in ok_cases:
    r = CP.check_stage_capability(s, a)
    check("#18 stage %s may %s" % (s, a), r["allowed"] is True, r)
deny_cases = [("A", "probe:payload", "capability-exceeded"),
              ("G", "probe:read", "capability-exceeded"),
              ("E", "probe:payload", "capability-exceeded"),
              ("R", "tool:run", "capability-exceeded"),
              ("F", "pr:open-draft", "capability-exceeded"),
              ("Z", "probe:read", "unknown-stage"),
              ("A", "rm-rf", "unknown-action")]
for s, a, code_name in deny_cases:
    r = CP.check_stage_capability(s, a)
    check("#18 stage %s refused for %s (%s)" % (s, a, code_name),
          r["allowed"] is False and r["code"] == code_name, r)

# ---------------------------------------------------------------- #15
pc = CP.check_playbook_contract("verdict-standard")
check("#15 the standard playbook's stage inputs are produced upstream",
      pc["ok"] is True, pc)
bad_order = CP.check_playbook_contract(
    "verdict-standard",
    stages=["A", "E", "B", "C", "D", "F", "G", "R"])
check("#15 out-of-order playbook refused (E before its inputs exist)",
      bad_order["ok"] is False and any("stage E requires" in p
                                       for p in bad_order["problems"]),
      bad_order)
check("#15 unknown playbook refused",
      CP.check_playbook_contract("no-such-playbook")["ok"] is False)
rd = CP.check_run_readiness(TMP, TARGET)
pc_rows = [c for c in rd["checks"] if c["input"] == "playbook_contract"]
check("#15 readiness preflight includes the playbook contract",
      len(pc_rows) == 1 and pc_rows[0]["status"] == "pass", rd["checks"][-2:])

# ---------------------------------------------------------------- #22
reset_findings([{"target": TARGET, "url": "http://127.0.0.1:8767/login",
                 "finding": "Login form", "title": "Login form",
                 "evidence": "server banner: nginx 1.18.0",
                 "severity": "low", "poc_status": "unvalidated"}])
before = (TMP / "findings.json").read_text()
check("#22 no feed configured is not-established (N/A)",
      CP.threat_intel_candidates(TMP, TARGET)["status"] == "not-established")
check("#22 missing feed file is refused",
      CP.threat_intel_candidates(TMP, TARGET,
                                 feed_path=str(TMP / "nofeed.json"))
      ["status"] == "refused")
feed = TMP / "feed.json"
feed.write_text(json.dumps({"records": [
    {"id": "CVE-2021-23017", "product": "nginx", "cvss": 9.4, "kev": False,
     "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"},
    {"id": "CVE-2099-0001", "product": "apache", "cvss": 9.8},
    {"id": "CVE-2099-0002", "product": "nginx", "cvss": 5.0, "kev": True},
    {"product": "nginx"}]}))
ti = CP.threat_intel_candidates(TMP, TARGET, feed_path=str(feed))
cands = ti.get("candidates", [])
check("#22 only the matched product becomes a candidate (invalid skipped)",
      ti["status"] == "ok" and len(cands) == 2
      and all("nginx" in c["evidence"] for c in cands)
      and ti["records_skipped"] == 1, ti)
check("#22 every candidate is unvalidated and labelled NOT CONFIRMED",
      all(c["poc_status"] == "unvalidated"
          and "NOT CONFIRMED" in c["finding"] for c in cands), cands)
sev = {c["cve_cwe"]: c["severity"] for c in cands}
check("#22 severity from CVSS, and KEV raises low/medium to high",
      sev.get("CVE-2021-23017") == "critical" and sev.get("CVE-2099-0002") == "high",
      sev)
check("#22 candidates land in runs/, findings.json is byte-identical",
      Path(ti["saved_to"]).exists() and (TMP / "findings.json").read_text() == before,
      ti.get("saved_to"))

print("\nWS-CONTEXT: %d passed, %d failed" % (passed, failed))
if __name__ == "__main__":
    sys.exit(1 if failed else 0)
