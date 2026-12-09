#!/usr/bin/env python3
"""Phase 3 (Context + planning) tests for the Verdict MCP (2026-11-29).

Covers the Phase 3 mechanisms from the Perception/Continuum research:
  * Context graph (build + per-finding questions; honest
    not-established on no match; empty graph says so, never invents);
  * STRIDE threat model (not-established with zero threats when no
    docs; hypotheses with docs; versioning + diff on re-run);
  * Scope classification (out-of-scope wins, path-scoped, subdomain
    specificity; unlisted hosts are Out-of-scope by default;
    Suggested domains from auth_verify discovery);
  * Verified-domain check (attack refused on Accessible/Out-of-scope
    with a NAMED code; navigation allowed on Accessible; fail-open
    with not-established when nothing is classified);
  * Guided planner (unexplored resources + vulnerability chains,
    derived -- never invented; managed 9-task coverage floor);
  * Managed-then-guided split (9 risk types, mapped tools);
  * Playbooks as versioned templates (start_run records name +
    version) + playbook-input contract (readiness preflight: a run
    cannot start until all required inputs are satisfied);
  * Immutable session record + process log (hash chain; tampering
    breaks verification; sealed sessions refuse appends; scope
    replace seals the session; tool calls + approvals + stage
    transitions mirror into the record).

Runs against a TEMP PIPELINE_DIR (never the real one). The only
external calls are read-only df/free/docker commands (verdict_status)
and a local 127.0.0.1 HTTP server for the live probe paths (a GET on
an Accessible domain is allowed and really executes; a POST on an
Accessible domain is refused without sending). No production
containers, databases, or targets are touched.
Usage: <hexstrike venv python> test_phase3.py
"""
import hashlib
import http.server
import json
import os
import shutil
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import new_run_dir as _new_run_dir  # noqa: E402
TMP = _new_run_dir("verdict-phase3-")
if TMP.exists():
    shutil.rmtree(TMP)
(TMP / "runs").mkdir(parents=True, exist_ok=True)
(TMP / "scope.txt").write_text(
    "# scope\nhttp://127.0.0.1:8767/login\n")
(TMP / "findings.json").write_text(json.dumps({
    "findings": [
        {"target": "http://127.0.0.1:8767/api/users",
         "url": "http://127.0.0.1:8767/api/users",
         "finding": "IDOR on /api/users",
         "severity": "high", "poc_status": "validated"},
        {"target": "http://127.0.0.1:8767/login",
         "url": "http://127.0.0.1:8767/login",
         "finding": "Weak lockout on /login",
         "severity": "medium", "poc_status": "unvalidated"},
        {"target": "http://10.0.0.9/other",
         "url": "http://10.0.0.9/other",
         "finding": "Other host finding",
         "severity": "low", "poc_status": "unvalidated"},
    ], "runs": []}))
(TMP / "approvals.log").write_text("")
(TMP / "ports.json").write_text(json.dumps({
    "redamon_webapp": 3000, "redamon_agent": 8090, "redamon_postgres": 5432,
    "redamon_neo4j_bolt": 7687, "recon_orchestrator": 8010,
    "capture_proxy": 8889, "pentagi_ui_api": 8443, "pentagi_postgres": 5433,
    "hexstrike_mcp": 8888, "unified_mcp_http": 8899}))
(TMP / "stages_state.json").write_text(json.dumps(
    {"version": 1, "target": "http://127.0.0.1:8767/login",
     "stages": {s: {"status": ("done" if s in ("A", "B") else "pending"),
                   "ts": None, "how": None, "reason": None}
               for s in "A B C D E F G R".split()}}))
# Saved liveness probe (as deterministic_probe would have saved it).
(TMP / "runs" / "liveness-127.0.0.1.json").write_text(json.dumps({
    "target": "http://127.0.0.1:8767/login",
    "live": [
        {"url": "http://127.0.0.1:8767/login", "path": "/login",
         "method": "GET", "status": 200},
        {"url": "http://127.0.0.1:8767/api/users", "path": "/api/users",
         "method": "GET", "status": 401},
        {"url": "http://127.0.0.1:8767/admin", "path": "/admin",
         "method": "GET", "status": 403}],
    "live_urls": ["http://127.0.0.1:8767/login",
                  "http://127.0.0.1:8767/api/users",
                  "http://127.0.0.1:8767/admin"],
    "live_hosts": ["127.0.0.1"]}))

os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import server as S
import context_planning as C

passed, failed = 0, 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS %s" % name)
    else:
        failed += 1
        print("FAIL %s :: %s" % (name, detail))


TARGET = "http://127.0.0.1:8767/login"
HOST = "127.0.0.1"

# --- local HTTP server for the live probe checks -------------------
SEEN = []


class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        SEEN.append(("GET", self.path))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        SEEN.append(("POST", self.path))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


_srv = http.server.HTTPServer(("127.0.0.1", 8767), _H)
threading.Thread(target=_srv.serve_forever, daemon=True).start()

# ===================================================================
# 1. Context graph (module level)
# ===================================================================
g = C.build_context_graph(TMP, TARGET)
check("graph: 3 live endpoints from liveness",
      len(g["endpoints"]) == 3, json.dumps(g["endpoints"]))
check("graph: 3 assets, all critical inferred with evidence",
      len(g["assets"]) == 3 and
      all(a["critical"] and a["inferred"] and a["inference_evidence"]
          for a in g["assets"]),
      json.dumps(g["assets"]))
check("graph: identity chain login -> protected endpoints",
      len(g["identity_chains"]) == 2,
      json.dumps(g["identity_chains"]))
check("graph: sources name liveness + findings",
      any(s.startswith("liveness:") for s in g["sources"]) and
      any(s.startswith("findings.json:") for s in g["sources"]),
      json.dumps(g["sources"]))
ok_save, where = C.save_context_graph(TMP, TARGET, g)
check("graph: saves to runs/context-<host>.json",
      ok_save and Path(where).name == "context-127_0_0_1.json", where)
check("graph: loads back identical",
      C.load_context_graph(TMP, TARGET)["built_at"] == g["built_at"])
s = C.context_summary(g)
check("graph: summary unexplored = only the endpoint with no finding",
      s["unexplored_endpoints"] == ["http://127.0.0.1:8767/admin"],
      json.dumps(s["unexplored_endpoints"]))
check("graph: summary critical assets carry inferred flag",
      all(a["inferred"] for a in s["critical_assets"]))
q = C.answer_finding_questions(g, {"url": "http://127.0.0.1:8767/api/users"})
check("graph: finding questions answered (deployed/reachable/prod/high)",
      q["deployed"] is True and q["reachable"] is True and
      q["in_production_path"] is True and q["business_impact"] == "high" and
      q["matched_asset"] == "asset:GET /api/users",
      json.dumps(q))
q2 = C.answer_finding_questions(
    g, {"url": "http://127.0.0.1:8767/does-not-exist"})
check("graph: no-match finding is not-established, never a guess",
      q2["deployed"] == "not-established" and
      q2["business_impact"] == "not-established" and
      q2["matched_asset"] is None,
      json.dumps(q2))
g_empty = C.build_context_graph(TMP, "http://10.9.9.9/")
check("graph: empty target says so, invents nothing",
      g_empty["endpoints"] == [] and g_empty["assets"] == [] and
      any("no endpoints" in n for n in g_empty["notes"]),
      json.dumps(g_empty["notes"]))

# ===================================================================
# 2. STRIDE threat model (module level)
# ===================================================================
m = C.generate_threat_model(TMP, TARGET)
check("stride: no docs -> not-established, zero threats",
      m["status"] == "not-established" and m["threats"] == [] and
      m["docs_coverage"] == "none",
      json.dumps({k: m[k] for k in ("status", "threats")}))
check("stride: no-docs model still has recon-derived overview",
      len(m["components"]) == 3 and len(m["trust_boundaries"]) == 2,
      json.dumps(m["components"]))
check("stride: no-docs model persisted v1",
      m["version"] == 1 and
      C.load_threat_model(TMP, TARGET)["status"] == "not-established")
m2 = C.generate_threat_model(
    TMP, TARGET,
    docs={"components": [
        {"name": "web-app", "kind": "api",
         "description": "main app"},
        {"name": "auth-service", "kind": "authentication",
         "description": "login + sessions"}],
        "trust_boundaries": [
        {"name": "internet -> app", "description": "public web"}],
        "data_flows": [
        {"from": "user", "to": "auth-service",
         "description": "login"}]})
check("stride: docs -> draft with hypotheses, never confirmed threats",
      m2["status"] == "draft" and len(m2["threats"]) > 0 and
      all(t["status"] == "hypothesis" for t in m2["threats"]),
      "threats=%d" % len(m2["threats"]))
check("stride: hypotheses cover all 6 STRIDE categories",
      {t["category"] for t in m2["threats"]} ==
      {"Spoofing", "Tampering", "Repudiation", "Information Disclosure",
       "Denial of Service", "Elevation of Privilege"},
      json.dumps(sorted({t["category"] for t in m2["threats"]})))
check("stride: auth component gets high-severity Spoofing hypothesis",
      any(t["category"] == "Spoofing" and
          t["component"] == "auth-service" and t["severity"] == "high"
          for t in m2["threats"]))
check("stride: re-run versions + diffs (v2, added threats)",
      m2["version"] == 2 and len(m2["diff_vs_previous"]["added"]) > 0,
      json.dumps(m2["diff_vs_previous"]))
check("stride: every hypothesis has a recommendation",
      all(t.get("recommendation") for t in m2["threats"]))

# ===================================================================
# 3. Scope classification (module level)
# ===================================================================
check("classify: no file -> not-established (fail-open, explicit)",
      C.classify_url(TMP, TARGET, "http://127.0.0.1:8767/x")
      ["classification"] == "not-established")
check("classify: bad classification value refused",
      C.classify_domain(TMP, TARGET, "example.com", "banana")[0] is False)
check("classify: bad path scope refused",
      C.classify_domain(TMP, TARGET, "example.com", "target",
                        path="api")[0] is False)
ok_c, entry = C.classify_domain(TMP, TARGET, "127.0.0.1", "target")
check("classify: target host classified",
      ok_c and entry["classification"] == "target")
ok_c, _ = C.classify_domain(TMP, TARGET, "cdn.example.com", "accessible")
check("classify: CDN classified accessible", ok_c)
ok_c, _ = C.classify_domain(TMP, TARGET, "evil.example.com", "out-of-scope")
check("classify: evil host classified out-of-scope", ok_c)
check("classify: unlisted host is Out-of-scope by default",
      C.classify_url(TMP, TARGET, "http://other.example.com/x")
      ["classification"] == "out-of-scope")
check("classify: path-scoped entry applies only under its prefix",
      C.classify_domain(TMP, TARGET, "api.example.com", "target",
                        path="/api")[0] and
      C.classify_url(TMP, TARGET, "http://api.example.com/api/v1")
      ["classification"] == "target" and
      C.classify_url(TMP, TARGET, "http://api.example.com/other")
      ["classification"] == "out-of-scope")
check("classify: longer domain wins (api.example.com out-of-scope "
      "beats example.com target)",
      C.classify_domain(TMP, TARGET, "example.com", "target")[0] and
      C.classify_domain(TMP, TARGET, "api2.example.com", "out-of-scope")[0]
      and
      C.classify_url(TMP, TARGET, "http://api2.example.com/x")
      ["classification"] == "out-of-scope" and
      C.classify_url(TMP, TARGET, "http://www.example.com/x")
      ["classification"] == "target")
check("classify: subdomain of a classified domain inherits it",
      C.classify_url(TMP, TARGET, "http://sub.cdn.example.com/x")
      ["classification"] == "accessible")
# Suggested domains from auth_verify discovery.
(TMP / "runs" / "auth-verification.json").write_text(json.dumps({
    "127_0_0_1": {"domains_accessible": ["cdn.example.com",
                                         "sso.example.com"],
                  # a real auth_verify record always carries basic state
                  "states": {"basic": "Not required"},
                  "verified_at": {"basic": 1.0}}}))
check("classify: suggested domains are the discovered-but-unclassified",
      C.suggested_domains(TMP, TARGET) == ["sso.example.com"],
      json.dumps(C.suggested_domains(TMP, TARGET)))

# ===================================================================
# 4. Verified-domain check (module level)
# ===================================================================
check("vdom: attack on Target allowed",
      C.verified_domain_check(TMP, TARGET,
                              "http://127.0.0.1:8767/api/users",
                              "attack")["allowed"] is True)
r = C.verified_domain_check(TMP, TARGET, "http://cdn.example.com/a.js",
                            "attack")
check("vdom: attack on Accessible refused with NAMED code",
      r["allowed"] is False and
      r["code"] == "domain-accessible-attack-refused",
      json.dumps(r))
check("vdom: navigation on Accessible allowed",
      C.verified_domain_check(TMP, TARGET, "http://cdn.example.com/a.js",
                              "navigation")["allowed"] is True)
r = C.verified_domain_check(TMP, TARGET, "http://unlisted.test/x",
                            "attack")
check("vdom: attack on Out-of-scope refused with NAMED code",
      r["allowed"] is False and r["code"] == "domain-out-of-scope",
      json.dumps(r))
check("vdom: bad purpose refused",
      C.verified_domain_check(TMP, TARGET, TARGET, "explode")
      ["code"] == "bad-purpose")
check("vdom: no classification file -> not-established, fail-open",
      C.verified_domain_check(TMP, "http://10.9.9.9/", TARGET,
                              "attack")["classification"] == "not-established")

# ===================================================================
# 4b. Verified-domain check, SCOPE-WIDE (module level) -- B1 fix
# ===================================================================
# The attack tools must check a probed URL against the RUN's
# authorization set (every scope host's classification file), never
# a file keyed by the probe target's own host: a probe to a subdomain
# (or a second scope host) has no file of its own, and keying by the
# probe host fails open even though the run's classification covers
# it. Second file for a second run host:
T2 = "http://10.9.9.8/app"
C.classify_domain(TMP, T2, "shared.example.com", "out-of-scope")
C.classify_domain(TMP, T2, "api.example.com", "target")
C.classify_domain(TMP, T2, "tie.example.com", "out-of-scope")
C.classify_domain(TMP, TARGET, "tie.example.com", "target")
# Path-scoped out-of-scope in file 1 vs whole-host target in file 2
# (file 1's api.example.com is target/path /api, so it cannot carry
# this case -- api3 is the out-of-scope path-scoped entry).
C.classify_domain(TMP, TARGET, "api3.example.com", "out-of-scope",
                  path="/api")
C.classify_domain(TMP, T2, "api3.example.com", "target")
SCOPE_KEYS = [TARGET, T2]
r = C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                  "http://sub.127.0.0.1:8767/x", "attack")
check("vdom-scope: attack on a subdomain of a Target host is allowed "
      "(subdomain inherits, run file consulted, not the probe host's)",
      r["allowed"] is True and r["code"] == "ok" and
      r["matched"]["source_target"] == TARGET,
      json.dumps(r))
r = C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                  "http://cdn.example.com/a.js", "attack")
check("vdom-scope: attack on Accessible refused with NAMED code",
      r["allowed"] is False and
      r["code"] == "domain-accessible-attack-refused",
      json.dumps(r))
check("vdom-scope: navigation on Accessible allowed",
      C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                    "http://cdn.example.com/a.js",
                                    "navigation")["allowed"] is True)
r = C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                  "http://unlisted.test/x", "attack")
check("vdom-scope: unlisted host refused (files exist, no match)",
      r["allowed"] is False and r["code"] == "domain-out-of-scope",
      json.dumps(r))
r = C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                  "http://shared.example.com/x", "attack")
check("vdom-scope: longest domain wins across files "
      "(file 1 example.com target vs file 2 shared.example.com "
      "out-of-scope) -> out-of-scope",
      r["allowed"] is False and r["code"] == "domain-out-of-scope",
      json.dumps(r))
r = C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                  "http://api3.example.com/api/x", "attack")
check("vdom-scope: longest PATH wins across files "
      "(file 1 api3.example.com out-of-scope path /api beats file 2 "
      "api3.example.com target, whole host) -> out-of-scope",
      r["allowed"] is False and r["code"] == "domain-out-of-scope",
      json.dumps(r))
r = C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                  "http://api3.example.com/other", "attack")
check("vdom-scope: file 2 target wins where file 1's path-scoped "
      "out-of-scope does not apply (api3/other)",
      r["allowed"] is True and r["code"] == "ok" and
      r["matched"]["source_target"] == T2,
      json.dumps(r))
r = C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                  "http://tie.example.com/x", "attack")
check("vdom-scope: exact tie across files -> out-of-scope wins "
      "(file 1 tie.example.com target, file 2 tie.example.com "
      "out-of-scope, same key)",
      r["allowed"] is False and r["code"] == "domain-out-of-scope",
      json.dumps(r))
r = C.verified_domain_check_scope(TMP, SCOPE_KEYS,
                                  "http://api.example.com/other", "attack")
check("vdom-scope: api.example.com target in file 2 wins where file 1 "
      "has no path match (path-scoped out-of-scope does not apply)",
      r["allowed"] is True and r["code"] == "ok" and
      r["matched"]["source_target"] == T2,
      json.dumps(r))
check("vdom-scope: no files at all -> not-established, fail-open",
      C.verified_domain_check_scope(TMP, ["http://10.9.9.9/"],
                                    TARGET, "attack")
      ["classification"] == "not-established")
check("vdom-scope: bad purpose refused",
      C.verified_domain_check_scope(TMP, SCOPE_KEYS, TARGET, "explode")
      ["code"] == "bad-purpose")

# ===================================================================
# 5. Planner (module level)
# ===================================================================
plan = C.generate_plan(TMP, TARGET)
_RISK_ORDER = ["sqli", "xss", "ssti", "xxe", "lfi", "path-traversal",
               "nosqli", "header-injection", "auth", "idor", "jwt", "csrf",
               "cors", "account-enum", "oauth-misconfig", "ssrf", "rce",
               "deserial", "file-upload", "cache-poison", "api-abuse",
               "privesc", "sec-headers", "open-redirect", "secrets",
               "dir-enum", "default-creds", "crypto-exposure", "dom-xss",
               "websocket", "prototype-pollution", "business-logic",
               "graphql"]
check("plan: 33 managed tasks (full risk catalog)",
      len(plan["managed_tasks"]) == 33 and
      [t["risk_type"] for t in plan["managed_tasks"]] == _RISK_ORDER,
      json.dumps([t["id"] for t in plan["managed_tasks"]]))
check("plan: managed tasks map to real tools",
      {t["tool"] for t in plan["managed_tasks"]} <=
      {"sqlmap", "dalfox", "deterministic_probe", "auth_verify",
       "pentagi_sweep", "ffuf", "nuclei", "httpx", "gobuster"},
      json.dumps([t["tool"] for t in plan["managed_tasks"]]))
check("plan: guided tasks derived (1 unexplored group + 2 chains)",
      len(plan["guided_tasks"]) == 3 and
      sorted(t["kind"] for t in plan["guided_tasks"]) ==
      ["chain", "chain", "unexplored"],
      json.dumps([(t["id"], t["kind"]) for t in plan["guided_tasks"]]))
check("plan: guided tasks cite real endpoints only",
      all(u in {"http://127.0.0.1:8767/login",
                "http://127.0.0.1:8767/api/users",
                "http://127.0.0.1:8767/admin"}
          for t in plan["guided_tasks"]
          for u in t["refs"]["endpoints"]))
check("plan: records threat model version + status",
      plan["threat_model_version"] == 2 and
      plan["threat_model_status"] == "draft" and
      plan["threat_hypotheses"] == len(m2["threats"]))
check("plan: records scope classification",
      plan["scope_classification"].get("127.0.0.1") == "target",
      json.dumps(plan["scope_classification"]))
ok_u, task = C.update_plan_task(TMP, TARGET, "managed-sqli", "in-progress")
check("plan: task moves pending -> in-progress", ok_u and
      task["status"] == "in-progress")
ok_u, task = C.update_plan_task(TMP, TARGET, "managed-sqli", "done",
                                note="sqlmap clean")
check("plan: task moves in-progress -> done", ok_u and
      task["status"] == "done")
ok_u, reason = C.update_plan_task(TMP, TARGET, "managed-sqli", "pending")
check("plan: terminal task cannot re-open",
      ok_u is False and "terminal" in reason, reason)
ok_u, reason = C.update_plan_task(TMP, TARGET, "managed-xss", "skipped")
check("plan: skipped without a reason is refused",
      ok_u is False and "reason" in reason, reason)
ok_u, reason = C.update_plan_task(TMP, TARGET, "managed-nope", "done")
check("plan: unknown task id refused", ok_u is False)
ok_a, reason = C.add_guided_task(
    TMP, TARGET, "probe the void", "custom",
    {"endpoints": ["http://127.0.0.1:8767/NOPE"]})
check("plan: guided task with an invented endpoint is refused",
      ok_a is False and "not in the context graph" in reason, reason)
ok_a, task = C.add_guided_task(
    TMP, TARGET, "re-probe /api/users as low-priv", "custom",
    {"endpoints": ["http://127.0.0.1:8767/api/users"],
     "findings": ["IDOR on /api/users"]},
    description="RBAC check on the validated IDOR")
check("plan: guided task with real refs is added",
      ok_a and task["id"].startswith("guided-custom-") and
      task["status"] == "proposed", json.dumps(task))
ok_a, reason = C.add_guided_task(
    TMP, TARGET, "bad finding ref", "custom",
    {"findings": ["No such finding"]})
check("plan: guided task with an invented finding is refused",
      ok_a is False and "not a finding" in reason, reason)
# Chain derivation: validated IDOR finding + critical asset on the
# same /api prefix -> a chain task. (Regenerate the plan fresh.)
plan2 = C.generate_plan(TMP, TARGET)
check("plan: chain task derived (validated finding -> critical asset)",
      any(t["kind"] == "chain" for t in plan2["guided_tasks"]),
      json.dumps([(t["id"], t["kind"]) for t in plan2["guided_tasks"]]))
plan3 = C.generate_plan(TMP, "http://10.9.9.9/")
check("plan: no context graph -> managed-only, says so",
      plan3["managed_tasks"] and plan3["guided_tasks"] == [] and
      any("no context graph" in n for n in plan3["notes"]),
      json.dumps(plan3["notes"]))

# ===================================================================
# 6. Playbooks + readiness preflight (module level)
# ===================================================================
check("playbook: registry has verdict-standard v1.0 with 8 stages",
      len(C.list_playbooks()) == 1 and
      C.list_playbooks()[0]["name"] == "verdict-standard" and
      C.list_playbooks()[0]["version"] == "1.0" and
      C.list_playbooks()[0]["stages"] ==
      ["A", "B", "C", "D", "E", "F", "G", "R"])
check("playbook: 91 expected tools in the readiness list (current contract)",
      len(C.EXPECTED_TOOLS) == 91 and
      "build_context_graph" in C.EXPECTED_TOOLS and
      "verify_domain" in C.EXPECTED_TOOLS and
      "validate_finding" in C.EXPECTED_TOOLS and
      "dry_run" in C.EXPECTED_TOOLS and
      "revalidate_finding" in C.EXPECTED_TOOLS and
      "usage_dashboard" in C.EXPECTED_TOOLS)
rdy = C.check_run_readiness(TMP, TARGET)
check("readiness: ready when all inputs satisfied",
      rdy["ready"] is True and rdy["missing"] == [],
      json.dumps(rdy))
rdy2 = C.check_run_readiness(TMP, "http://10.9.9.9/")
check("readiness: unknown target fails scope + auth",
      rdy2["ready"] is False and "scope_authorization" in rdy2["missing"]
      and "auth_status_known" in rdy2["missing"],
      json.dumps(rdy2["missing"]))
rdy3 = C.check_run_readiness(TMP, TARGET, playbook_name="no-such-playbook")
check("readiness: unknown playbook fails",
      rdy3["ready"] is False and "playbook" in rdy3["missing"])
rdy4 = C.check_run_readiness(TMP, TARGET, playbook_version="9.9")
check("readiness: wrong playbook version fails",
      rdy4["ready"] is False and "playbook" in rdy4["missing"])
rdy5 = C.check_run_readiness(TMP, "")
check("readiness: empty target fails",
      rdy5["ready"] is False and "target" in rdy5["missing"])

# ===================================================================
# 7. Immutable session record (module level)
# ===================================================================
sess = C.create_session(TMP, TARGET, "verdict-standard", "1.0",
                        {"ready": True, "missing": []})
check("session: created with run-started event + current pointer",
      sess["status"] == "active" and len(sess["events"]) == 1 and
      C.current_session(TMP)["session_id"] == sess["session_id"])
sid = sess["session_id"]
ok_e, _ = C.append_session_event(TMP, sid, "reasoning",
                                 "console: starting recon", actor="console",
                                 stage="A", tool="redamon_recon")
check("session: console event appends", ok_e)
v = C.verify_session_record(TMP, sid)
check("session: hash chain verifies (2 events)",
      v["valid"] is True and v["events"] == 2, json.dumps(v))
# Tamper with event 1 in the file: verification must break.
_sp = C._session_file(TMP, sid)
_d = json.loads(_sp.read_text())
_d["events"][0]["summary"] = "TAMPERED"
_sp.write_text(json.dumps(_d, indent=2))
v = C.verify_session_record(TMP, sid)
check("session: tampered event breaks verification",
      v["valid"] is False and "seq 1" in v["reason"], json.dumps(v))
# Tampering is permanent: sealing does not repair the chain (the
# record was edited; the break at seq 1 stays broken -- that is the
# point of immutability).
ok_s, _ = C.seal_session(TMP, sid, "test done")
check("session: seals", ok_s and
      C.load_session(TMP, sid)["status"] == "sealed" and
      C.current_session(TMP) is None)
v = C.verify_session_record(TMP, sid)
check("session: tampering is permanent -- sealing does not repair it",
      v["valid"] is False and "seq 1" in v["reason"], json.dumps(v))
ok_e, reason = C.append_session_event(TMP, sid, "reasoning", "too late")
check("session: append after seal is refused",
      ok_e is False and "sealed" in reason, reason)
ok_e, reason = C.append_session_event(TMP, "no-such-session", "reasoning",
                                      "x")
check("session: append to a missing session is refused",
      ok_e is False)

# ===================================================================
# 8. New MCP tools (server level, fixture PIPELINE_DIR)
# ===================================================================
r = S.build_context_graph(TARGET, approved=False)
check("tool build_context_graph: proposal first, runs nothing",
      r["status"] == "proposal_only")
r = S.build_context_graph(TARGET, approved=True)
check("tool build_context_graph: approved builds + saves",
      r["status"] == "ok" and r["summary"]["endpoints_live"] == 3,
      json.dumps(r)[:400])
r = S.build_context_graph("http://10.9.9.9/", approved=True)
check("tool build_context_graph: out-of-scope target refused",
      r["status"] == "refused")
r = S.generate_threat_model(TARGET, approved=False)
check("tool generate_threat_model: proposal first",
      r["status"] == "proposal_only")
r = S.generate_threat_model(TARGET, approved=True)
check("tool generate_threat_model: no docs -> not-established, 0 threats",
      r["status"] == "ok" and
      r["threat_model"]["status"] == "not-established" and
      r["threat_model"]["threats"] == 0,
      json.dumps(r["threat_model"]))
r = S.generate_threat_model(
    TARGET, docs=json.dumps({"components": [
        {"name": "web-app", "kind": "api"}]}), approved=True)
check("tool generate_threat_model: docs -> draft hypotheses",
      r["status"] == "ok" and
      r["threat_model"]["status"] == "draft" and
      r["threat_model"]["threats"] > 0)
r = S.generate_threat_model(TARGET, docs="{bad json", approved=True)
check("tool generate_threat_model: malformed docs refused",
      r["status"] == "refused")
r = S.classify_scope_domain(TARGET, "new.example.com", "accessible",
                            approved=False)
check("tool classify_scope_domain: proposal first",
      r["status"] == "proposal_only")
r = S.classify_scope_domain(TARGET, "new.example.com", "accessible",
                            approved=True)
check("tool classify_scope_domain: approved records it",
      r["status"] == "ok" and
      r["scope_classification"]["domains"]["new.example.com"]
      ["classification"] == "accessible",
      json.dumps(r)[:400])
r = S.classify_scope_domain(TARGET, "new.example.com", "banana",
                            approved=True)
check("tool classify_scope_domain: bad value refused",
      r["status"] == "refused")
r = S.get_scope_classification(TARGET)
check("tool get_scope_classification: returns domains + suggested",
      r["status"] == "ok" and
      r["classification"]["127.0.0.1"]["classification"] == "target" and
      r["suggested_domains"] == ["sso.example.com"],
      json.dumps(r)[:400])
r = S.generate_plan(TARGET, approved=False)
check("tool generate_plan: proposal first", r["status"] == "proposal_only")
r = S.generate_plan(TARGET, approved=True)
check("tool generate_plan: approved, 33 managed + guided",
      r["status"] == "ok" and len(r["plan"]["managed_tasks"]) == 33 and
      len(r["plan"]["guided_tasks"]) > 0,
      json.dumps(r["plan"])[:400])
r = S.update_plan_task(TARGET, "managed-xss", "in-progress")
check("tool update_plan_task: console bookkeeping, no approval needed",
      r["status"] == "ok" and r["task"]["status"] == "in-progress")
r = S.add_guided_task(TARGET, "t", "custom",
                      refs=json.dumps({"endpoints": ["http://x/"]}))
check("tool add_guided_task: invented endpoint refused",
      r["status"] == "refused")
r = S.verify_domain(TARGET, "http://cdn.example.com/a.js", "attack")
check("tool verify_domain: attack on Accessible refused with code",
      r["status"] == "ok" and r["allowed"] is False and
      r["code"] == "domain-accessible-attack-refused",
      json.dumps(r))
r = S.verify_domain(TARGET, "http://cdn.example.com/a.js", "navigation")
check("tool verify_domain: navigation on Accessible allowed",
      r["status"] == "ok" and r["allowed"] is True)
r = S.verify_domain(TARGET, "http://127.0.0.1:8767/api/users", "attack")
check("tool verify_domain: attack on Target allowed",
      r["status"] == "ok" and r["allowed"] is True)
r = S.verify_domain(TARGET, "http://127.0.0.1:8767/x", "explode")
check("tool verify_domain: bad purpose refused",
      r["status"] == "ok" and r["allowed"] is False)

# ===================================================================
# 9. start_run + session record (server level)
# ===================================================================
r = S.start_run(TARGET, approved=False)
check("tool start_run: proposal first, includes preflight",
      r["status"] == "proposal_only" and "target: pass" in r["note"],
      r["note"][:300])
r = S.start_run("http://10.9.9.9/", approved=True)
check("tool start_run: out-of-scope target refused",
      r["status"] == "refused")
# Remove the auth verification so the preflight must fail.
(TMP / "runs" / "auth-verification.json").unlink()
r = S.start_run(TARGET, approved=True)
check("tool start_run: approved but preflight fails -> refused, names it",
      r["status"] == "refused" and
      "auth_status_known" in r["missing"],
      json.dumps(r)[:300])
(TMP / "runs" / "auth-verification.json").write_text(json.dumps({
    "127_0_0_1": {"domains_accessible": ["cdn.example.com",
                                         "sso.example.com"],
                  # a real auth_verify record always carries basic state
                  "states": {"basic": "Not required"},
                  "verified_at": {"basic": 1.0}}}))
r = S.start_run(TARGET, approved=True)
check("tool start_run: approved + ready -> session created",
      r["status"] == "ok" and r["playbook"] == "verdict-standard" and
      r["playbook_version"] == "1.0" and r["session_id"],
      json.dumps(r)[:300])
sid2 = r["session_id"]
r = S.get_session_record()
check("tool get_session_record: current session verifies",
      r["status"] == "ok" and
      r["verification"]["valid"] is True and
      r["session"]["session_id"] == sid2,
      json.dumps(r["verification"]))
r = S.record_session_event(sid2, "reasoning",
                           "console: plan looks good, starting managed tasks",
                           stage="C")
check("tool record_session_event: console reasoning recorded",
      r["status"] == "ok")
r = S.record_session_event(sid2, "telepathy", "x")
check("tool record_session_event: bad event type refused",
      r["status"] == "refused")
r = S.get_session_record("no-such-session")
check("tool get_session_record: missing session refused",
      r["status"] == "refused")
# A tool call + a stage transition mirror into the session record.
n_before = len(S.get_session_record()["session"]["events"])
S.build_context_graph(TARGET, approved=True)
S.set_stage_status("C", "done", how="test mark")
n_after = len(S.get_session_record()["session"]["events"])
check("session: tool calls + stage transitions mirror into the record",
      n_after > n_before, "%d -> %d" % (n_before, n_after))
check("session: record still verifies after mirroring",
      S.get_session_record()["verification"]["valid"] is True)
st = S.verdict_status()
check("verdict_status: carries session + context sections",
      st["status"] == "ok" and
      st["session"]["session_id"] == sid2 and
      st["context"]["context_graph"]["exists"] is True and
      st["context"]["threat_model"]["exists"] is True and
      st["context"]["scope_classification"]["exists"] is True and
      st["context"]["plan"]["exists"] is True,
      json.dumps({k: st.get(k) for k in ("session", "context")})[:500])

# ===================================================================
# 10. Verified-domain enforcement in the attack tools (LIVE)
# ===================================================================
# End the fixture run: the proposal checks below must not inherit an
# active session (an active run auto-approves execution).
try:
    C.seal_current_session(TMP, "phase3 enforcement section")
except Exception:
    pass
# hexstrike_tool: classify the target host out-of-scope, then the
# approved call must refuse BEFORE any HexStrike server interaction
# (no server call, no budget check -- the refusal is the proof).
C.classify_domain(TMP, TARGET, "127.0.0.1", "out-of-scope")
r = S.hexstrike_tool("nuclei", TARGET, approved=True)
check("enforce hexstrike_tool: out-of-scope target refused, named code",
      r["status"] == "refused" and
      r.get("code") == "domain-out-of-scope",
      json.dumps(r)[:300])
r = S.hexstrike_tool("nuclei", TARGET, approved=False)
check("enforce hexstrike_tool: proposal is never blocked by the domain "
      "check (proposals are not executions)",
      r["status"] == "proposal_only")
C.classify_domain(TMP, TARGET, "127.0.0.1", "target")
import console_brain as _CB
_CB_ask = _CB.ask
_CB.ask = lambda *a, **k: {"status": "unavailable", "text": "", "reason": "stubbed in test"}
r = S.pentagi_sweep(TARGET, approved=False)
check("enforce pentagi_sweep: classified target passes the domain check "
      "(PentAGI proposal shown; nothing executed)",
      r["status"] == "proposal_only",
      json.dumps(r)[:300])
C.classify_domain(TMP, TARGET, "127.0.0.1", "out-of-scope")
r = S.pentagi_sweep(TARGET, approved=False)
check("enforce pentagi_sweep: out-of-scope target refused, named code",
      r["status"] == "refused" and
      r.get("code") == "domain-out-of-scope",
      json.dumps(r)[:300])
r = S.deepeye_scan(TARGET, approved=True)
check("enforce deepeye_scan: out-of-scope target refused, named code",
      r["status"] == "refused" and
      r.get("code") == "domain-out-of-scope",
      json.dumps(r)[:300])
C.classify_domain(TMP, TARGET, "127.0.0.1", "target")
# deterministic_probe LIVE against the local server.
SEEN.clear()
r = S.deterministic_probe(TARGET, path="/api/users", method="GET",
                          stage="C", approved=True)
check("enforce probe: GET on Target executes live (200 from local server)",
      r["status"] == "ok" and r["status_code"] == 200 and
      ("GET", "/api/users") in SEEN,
      json.dumps(r)[:300])
# Accessible domain: GET (navigation) executes, POST (attack) refuses
# without sending.
C.classify_domain(TMP, TARGET, "127.0.0.1", "accessible")
SEEN.clear()
r = S.deterministic_probe(TARGET, path="/login", method="GET",
                          stage="C", approved=True)
check("enforce probe: GET on Accessible executes (navigation)",
      r["status"] == "ok" and ("GET", "/login") in SEEN,
      json.dumps(r)[:300])
SEEN.clear()
# Stage C here (not E) so the stage gate passes and the DOMAIN check is
# the one that fires; the gate also refuses before any network I/O, but
# this case proves the domain mechanism itself.
r = S.deterministic_probe(TARGET, path="/login", method="POST",
                          stage="C", approved=True, body='{"u":"a"}')
check("enforce probe: POST on Accessible refused WITHOUT sending",
      r["status"] == "refused" and
      r.get("code") == "domain-accessible-attack-refused" and
      ("POST", "/login") not in SEEN,
      json.dumps(r)[:300])
# Bulk liveness: path-scope the classification to /api only, so the
# /login endpoint is out-of-scope BY CLASSIFICATION (host is still in
# scope.txt, so the scope check passes and the domain check is what
# fires). The whole call must refuse without sending anything.
C.classify_domain(TMP, TARGET, "127.0.0.1", "target", path="/api")
SEEN.clear()
r = S.deterministic_probe(
    TARGET, stage="A", approved=True,
    endpoints=json.dumps([
        {"url": "http://127.0.0.1:8767/login", "method": "GET"}]))
check("enforce probe bulk: classification-refused endpoint refuses the "
      "whole call, nothing sent",
      r["status"] == "refused" and
      r.get("code") == "domain-out-of-scope" and SEEN == [],
      json.dumps(r)[:300])
C.classify_domain(TMP, TARGET, "127.0.0.1", "target")
SEEN.clear()
r = S.deterministic_probe(
    TARGET, stage="A", approved=True,
    endpoints=json.dumps([
        {"url": "http://127.0.0.1:8767/login", "method": "GET"}]))
check("enforce probe bulk: all-Target endpoints execute live",
      r["status"] == "ok" and r["live_count"] == 1 and
      ("GET", "/login") in SEEN,
      json.dumps(r)[:300])

# --- B1 regression (independent verifier, 2026-11-29): the domain
# check must consult the RUN's authorization set (all scope hosts'
# files), never a file keyed by the probe target's own host. A probe
# whose target is a subdomain of the run host (in scope by the
# host-based subdomain rule) used to fail open -- no file for the
# subdomain host -- and attempt the connection.
C.classify_domain(TMP, TARGET, "127.0.0.1", "accessible")
SEEN.clear()
r = S.deterministic_probe("http://sub.127.0.0.1:8767", path="/submit",
                          method="POST", stage="C", approved=True,
                          body='{"u":"a"}')
check("B1: single POST probe to a subdomain of an Accessible host is "
      "refused with the NAMED code, nothing sent",
      r["status"] == "refused" and
      r.get("code") == "domain-accessible-attack-refused" and
      SEEN == [],
      json.dumps(r)[:300])
# --- B1, two-host scope: a host that is in scope.txt but unlisted in
# the run's classification is out-of-scope (refused), not fail-open.
C.classify_domain(TMP, TARGET, "127.0.0.1", "target")
(TMP / "scope.txt").write_text(
    "# test\n%s\nhttp://127.0.0.2:8767/\n" % TARGET)
# The stage state belongs to the run target: with several scope
# entries _stage_state_target() is "" (load_stage_state yields
# all-pending on a target mismatch, by design -- a scope replace
# starts a new run). Mirror the real multi-host state here, and
# restore it below.
_ss = json.loads((TMP / "stages_state.json").read_text())
_ss["target"] = ""
(TMP / "stages_state.json").write_text(json.dumps(_ss))
SEEN.clear()
r = S.deterministic_probe("http://127.0.0.2:8767/", path="/",
                          method="GET", stage="C", approved=True)
check("B1: probe to a second scope host unlisted in the run "
      "classification is refused domain-out-of-scope, nothing sent",
      r["status"] == "refused" and
      r.get("code") == "domain-out-of-scope" and SEEN == [],
      json.dumps(r)[:300])
(TMP / "scope.txt").write_text("# test\n%s\n" % TARGET)
_ss["target"] = TARGET
(TMP / "stages_state.json").write_text(json.dumps(_ss))
# --- B2 regression (independent verifier, 2026-11-29): the bulk
# per-endpoint domain check hardcoded purpose "navigation", so a POST
# endpoint to an Accessible host was EXECUTED. The purpose must follow
# the endpoint's recorded method.
C.classify_domain(TMP, TARGET, "127.0.0.1", "accessible")
SEEN.clear()
r = S.deterministic_probe(
    TARGET, stage="A", approved=True,
    endpoints=json.dumps([
        {"url": "http://127.0.0.1:8767/submit", "method": "POST"}]))
check("B2: bulk POST endpoint to an Accessible host is refused with "
      "the NAMED code, nothing sent",
      r["status"] == "refused" and
      r.get("code") == "domain-accessible-attack-refused" and
      SEEN == [],
      json.dumps(r)[:300])
C.classify_domain(TMP, TARGET, "127.0.0.1", "target")
SEEN.clear()
r = S.deterministic_probe(
    TARGET, stage="A", approved=True,
    endpoints=json.dumps([
        {"url": "http://127.0.0.1:8767/submit", "method": "POST"}]))
check("B2: bulk POST endpoint to a Target host still executes live",
      r["status"] == "ok" and r["live_count"] == 1 and
      ("POST", "/submit") in SEEN,
      json.dumps(r)[:300])

# ===================================================================
# 11. Scope replace seals the session (server level, LAST)
# ===================================================================
r = S.add_scope_target("http://127.0.0.2:8767/other", approved=True)
check("scope replace: approved replace works",
      r["status"] == "ok")
sess2 = C.load_session(TMP, sid2)
check("scope replace: the old session is sealed",
      sess2 is not None and sess2["status"] == "sealed" and
      C.current_session(TMP) is None,
      json.dumps(sess2 or {})[:200])
check("scope replace: sealed record still verifies",
      C.verify_session_record(TMP, sid2)["valid"] is True)

# ===================================================================
# 12. Fixture state: F7 archive moved the outgoing target's findings
# ===================================================================
# _archive_target_data (F7) moves findings for the outgoing target
# (127.0.0.1) out of findings.json into runs/archive/. Only the
# finding for the unrelated host (10.0.0.9) stays in the live file.
_f = json.loads((TMP / "findings.json").read_text())
_arch_dirs = list((TMP / "runs" / "archive").glob("*/findings.json")) if (
    TMP / "runs" / "archive").exists() else []
_arch_rows = []
for _ad in _arch_dirs:
    try:
        _arch_rows += json.loads(_ad.read_text()).get("findings", [])
    except Exception:
        pass
check("fixture: archive holds the outgoing target's findings (F7)",
      len(_arch_rows) == 2 and
      all("127.0.0.1" in str(r.get("target", "")) for r in _arch_rows))
check("fixture: live findings.json has only the other-host finding",
      len(_f["findings"]) == 1 and
      "10.0.0.9" in str(_f["findings"][0].get("target", "")))
check("fixture: scope.txt now holds only the new target",
      S.load_scope() == ["http://127.0.0.2:8767/other"])

_srv.shutdown()
print("\n%d passed, %d failed" % (passed, failed))
if __name__ == "__main__":
    sys.exit(1 if failed else 0)
