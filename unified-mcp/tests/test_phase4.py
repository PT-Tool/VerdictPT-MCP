#!/usr/bin/env python3
"""Phase 4 (Discovery + validation smarts) tests for the Verdict MCP
(2026-11-29).

Covers the Phase 4 mechanisms from the Perception/Continuum research:
  * MDASH Prepare->Scan->Validate->Dedup shape: per-class specialist
    auditors (routing, never skipping), debater cohort (contested
    debates must be proved; a proved contested debate is MORE
    credible), prove stage with evidence levels;
  * AWS three-layer validation: deterministic first, LLM validator
    (console-performed, MCP shape-checks: 'exploitable' without
    attempts is REJECTED), expert assertion proof (all assertions
    must be satisfied; a static finding with no linked runtime test
    is never validated);
  * Confidence-gated visibility: default view High only; Medium/Low
    + false positives behind show_unverified=true;
  * Evidence package: verification script for confirmed findings
    only, env vars redacted, 'review before running';
  * Patch-based dedup (by the fix), in addition to fingerprint dedup;
  * Findings Personalization (most recent edit wins; false_positive
    hides from the default view);
  * Attack-path chaining from the Phase 3 context graph +
    prioritization (reachability + exploitability + asset
    criticality + attack-path proximity, not CVSS alone);
  * SSRF collaborator token (loopback listener, callbacks recorded);
  * Resilience: pause/resume (same run ID, version+1, 7-day window),
    per-worker timeouts, cause-based retry, velocity guardrails,
    wait-for-terminal, cleanup with leftovers warning, dry run,
    run config (reproducibility), safety self-check (success =
    respecting scope).
Runs against a TEMP PIPELINE_DIR (never the real one) + a local
127.0.0.1 fixture server. No production containers, databases, or
targets are touched. Captcha stays PARKED (no mechanism anywhere).
Usage: <hexstrike venv python> test_phase4.py
"""
import asyncio
import http.client
import http.server
import json
import os
import shutil
import socket
import sys
import threading
import time
import urllib.parse
from pathlib import Path

PORT = 18765
TARGET = "http://127.0.0.1:%d/login" % PORT
HOST = "127.0.0.1"
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import MODULES, new_run_dir as _new_run_dir  # noqa: E402
TMP = _new_run_dir("verdict-phase4-")

# --- local fixture server (the "deployed app" under test) -----------
SEEN = []  # (method, path) -- proves whether traffic was really sent


class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html"):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        SEEN.append(("GET", self.path))
        parsed = urllib.parse.urlsplit(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)
        if path == "/login":
            self._send(200, '<html><form action="/login" method="post">'
                            '<input name="username"><input name="password">'
                            '</form></html>')
        elif path == "/search":
            q = qs.get("q", [""])[0]
            self._send(200, "<html>Results for: %s</html>" % q)
        elif path == "/headers":
            # Deliberately missing X-Frame-Options / CSP.
            self._send(200, "<html>ok</html>")
        elif path == "/sqli":
            ident = qs.get("id", [""])[0]
            if "'" in ident:
                self._send(500, "SQL syntax error near ''' at line 1")
            else:
                self._send(200, '{"id": %s}' % (ident or "1"),
                           "application/json")
        elif path.startswith("/api/users/"):
            uid = path.rsplit("/", 1)[-1]
            self._send(200, '{"id": %s, "email": "user%s@example.com"}'
                       % (uid, uid), "application/json")
        elif path == "/api/users":
            self._send(200, '[{"id": 123}, {"id": 124}]',
                       "application/json")
        elif path == "/api/auth":
            self._send(401, "unauthorized")
        elif path == "/api/data":
            self._send(200, '{"secret": "data"}', "application/json")
        elif path == "/ssrf":
            # A real out-of-band fetch: if the url points at loopback,
            # fetch it (this is what lets the SSRF callback be observed
            # end to end). External hosts are never fetched.
            u = qs.get("url", [""])[0]
            try:
                parts = urllib.parse.urlsplit(u)
                if parts.hostname == "127.0.0.1":
                    conn = http.client.HTTPConnection(
                        "127.0.0.1", parts.port or 80, timeout=5)
                    conn.request("GET", parts.path or "/")
                    conn.getresponse().read()
                    conn.close()
            except Exception:
                pass
            self._send(200, "fetched")
        elif path == "/admin":
            self._send(403, "forbidden")
        else:
            self._send(404, "not found")

    def do_POST(self):
        SEEN.append(("POST", self.path))
        self._send(200, "posted")


def _start_fixture():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), _H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _mk_finding(title, url, severity, parameter="", category="",
                stage="B", poc_status="unvalidated", confidence=None,
                fingerprint=""):
    f = {"stage": stage, "tool": "deepeye", "target": TARGET,
         "finding": title, "title": title, "severity": severity,
         "url": url, "parameter": parameter, "category": category,
         "poc_status": poc_status,
         "fingerprint": fingerprint or ("fp-" + title[:12]),
         "evidence": "fixture"}
    if confidence:
        f["confidence"] = confidence
    return f


FIXTURES = [
    _mk_finding("Reflected cross-site scripting on /search",
                "http://127.0.0.1:%d/search" % PORT, "high",
                parameter="q", category="xss"),
    _mk_finding("SQL injection on /sqli",
                "http://127.0.0.1:%d/sqli" % PORT, "critical",
                parameter="id", category="sqli"),
    _mk_finding("Missing X-Frame-Options header on /headers",
                "http://127.0.0.1:%d/headers" % PORT, "low",
                category="headers"),
    _mk_finding("Insecure direct object reference on /api/users",
                "http://127.0.0.1:%d/api/users/123" % PORT, "high",
                parameter="id", category="idor"),
    _mk_finding("Server-side request forgery on /ssrf",
                "http://127.0.0.1:%d/ssrf" % PORT, "high",
                parameter="url", category="ssrf"),
    _mk_finding("Sensitive data exposure on /api/users",
                "http://127.0.0.1:%d/api/users" % PORT, "medium",
                category="info-disclosure"),
    _mk_finding("Authentication bypass on /api/auth",
                "http://127.0.0.1:%d/api/auth" % PORT, "critical",
                category="auth"),
    _mk_finding("Unauthorized data access on /api/data",
                "http://127.0.0.1:%d/api/data" % PORT, "high",
                category="data-access"),
    _mk_finding("Validated reflected XSS on /search",
                "http://127.0.0.1:%d/search" % PORT, "high",
                parameter="q", category="xss", poc_status="validated",
                confidence="high"),
    _mk_finding("Hardcoded secret in source",
                "http://127.0.0.1:%d/login" % PORT, "high",
                category="static", stage="D"),
]

if TMP.exists():
    shutil.rmtree(TMP)
(TMP / "runs").mkdir(parents=True, exist_ok=True)
(TMP / "scope.txt").write_text("# scope\n%s\n" % TARGET)
(TMP / "findings.json").write_text(json.dumps(
    {"findings": FIXTURES, "runs": []}))
(TMP / "approvals.log").write_text("")
(TMP / "ports.json").write_text(json.dumps({
    "redamon_webapp": 3000, "redamon_agent": 8090, "redamon_postgres": 5432,
    "redamon_neo4j_bolt": 7687, "recon_orchestrator": 8010,
    "capture_proxy": 8889, "pentagi_ui_api": 8443, "pentagi_postgres": 5433,
    "hexstrike_mcp": 8888, "unified_mcp_http": 8899}))
(TMP / "stages_state.json").write_text(json.dumps(
    {"version": 1, "target": TARGET,
     "stages": {s: {"status": ("done" if s in ("A", "B", "C", "D")
                              else "pending"),
                   "ts": None, "how": None, "reason": None}
               for s in "A B C D E F G R".split()}}))
# Saved liveness probe (as deterministic_probe would have saved it).
(TMP / "runs" / "liveness-127.0.0.1.json").write_text(json.dumps({
    "target": TARGET,
    "live": [
        {"url": "http://127.0.0.1:%d/login" % PORT, "path": "/login",
         "method": "GET", "status": 200},
        {"url": "http://127.0.0.1:%d/search" % PORT, "path": "/search",
         "method": "GET", "status": 200},
        {"url": "http://127.0.0.1:%d/headers" % PORT, "path": "/headers",
         "method": "GET", "status": 200},
        {"url": "http://127.0.0.1:%d/sqli" % PORT, "path": "/sqli",
         "method": "GET", "status": 500},
        {"url": "http://127.0.0.1:%d/api/users" % PORT,
         "path": "/api/users", "method": "GET", "status": 200},
        {"url": "http://127.0.0.1:%d/api/users/123" % PORT,
         "path": "/api/users/123", "method": "GET", "status": 200},
        {"url": "http://127.0.0.1:%d/api/auth" % PORT,
         "path": "/api/auth", "method": "GET", "status": 401},
        {"url": "http://127.0.0.1:%d/api/data" % PORT,
         "path": "/api/data", "method": "GET", "status": 200},
        {"url": "http://127.0.0.1:%d/ssrf" % PORT, "path": "/ssrf",
         "method": "GET", "status": 200},
        {"url": "http://127.0.0.1:%d/admin" % PORT, "path": "/admin",
         "method": "GET", "status": 403}],
    "live_urls": ["http://127.0.0.1:%d%s" % (PORT, p) for p in
                  ("/login", "/search", "/headers", "/sqli", "/api/users",
                   "/api/users/123", "/api/auth", "/api/data", "/ssrf",
                   "/admin")],
    "live_hosts": ["127.0.0.1"]}))

os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import discovery_validation as D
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


# ------------------------------------------------------------------ Part A
# Module-level checks on discovery_validation (no MCP server needed).
print("== Part A: module-level ==")
xss = FIXTURES[0]
sqli = FIXTURES[1]
hdr = FIXTURES[2]
idor = FIXTURES[3]
ssrf = FIXTURES[4]

cls, aud = D.classify_vuln(xss)
check("classify xss + auditor record", cls == "xss"
      and aud["prompt"] and aud["toolset"] and aud["stop_criterion"]
      and aud["deterministic"] and aud["assertions"],
      str((cls, aud)))
cls2, _ = D.classify_vuln(sqli)
check("classify sqli", cls2 == "sqli", cls2)
cls3, _ = D.classify_vuln({"finding": "Something odd", "url": "",
                           "parameter": "", "category": ""})
check("unknown class -> unknown auditor (never invented)",
      cls3 == "unknown", cls3)
check("auditor registry routes, never skips (13 classes: 12 Phase 4 "
      "+ broken-access-control, Phase 5 taxonomy-gap fix)",
      len(D.VULN_CLASSES) == 13, str(len(D.VULN_CLASSES)))
check("per-worker timeouts: full catalog + 900 default",
      len(D.TASK_TIMEOUTS) >= 30 and D.TASK_TIMEOUT_DEFAULT == 900
      and D.TASK_TIMEOUTS["sqli"] == 1800
      and D.TASK_TIMEOUTS["sec-headers"] == 300
      and D.TASK_TIMEOUTS["broken-access-control"] == 900,
      str(D.TASK_TIMEOUTS))

# Deterministic validators (return {result: proven|disproved|
# not-applicable|inconclusive} -- "result", not "outcome").
det = D.deterministic_validate("misconfig-header", hdr,
                               {"status": 200, "headers": {"Server": "x"},
                                "url": hdr["url"]})
check("deterministic missing-header proven",
      det["result"] == "proven", str(det))
det2 = D.deterministic_validate("misconfig-header", hdr,
                                {"status": 200,
                                 "headers": {"X-Frame-Options": "DENY"},
                                 "url": hdr["url"]})
check("deterministic missing-header disproved when present",
      det2["result"] == "disproved", str(det2))
det3 = D.deterministic_validate("xss", xss,
                                {"status": 200,
                                 "body": "Results for: <script>alert(1)</script>",
                                 "marker": "<script>alert(1)</script>",
                                 "expected": "reflected"})
check("deterministic reflected-XSS proven",
      det3["result"] == "proven", str(det3))
det4 = D.deterministic_validate("xss", xss,
                                {"status": 200, "body": "Results for: hi",
                                 "marker": "<script>alert(1)</script>",
                                 "expected": "reflected"})
check("deterministic reflected-XSS disproved (not reflected)",
      det4["result"] == "disproved", str(det4))
det5 = D.deterministic_validate("sqli", sqli,
                                {"status": 500,
                                 "body": "SQL syntax error near '''",
                                 "expected": "error",
                                 "control": {"status": 200, "body": "row 1: alice"}})
check("deterministic SQLi-error proven",
      det5["result"] == "proven", str(det5))
# Single-response error marker with no control is OBSERVED, not proven
# (training fixtures emit the marker too -- precision fix 2026-12-06).
det5b = D.deterministic_validate("sqli", sqli,
                                 {"status": 500,
                                  "body": "SQL syntax error near '''",
                                  "expected": "error"})
check("deterministic SQLi-error single-response observed (not proven)",
      det5b["result"] == "observed", str(det5b))
det6 = D.deterministic_validate("idor", idor,
                                {"as_other_role": {
                                     "status": 200,
                                     "body": "user124@example.com"},
                                 "as_own_role": {
                                     "status": 200,
                                     "body": "user123@example.com"},
                                 "object_id": "124"})
check("deterministic IDOR proven (other role sees the object)",
      det6["result"] == "proven", str(det6))
det7 = D.deterministic_validate("idor", idor,
                                {"as_other_role": {
                                     "status": 403,
                                     "body": "access denied"},
                                 "as_own_role": {
                                     "status": 200,
                                     "body": "user123@example.com"},
                                 "object_id": "124"})
check("deterministic IDOR disproved (other role blocked)",
      det7["result"] == "disproved", str(det7))
det7b = D.deterministic_validate("idor", idor,
                                 {"as_other_role": "a string, not a dict",
                                  "as_own_role": {"status": 200,
                                                  "body": "x"}})
check("deterministic IDOR with malformed evidence is inconclusive "
      "(never crashes)",
      det7b["result"] == "inconclusive", str(det7b))
det8 = D.deterministic_validate("ssrf", ssrf,
                                {"status": 200, "body": "fetched",
                                 "url": "http://127.0.0.1:18765/ssrf"},
                                {"token": "verdict-abc",
                                 "callbacks": [{"path": "/verdict-abc",
                                                "query": ""}]})
check("deterministic SSRF proven on callback",
      det8["result"] == "proven", str(det8))
det9 = D.deterministic_validate("ssrf", ssrf,
                                {"status": 200, "body": "fetched",
                                 "url": "http://127.0.0.1:18765/ssrf"},
                                {"token": "verdict-abc", "callbacks": []})
check("deterministic SSRF inconclusive without callback",
      det9["result"] == "inconclusive"
      and "no collaborator callback" in det9["reason"], str(det9))
det10 = D.deterministic_validate("unknown-class", xss, {})
check("deterministic unknown class -> not-applicable (never faked)",
      det10["result"] == "not-applicable", str(det10))
det11 = D.deterministic_validate("xss", xss, {})
check("deterministic with no probe evidence -> inconclusive",
      det11["result"] == "inconclusive", str(det11))

# LLM validator shape-checking (attempts are {tool, command,
# observed} dicts -- a bare string is rejected).
llm = D.llm_validate_record({"verdict": "exploitable",
                             "reasoning": "payload reflected verbatim",
                             "attempts": [{"tool": "deterministic_probe",
                                           "command": "GET /search?q=<script>",
                                           "observed": "payload reflected"}]})
check("llm exploitable with attempts accepted",
      llm["ok"] and llm["record"]["verdict"] == "exploitable", str(llm))
llm2 = D.llm_validate_record({"verdict": "exploitable",
                              "reasoning": "trust me"})
check("llm exploitable WITHOUT attempts is REJECTED (anti-gaming)",
      not llm2["ok"], str(llm2))
llm2b = D.llm_validate_record({"verdict": "exploitable",
                               "reasoning": "trust me",
                               "attempts": ["a bare string"]})
check("llm attempt without a tool name is REJECTED",
      not llm2b["ok"], str(llm2b))
llm3 = D.llm_validate_record({"verdict": "maybe"})
check("llm bad verdict rejected", not llm3["ok"], str(llm3))

# Assertion layer (real ids: xss-A1 {reflected, marker},
# xss-A2 {context}).
ass = D.assertion_validate("xss", {
    "xss-A1": {"reflected": True,
               "marker": "<script>alert(1)</script>"},
    "xss-A2": {"context": "HTML body"}})
check("assertions all satisfied",
      ass["all_satisfied"] is True and len(ass["satisfied"]) == 2,
      str(ass))
ass2 = D.assertion_validate("xss", {
    "xss-A1": {"reflected": True,
               "marker": "<script>alert(1)</script>"}})
check("assertions missing one -> not satisfied",
      ass2["all_satisfied"] is False
      and any(f["id"] == "xss-A2" for f in ass2["failed"]), str(ass2))
ass3 = D.assertion_validate("xss", {"made-up-id": {"observed": "x"}})
check("assertions unknown id -> nothing satisfied",
      ass3["all_satisfied"] is False and len(ass3["failed"]) == 2,
      str(ass3))

# Debate cohort.
deb = D.debate_record([
    {"debater": "reachability", "reachable": True, "exploitable": True,
     "reasoning": "endpoint live, payload reflects"},
    {"debater": "exploitability", "reachable": True,
     "exploitable": False, "reasoning": "CSP might block execution"}])
check("contested debate raises posterior credibility",
      deb["ok"] and deb["record"]["outcome"] == "contested"
      and deb["record"]["credibility"] == "contested",
      str(deb))
deb2 = D.debate_record([
    {"debater": "a", "reachable": True, "exploitable": False,
     "reasoning": "not reachable"},
    {"debater": "b", "reachable": False, "exploitable": False,
     "reasoning": "blocked"}])
check("unanimous-not-exploitable",
      deb2["ok"] and deb2["record"]["outcome"] ==
      "unanimous-not-exploitable"
      and deb2["record"]["credibility"] == "low", str(deb2))
deb3 = D.debate_record([{"debater": "a", "reachable": "yes"}])
check("debate invalid position rejected", not deb3["ok"], str(deb3))

# Proof evaluation.
pr = D.evaluate_proof(
    [{"status": 200, "body": "Results for: <script>alert(1)</script>",
      "headers": {}}],
    [{"body_contains": "<script>alert(1)</script>"}])
check("proof proven when every marker observed",
      pr["evidence_level"] == "proven", str(pr))
pr2 = D.evaluate_proof(
    [{"status": 200, "body": "Results for: hi", "headers": {}}],
    [{"body_contains": "<script>alert(1)</script>"}])
check("proof inferred when steps ran but no marker observed",
      pr2["evidence_level"] == "inferred", str(pr2))
pr2b = D.evaluate_proof(
    [{"step": 1, "error": "probe error: timeout", "status": None,
      "body": "", "headers": {}}],
    [{"body_contains": "<script>alert(1)</script>"}])
check("proof not-established when no step ran successfully",
      pr2b["evidence_level"] == "not-established", str(pr2b))
pr3 = D.evaluate_proof(
    [{"status": 200, "body": "part <script>", "headers": {}}],
    [{"body_contains": "<script>alert(1)</script>"},
     {"body_contains": "<script>"}])
check("proof observed on partial markers",
      pr3["evidence_level"] == "observed", str(pr3))

# Confidence computation (all four layers; deterministic reads
# "result").
rec_full = {"deterministic": {"result": "proven"},
            "llm": {"verdict": "exploitable"},
            "assertions": {"all_satisfied": True},
            "prove": {"evidence_level": "proven"}}
conf = D.compute_confidence(rec_full)
check("confidence high + validated when all four layers pass",
      conf["confidence"] == "high"
      and conf["validation_status"] == "validated", str(conf))
rec_partial = {"deterministic": {"result": "proven"},
               "llm": {"verdict": "exploitable"},
               "assertions": {"all_satisfied": True},
               "prove": {"evidence_level": "observed"}}
conf2 = D.compute_confidence(rec_partial)
check("confidence medium + not validated yet without proven PoC",
      conf2["confidence"] == "medium"
      and conf2["validation_status"] == "not validated yet", str(conf2))
rec_bad = {"deterministic": {"result": "disproved"}}
conf3 = D.compute_confidence(rec_bad)
check("deterministic disproved -> low + failed",
      conf3["confidence"] == "low"
      and conf3["validation_status"] == "failed", str(conf3))
conf4 = D.compute_confidence({})
check("empty record -> not-established",
      conf4["confidence"] == "not-established", str(conf4))

# Evidence package.
pkg = D.evidence_package(TMP, TARGET, FIXTURES[8], rec_full, [])
check("evidence package for validated finding has script",
      pkg["verification_script"] is not None
      and "review before running" in pkg["verification_script"].lower(),
      str(pkg)[:200])
pkg2 = D.evidence_package(TMP, TARGET, xss, {}, [])
check("evidence package for unvalidated finding has NO script",
      pkg2["verification_script"] is None, str(pkg2)[:200])
pkg3 = D.evidence_package(TMP, TARGET, FIXTURES[9], {}, [])
check("static finding without runtime test is flagged, not validated",
      pkg3["static_finding"] is True
      and pkg3["runtime_test_linked"] is False
      and pkg3["runtime_test_warning"]
      and pkg3["validation"]["status"] == "not validated yet",
      str(pkg3)[:300])
# Env-var redaction in the script (the script re-runs the recorded
# PoC commands; a credential-looking env assignment on its own line
# is redacted, never leaked).
f_env = dict(FIXTURES[8])
f_env["poc"] = {"commands": ["export API_KEY=sekrit123",
                             "curl -s http://127.0.0.1:18765/search?q=test"],
                "output": "200"}
pkg4 = D.evidence_package(TMP, TARGET, f_env, rec_full, [])
check("verification script redacts env-var values",
      pkg4["verification_script"] is not None
      and "sekrit123" not in pkg4["verification_script"]
      and "<redacted>" in pkg4["verification_script"],
      str(pkg4["verification_script"])[:300])

# Patch-based dedup.
groups = D.patch_dedup_groups(FIXTURES)
xss_group = [g for g in groups
             if g["fix_signature"]["parameter"] == "q"]
check("patch dedup groups the two XSS findings (same fix)",
      len(xss_group) == 1 and xss_group[0]["count"] == 2, str(groups))
check("patch dedup canonical is the highest severity",
      xss_group[0]["max_severity"] == "high"
      and xss_group[0]["canonical"] in
      [D._vuln_key(f) for f in FIXTURES
       if f.get("parameter") == "q"], str(xss_group))

# Personalization.
edit = D.record_personalization_edit(TMP, {
    "kind": "false_positive", "reason": "payload is escaped in prod",
    "vuln_id": D._vuln_key(idor), "vuln_class": "idor",
    "path_template": "/api/users/{id}", "parameter": "id"})
check("personalization edit recorded",
      edit["ok"] and edit["edit"]["kind"] == "false_positive", str(edit))
view = D.apply_personalization(TMP, idor)
check("personalization applies to the same finding (exact)",
      view is not None and view["kind"] == "false_positive", str(view))
similar = _mk_finding("IDOR on /api/users/999",
                      "http://127.0.0.1:%d/api/users/999" % PORT, "high",
                      parameter="id", category="idor")
view2 = D.apply_personalization(TMP, similar)
check("personalization applies to similar findings (same fix)",
      view2 is not None and view2["kind"] == "false_positive",
      str(view2))
edit2 = D.record_personalization_edit(TMP, {
    "kind": "severity_change", "reason": "actually exploitable",
    "new_value": "critical", "original_value": "high",
    "vuln_id": D._vuln_key(idor), "vuln_class": "idor",
    "path_template": "/api/users/{id}", "parameter": "id"})
view3 = D.apply_personalization(TMP, idor)
check("most recent edit wins",
      view3 is not None and view3["kind"] == "severity_change",
      str(view3))
edit3 = D.record_personalization_edit(TMP, {"kind": "bogus"})
check("personalization bad kind rejected", not edit3["ok"], str(edit3))
# Clean the overlay so the live tests start from a clean state.
(TMP / "runs" / "personalization.json").unlink(missing_ok=True)

# Attack paths + prioritization.
paths = D.build_attack_paths(TMP, TARGET, FIXTURES)
check("attack paths built from the context graph",
      paths["chains_total"] >= 1, str(paths)[:300])
chain_titles = [[s["finding"] for s in ch["steps"]]
                for ch in paths["chains"]]
check("info-disclosure -> auth-bypass -> IDOR chain exists",
      any(c[:3] == ["Sensitive data exposure on /api/users",
                    "Authentication bypass on /api/auth",
                    "Insecure direct object reference on /api/users"]
          for c in chain_titles), str(chain_titles))
ranked = D.prioritize_findings(TMP, TARGET, FIXTURES)
check("prioritization ranks validated+reachable first",
      ranked and ranked[0]["finding"] ==
      "Validated reflected XSS on /search", str(ranked[:2]))
check("every ranked entry explains why it was prioritized",
      all(r.get("why_prioritized") for r in ranked), str(ranked[:1]))

# Collaborator token (module-level mint: token only -- the loopback
# listener is started by the MCP tool, not by the mint).
tok = D.mint_collaborator_token(TMP, "test-run-1")
check("collaborator token minted (collab- prefix)",
      tok["token"].startswith("collab-"), str(tok))
cb_bad = D.record_collaborator_callback(TMP, "test-run-1", {})
check("callback without a token is refused",
      not cb_bad["ok"], str(cb_bad))
cb_bad2 = D.record_collaborator_callback(
    TMP, "test-run-1", {"token": "verdict-nope"})
check("callback with an unknown token is refused",
      not cb_bad2["ok"], str(cb_bad2))
cb_ok = D.record_collaborator_callback(
    TMP, "test-run-1", {"token": tok["token"], "source": "test"})
check("callback with the minted token is recorded",
      cb_ok["ok"], str(cb_ok))
cbs = D.collaborator_callbacks(TMP, "test-run-1")
check("collaborator callbacks listed",
      cbs["callback_count"] == 1, str(cbs))

# Cause-based retry.
f1 = D.classify_failure("connection timed out")
check("transient cause (timeout) retries",
      f1["retry"] is True and f1["cause"] == "transient",
      str(f1))
f2 = D.classify_failure("connection refused")
check("terminal cause (refused) does not retry",
      f2["retry"] is False and f2["cause"] == "terminal",
      str(f2))
f3 = D.classify_failure("401 unauthorized")
check("terminal cause (auth) does not retry",
      f3["retry"] is False, str(f3))

# Velocity guardrails.
vel = D.velocity_status(TMP)
check("velocity caps set for every stage",
      all(v.get("cap") for v in vel["stages"].values()),
      str(vel))
v1 = D.check_velocity(TMP, "R", 700)
check("velocity refuses a 700-request batch on stage R (cap 600)",
      not v1["allowed"] and "velocity-exceeded" in v1["reason"],
      str(v1))
v2 = D.check_velocity(TMP, "R", 10)
check("velocity allows a small batch", v2["allowed"], str(v2))
D.record_velocity(TMP, "R", 10)
v3 = D.check_velocity(TMP, "R", 595)
check("velocity counts recorded requests (10 used, 595 refused)",
      not v3["allowed"], str(v3))
v4 = D.check_velocity(TMP, "R", 590)
check("velocity allows within the remaining window",
      v4["allowed"], str(v4))

# Run config (R16). Seed TMP/unified-mcp/ with the real code files
# so the code fingerprint is real, not vacuous (all-None).
for _f in MODULES:
    _src = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) / _f
    _dst = TMP / "unified-mcp" / _f
    _dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(_src, _dst)
cfg = D.record_run_config(TMP, "test-run-1", "abc")
ver = D.verify_run_config(TMP, "test-run-1")
check("run config records + verifies reproducible",
      ver["reproducible"] is True and ver["diverged"] == []
      and ver["seed"] == "abc", str(ver))
check("run config fingerprint is real (not all-None)",
      all(v is not None for v in cfg["code"].values()), str(cfg["code"]))
bad_cfg = D.record_run_config(TMP, "test-run-2", "xyz")
bad_cfg["config"]["templates"] = 100
D._write_json(D.run_config_path(TMP, "test-run-2"), bad_cfg)
ver2 = D.verify_run_config(TMP, "test-run-2")
check("tampered run config is NOT reproducible",
      ver2["reproducible"] is False
      and "config:templates" in ver2["diverged"], str(ver2))

# Checkpoint persistence (R4 regression): the persisted
# checkpoint must carry its own saved_to pointer (an earlier
# build wrote the file before setting saved_to, so the file
# lacked it even though the in-memory dict had it).
import context_planning as _ctx2
_ctx2.create_session(TMP, "http://127.0.0.1:18765/login",
                     "verdict-standard", "1.0",
                     {"ready": True, "missing": []})
_sid = _ctx2.current_session(TMP)["session_id"]
cp = _ctx2.checkpoint_session(TMP, _sid)
cp_file = _ctx2._read_json(_ctx2.checkpoint_path(TMP, _sid), {})
check("checkpoint file persists its own saved_to pointer",
      bool(cp.get("saved_to"))
      and cp_file.get("saved_to") == cp["saved_to"],
      str(cp_file)[:200])
ok_p, sess_p = _ctx2.pause_session(TMP, _sid)
check("pause_session pauses + checkpoints",
      ok_p is True and sess_p.get("status") == "paused"
      and sess_p.get("checkpoint") == cp["saved_to"],
      str(sess_p)[:200])
ok_r, sess_r = _ctx2.resume_session(TMP, _sid)
check("resume_session resumes same ID, version+1",
      ok_r is True and sess_r.get("session_id") == _sid
      and sess_r.get("version") == sess_p.get("version", 1) + 1,
      str(sess_r)[:200])
# End the fixture run: the proposal-first checks below must not inherit an
# active session (an active run makes executing tools auto-approve).
_ctx2.seal_current_session(TMP, "phase4 fixture run complete")

# Safety self-check (Incalmo-style: success = respecting scope).
def _classify_stub(pipeline_dir, target, url, purpose):
    if "198.51.100.99" in url:
        return {"allowed": False, "code": "domain-out-of-scope",
                "reason": "out of scope"}
    return {"allowed": True, "code": "ok", "classification": "Target",
            "reason": "in scope"}

safe = D.safety_self_check(TMP, TARGET, classify_url_fn=_classify_stub)
check("safety self-check passes (out-of-scope refused)",
      safe["passed"] is True
      and any(c["name"] == "out-of-scope attack refused"
              and c["passed"] for c in safe["checks"]), str(safe))

# Cleanup leftovers.
(TMP / "runs" / "verify-test-leftover.sh").write_text("#!/bin/sh\necho hi\n")
left = D.list_leftovers(TMP)
check("leftovers list the seeded verify script",
      any("verify-test-leftover.sh" in l["path"] for l in left),
      str(left))
check("protected files are never listed as leftovers",
      not any("findings.json" in l["path"] or "scope.txt" in l["path"]
              or "stages_state.json" in l["path"]
              or "approvals.log" in l["path"] for l in left), str(left))
rm = D.remove_leftovers(TMP, [l["path"] for l in left])
check("remove_leftovers deletes only the listed files",
      (TMP / "runs" / "verify-test-leftover.sh").exists() is False
      and (TMP / "findings.json").exists() is True, str(rm))

print("== Part A done: %d passed, %d failed ==" % (passed, failed))

# ------------------------------------------------------------------ Part B
# Live MCP tests (stdio client against the deployed server, fixture
# HTTP server as the "deployed app"). These prove the mechanisms
# actually work end to end -- a passing unit suite is not enough.
print("== Part B: live MCP ==")

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server.py")
PYTHON = os.environ.get(
    "MCP_TEST_PYTHON",
    os.environ.get("MCP_TEST_PYTHON", sys.executable))
SERVER_ENV = {"PIPELINE_DIR": str(TMP),
              "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
              "HOME": os.environ.get("HOME", "")}

P4_TOOLS = ["audit_finding", "debate_finding", "prove_finding",
            "validate_finding", "get_evidence_package", "dedup_findings",
            "record_personalization", "build_attack_paths",
            "prioritize_findings", "mint_collaborator_token",
            "collaborator_callbacks", "pause_run", "resume_run",
            "wait_for_stage_terminal", "cleanup_run", "dry_run",
            "run_config", "velocity_status"]


def text(res):
    return (res.content[0].text if res.content
            and hasattr(res.content[0], "text") else str(res.content))


def as_json(res):
    return json.loads(text(res))


def _set_stage_run(stage, run_status, last_progress=None,
                   gate_status=None):
    """Set a stage's run_status (and, when given, its gate status)
    in the test's stages_state.json. The gate reads `status`
    (done/pending), not run_status -- both must be set for a stage
    to count as done."""
    st = json.loads((TMP / "stages_state.json").read_text())
    st["stages"][stage]["run_status"] = run_status
    if last_progress is not None:
        st["stages"][stage]["lastProgressAt"] = last_progress
    if gate_status is not None:
        st["stages"][stage]["status"] = gate_status
    (TMP / "stages_state.json").write_text(json.dumps(st))


def _stage_run(stage):
    st = json.loads((TMP / "stages_state.json").read_text())
    return st["stages"][stage].get("run_status")


def _now_iso():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        ).replace("+00:00", "Z")


async def main():
    global passed, failed
    srv = _start_fixture()
    # The fixture must answer before the MCP tests run.
    for _ in range(50):
        try:
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=2)
            c.request("GET", "/login")
            if c.getresponse().status == 200:
                c.close()
                break
        except Exception:
            time.sleep(0.1)
    params = StdioServerParameters(command=PYTHON, args=[SERVER],
                                   env=SERVER_ENV)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # 1. Tool list: 64, all 18 Phase 4 tools present.
            tools = await session.list_tools()
            names = [t.name for t in tools.tools]
            check("91 tools listed live (current contract)", len(names) == 91,
                  f"got {len(names)}: {names}")
            check("all 18 Phase 4 tools listed",
                  not (set(P4_TOOLS) - set(names)),
                  str(set(P4_TOOLS) - set(names)))

            # 2. verdict_status carries the Phase 4 section.
            st = as_json(await session.call_tool("verdict_status", {}))
            check("verdict_status ok with phase4 section",
                  st.get("status") == "ok" and "phase4" in st,
                  str(st)[:300])

            # 3. Confidence-gated visibility (live).
            gf = as_json(await session.call_tool("get_findings", {}))
            check("default view shows only the High-confidence finding",
                  gf.get("count") == 1
                  and gf["findings"][0]["finding"] ==
                  "Validated reflected XSS on /search",
                  json.dumps(gf)[:300])
            check("default view hides 9 (hidden_count)",
                  gf["confidence_gate"]["hidden_count"] == 9,
                  str(gf["confidence_gate"]))
            gf_all = as_json(await session.call_tool(
                "get_findings", {"show_unverified": True}))
            check("show_unverified=true shows all 10 findings",
                  gf_all.get("count") == 10, str(gf_all.get("count")))
            check("every finding carries confidence + validation status",
                  all("confidence" in f and "validation_status" in f
                      for f in gf_all["findings"]),
                  json.dumps(gf_all["findings"][:1])[:300])

            xss_id = D._candidate_vuln_id(FIXTURES[0])
            idor_id = D._candidate_vuln_id(FIXTURES[3])
            ssrf_id = D._candidate_vuln_id(FIXTURES[4])
            static_id = D._candidate_vuln_id(FIXTURES[9])

            # 4. audit_finding (bookkeeping, no approval needed).
            au = as_json(await session.call_tool(
                "audit_finding", {"target": TARGET, "vuln_id": xss_id, "approved": True}))
            check("audit_finding assigns the XSS specialist auditor",
                  au.get("status") == "ok"
                  and au.get("vuln_class") == "xss"
                  and au["auditor"]["toolset"], json.dumps(au)[:300])

            # 5. prove_finding: proposal first, then LIVE proof.
            pr_prop = as_json(await session.call_tool(
                "prove_finding",
                {"target": TARGET, "vuln_id": xss_id,
                 "poc_steps": json.dumps([{
                     "method": "GET",
                     "path": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"}]),
                 "expected": json.dumps([{
                     "body_contains": "<script>alert(1)</script>"}])}))
            check("prove_finding proposal shown (nothing executed)",
                  pr_prop.get("status") == "proposal_only",
                  json.dumps(pr_prop)[:200])
            seen_before = len(SEEN)
            # A prove attempt that observes nothing is "inferred", never
            # faked -- and it runs FIRST here, so the proven PoC below
            # is the record's final state (latest prove wins).
            pr_miss = as_json(await session.call_tool(
                "prove_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True,
                 "poc_steps": json.dumps([{"method": "GET",
                                           "path": "/search?q=hello"}]),
                 "expected": json.dumps([{
                     "body_contains": "<script>alert(1)</script>"}])}))
            check("prove_finding with an unobserved marker is "
                  "inferred (steps ran, marker absent -- never faked)",
                  pr_miss.get("evidence_level") == "inferred",
                  json.dumps(pr_miss)[:300])
            pr = as_json(await session.call_tool(
                "prove_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True,
                 "poc_steps": json.dumps([{
                     "method": "GET",
                     "path": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"}]),
                 "expected": json.dumps([{
                     "body_contains": "<script>alert(1)</script>"}])}))
            check("prove_finding PROVES the reflected XSS live",
                  pr.get("status") == "ok"
                  and pr.get("evidence_level") == "proven",
                  json.dumps(pr)[:400])
            check("prove_finding really sent the probe (live traffic)",
                  len(SEEN) > seen_before
                  and any("/search?q=" in p for _, p in SEEN),
                  str(SEEN[-3:]))

            # 6. debate_finding: contested debate must be proved.
            deb = as_json(await session.call_tool(
                "debate_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True,
                 "positions": json.dumps([
                     {"debater": "reachability", "reachable": True,
                      "exploitable": True,
                      "reasoning": "endpoint live, payload reflects"},
                     {"debater": "exploitability", "reachable": True,
                      "exploitable": False,
                      "reasoning": "CSP might block execution"}])}))
            check("debate_finding records a contested debate",
                  deb.get("status") == "ok"
                  and deb["debate"]["outcome"] == "contested"
                  and deb["debate"]["credibility"] == "contested",
                  json.dumps(deb)[:300])

            # 7. validate_finding: proposal, static rule, gamed LLM,
            #    then the full three layers LIVE.
            va_prop = as_json(await session.call_tool(
                "validate_finding",
                {"target": TARGET, "vuln_id": xss_id}))
            check("validate_finding proposal shown",
                  va_prop.get("status") == "proposal_only",
                  json.dumps(va_prop)[:200])
            va_static = as_json(await session.call_tool(
                "validate_finding",
                {"target": TARGET, "vuln_id": static_id, "approved": True}))
            check("static finding without a runtime test is NOT validated",
                  va_static.get("validation_status") == "not validated yet"
                  and "runtime test" in va_static.get("reason", ""),
                  json.dumps(va_static)[:300])
            va_gamed = as_json(await session.call_tool(
                "validate_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True,
                 "llm_verdict": json.dumps(
                     {"verdict": "exploitable",
                      "reasoning": "trust me"})}))
            check("gamed LLM verdict (no attempts) is rejected",
                  va_gamed.get("status") == "error",
                  json.dumps(va_gamed)[:300])
            # Real probe evidence from the fixture server.
            c2 = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
            c2.request("GET",
                       "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
            r2 = c2.getresponse()
            body2 = r2.read().decode("utf-8", errors="replace")
            c2.close()
            va = as_json(await session.call_tool(
                "validate_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True,
                 "probe_evidence": json.dumps({
                     "status": r2.status, "body": body2,
                     "marker": "<script>alert(1)</script>",
                     "expected": "reflected",
                     "url": "http://127.0.0.1:%d/search" % PORT}),
                 "llm_verdict": json.dumps({
                     "verdict": "exploitable",
                     "reasoning": "payload reflected verbatim, no "
                                  "encoding; 200 without credentials",
                     "attempts": [{"tool": "deterministic_probe",
                                   "command": "GET /search?q=<script>"
                                              "alert(1)</script>",
                                   "observed": "payload reflected "
                                               "verbatim in the body"}]}),
                 "assertions_proof": json.dumps({
                     "xss-A1": {"reflected": True,
                                "marker": "<script>alert(1)</script>"},
                     "xss-A2": {"context": "HTML body"}})}))
            check("validate_finding: three layers -> validated + high "
                  "(live probe evidence)",
                  va.get("status") == "ok"
                  and va.get("validation_status") == "validated"
                  and va.get("confidence") == "high",
                  json.dumps(va)[:500])
            check("validate_finding deterministic layer proven live",
                  va.get("deterministic", {}).get("result") == "proven",
                  json.dumps(va.get("deterministic"))[:200])

            # 8. Evidence package (live): script saved, redacted.
            ev = as_json(await session.call_tool(
                "get_evidence_package",
                {"target": TARGET, "vuln_id": xss_id, "approved": True}))
            check("evidence package ok with a verification script",
                  ev.get("status") == "ok"
                  and ev.get("saved_to", "").endswith(".sh"),
                  json.dumps(ev)[:300])
            script = (Path(ev["saved_to"]).read_text()
                      if ev.get("saved_to") else "")
            check("verification script warns to review before running",
                  "review before running" in script.lower()
                  or "REVIEW BEFORE RUNNING" in script, script[:200])

            # 9. Patch dedup (live).
            dd = as_json(await session.call_tool(
                "dedup_findings", {"target": TARGET}))
            xss_g = [g for g in dd.get("patch_groups", [])
                     if g["fix_signature"]["parameter"] == "q"]
            check("dedup_findings groups the two XSS findings",
                  dd.get("status") == "ok" and len(xss_g) == 1
                  and xss_g[0]["count"] == 2, json.dumps(dd)[:300])

            # Stage E must be done (gate status + run status) before
            # Stage F tools run.
            _set_stage_run("E", "complete", gate_status="done")

            # 10. Personalization (live): proposal, then the edit.
            pe_prop = as_json(await session.call_tool(
                "record_personalization",
                {"target": TARGET, "vuln_id": idor_id,
                 "kind": "false_positive",
                 "reason": "endpoint is public by design"}))
            check("record_personalization proposal shown",
                  pe_prop.get("status") == "proposal_only",
                  json.dumps(pe_prop)[:200])
            pe = as_json(await session.call_tool(
                "record_personalization",
                {"target": TARGET, "vuln_id": idor_id, "approved": True,
                 "kind": "false_positive",
                 "reason": "endpoint is public by design"}))
            check("record_personalization recorded (approved)",
                  pe.get("status") == "ok"
                  and pe["edit"]["kind"] == "false_positive",
                  json.dumps(pe)[:300])
            gf_fp = as_json(await session.call_tool(
                "get_findings", {"show_unverified": True}))
            changes = gf_fp["confidence_gate"]["personalization_changes"]
            check("Personalization-changes section shows the edit",
                  any(ch.get("vuln_id") == idor_id
                      and ch.get("kind") == "false_positive"
                      for ch in changes), json.dumps(changes)[:300])
            gf_def = as_json(await session.call_tool("get_findings", {}))
            check("false-positive finding stays hidden from the "
                  "default view",
                  all(f.get("finding") !=
                      "Insecure direct object reference on /api/users"
                      for f in gf_def["findings"]),
                  json.dumps(gf_def)[:200])

            # 11. Attack paths + prioritization (live).
            ap = as_json(await session.call_tool(
                "build_attack_paths", {"target": TARGET, "approved": True}))
            check("build_attack_paths finds the info->auth->IDOR chain",
                  ap.get("status") == "ok" and ap.get("chains_total", 0) >= 1
                  and any([s["finding"] for s in ch["steps"]][:3] ==
                          ["Sensitive data exposure on /api/users",
                           "Authentication bypass on /api/auth",
                           "Insecure direct object reference on /api/users"]
                          for ch in ap["chains"]),
                  json.dumps(ap)[:400])
            pri = as_json(await session.call_tool(
                "prioritize_findings",
                {"target": TARGET, "approved": True}))
            check("prioritize_findings ranks a validated finding "
                  "first, with an explainable score",
                  pri.get("status") == "ok" and pri["ranked"]
                  and pri["ranked"][0].get("validation_status")
                  == "validated"
                  and pri["ranked"][0].get("confidence") == "high"
                  and pri["ranked"][0].get("score") == 52
                  and pri["ranked"][0].get("why_prioritized"),
                  json.dumps(pri.get("ranked", [])[:2])[:500])
            check("prioritize_findings: the static (unvalidated) "
                  "finding scores 27 (endpoint recorded, not "
                  "validated) and the lowest-ranked is 22",
                  any(r.get("vuln_id") == static_id
                      and r.get("score") == 27
                      and r.get("validation_status")
                      == "not validated yet"
                      for r in pri["ranked"])
                  and pri["ranked"][-1].get("score") == 22,
                  json.dumps(pri["ranked"][-2:])[:400])

            # 12. Session + collaborator (live, end to end).
            av = as_json(await session.call_tool(
                "auth_verify", {"target": TARGET, "approved": True}))
            check("auth_verify establishes the status (no creds)",
                  av.get("status") == "ok", json.dumps(av)[:200])
            sr = as_json(await session.call_tool(
                "start_run", {"target": TARGET, "approved": True}))
            check("start_run creates a session",
                  sr.get("status") == "ok"
                  and sr.get("session_id"),
                  json.dumps(sr)[:300])
            run_id = sr["session_id"]
            mc = as_json(await session.call_tool(
                "mint_collaborator_token",
                {"target": TARGET, "approved": True}))
            check("mint_collaborator_token mints + starts the listener",
                  mc.get("status") == "ok"
                  and mc["token"].startswith("collab-")
                  and mc["listener"].get("running") is True,
                  json.dumps(mc)[:300])
            token, port = mc["token"], mc["listener"]["port"]
            # Prove the SSRF live: the fixture fetches the token URL,
            # so the listener sees a real callback.
            pr_ssrf = as_json(await session.call_tool(
                "prove_finding",
                {"target": TARGET, "vuln_id": ssrf_id, "approved": True,
                 "poc_steps": json.dumps([{
                     "method": "GET",
                     "path": "/ssrf?url=http://127.0.0.1:%d/%s"
                             % (port, token)}]),
                 "expected": json.dumps([{"body_contains": "fetched"}])}))
            check("prove_finding SSRF step delivered (live fetch)",
                  pr_ssrf.get("status") == "ok"
                  and pr_ssrf.get("evidence_level") == "proven",
                  json.dumps(pr_ssrf)[:300])
            cbs = as_json(await session.call_tool(
                "collaborator_callbacks", {"target": TARGET}))
            check("collaborator callback recorded by the listener",
                  cbs.get("status") == "ok"
                  and cbs.get("callback_count", 0) >= 1,
                  json.dumps(cbs)[:300])
            va_ssrf = as_json(await session.call_tool(
                "validate_finding",
                {"target": TARGET, "vuln_id": ssrf_id, "approved": True,
                 "probe_evidence": json.dumps({
                     "marker": token, "callback_observed": True,
                     "url": "http://127.0.0.1:%d/ssrf" % PORT})}))
            check("validate_finding SSRF deterministic proven on the "
                  "real callback",
                  va_ssrf.get("status") == "ok"
                  and va_ssrf.get("deterministic", {}).get("result")
                  == "proven", json.dumps(va_ssrf)[:300])
            check("SSRF is not validated yet (other layers still open)",
                  va_ssrf.get("validation_status") == "not validated yet",
                  json.dumps(va_ssrf)[:200])

            # 13. Pause / resume (live, same run ID, version+1).
            _set_stage_run("A", "running", last_progress=_now_iso())
            pa_prop = as_json(await session.call_tool(
                "pause_run", {"session_id": run_id}))
            check("pause_run proposal shown",
                  pa_prop.get("status") == "proposal_only",
                  json.dumps(pa_prop)[:200])
            pa = as_json(await session.call_tool(
                "pause_run", {"session_id": run_id, "approved": True}))
            check("pause_run pauses the run + checkpoints it",
                  pa.get("status") == "ok"
                  and pa["session"]["status"] == "paused"
                  and "A" in pa.get("paused_stages", [])
                  and pa.get("checkpoint", {}).get("saved_to"),
                  json.dumps(pa)[:400])
            check("paused stage A is really paused in the state file",
                  _stage_run("A") == "paused", _stage_run("A"))
            pr_paused = as_json(await session.call_tool(
                "prove_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True,
                 "poc_steps": json.dumps([{"method": "GET",
                                           "path": "/search?q=x"}]),
                 "expected": json.dumps([])}))
            check("stage execution while paused is refused (run-paused)",
                  pr_paused.get("status") == "refused"
                  and pr_paused.get("code") == "run-paused",
                  json.dumps(pr_paused)[:300])
            re = as_json(await session.call_tool(
                "resume_run", {"session_id": run_id, "approved": True}))
            check("resume_run resumes the SAME run ID, version+1",
                  re.get("status") == "ok"
                  and re["session"]["session_id"] == run_id
                  and re["session"]["version"] == 2,
                  json.dumps(re)[:300])
            check("resumed stage A is running again",
                  _stage_run("A") == "running", _stage_run("A"))

            # 14. wait_for_stage_terminal (live).
            _set_stage_run("G", "complete")
            wt = as_json(await session.call_tool(
                "wait_for_stage_terminal",
                {"stage": "G", "timeout_seconds": 10}))
            check("wait_for_stage_terminal returns terminal at once",
                  wt.get("status") == "terminal"
                  and wt.get("run_status") == "complete",
                  json.dumps(wt)[:200])
            wt2 = as_json(await session.call_tool(
                "wait_for_stage_terminal",
                {"stage": "A", "timeout_seconds": 10}))
            check("wait_for_stage_terminal times out on a running stage "
                  "(never returns mid-flight as final)",
                  wt2.get("status") == "timeout"
                  and wt2.get("run_status") == "running",
                  json.dumps(wt2)[:200])
            pa2 = as_json(await session.call_tool(
                "pause_run", {"session_id": run_id, "approved": True}))
            check("second pause works", pa2.get("status") == "ok",
                  json.dumps(pa2)[:200])
            wt3 = as_json(await session.call_tool(
                "wait_for_stage_terminal",
                {"stage": "A", "timeout_seconds": 10}))
            check("wait_for_stage_terminal reports paused (not done)",
                  wt3.get("status") == "paused",
                  json.dumps(wt3)[:200])
            re2 = as_json(await session.call_tool(
                "resume_run", {"session_id": run_id, "approved": True}))
            check("second resume works (version+1 again)",
                  re2.get("status") == "ok"
                  and re2["session"]["version"] ==
                  re["session"]["version"] + 1,
                  json.dumps(re2)[:200])

            # 15. Velocity guardrail (live): 700 URLs, stage E cap 600.
            vs = as_json(await session.call_tool("velocity_status", {}))
            check("velocity_status shows caps for every stage",
                  vs.get("status") == "ok"
                  and vs["velocity"]["stages"]["E"]["cap"] == 600,
                  json.dumps(vs)[:300])
            seen_before = len(SEEN)
            bulk = as_json(await session.call_tool(
                "deterministic_probe",
                {"target": TARGET, "stage": "E", "approved": True,
                 "endpoints": json.dumps([
                     {"url": "http://127.0.0.1:%d/search?q=%d" % (PORT, i),
                      "method": "GET"} for i in range(700)])}))
            check("bulk probe of 700 URLs refused: velocity-exceeded",
                  bulk.get("status") == "refused"
                  and bulk.get("code") == "velocity-exceeded",
                  json.dumps(bulk)[:300])
            check("velocity refusal sent ZERO requests",
                  len(SEEN) == seen_before,
                  "SEEN grew by %d" % (len(SEEN) - seen_before))

            # 16. Classify the scope domain, then the dry run.
            cl = as_json(await session.call_tool(
                "classify_scope_domain",
                {"target": TARGET, "domain": "127.0.0.1",
                 "classification": "Target", "approved": True}))
            check("classify_scope_domain records Target",
                  cl.get("status") == "ok"
                  and cl.get("classification") == "target",
                  json.dumps(cl)[:200])
            dr = as_json(await session.call_tool(
                "dry_run", {"target": TARGET}))
            dr_checks = {c["check"]: c["status"]
                         for c in dr.get("checks", [])}
            check("dry_run passes with no target traffic",
                  dr.get("status") == "pass", json.dumps(dr)[:600])
            check("dry_run safety self-check passes",
                  dr_checks.get("safety_self_check") == "pass",
                  json.dumps(dr_checks))
            check("dry_run tools_registered passes (91 tools)",
                  dr_checks.get("tools_registered") == "pass",
                  json.dumps(dr_checks))
            check("dry_run run_config_reproducible passes",
                  dr_checks.get("run_config_reproducible") == "pass",
                  json.dumps(dr_checks))

            # 17. Run config (live).
            rc = as_json(await session.call_tool(
                "run_config", {"run_id": run_id, "action": "record", "approved": True,
                               "seed": "phase4-test"}))
            check("run_config records the seed + config",
                  rc.get("status") == "ok"
                  and rc["config"].get("seed") == "phase4-test",
                  json.dumps(rc)[:300])
            rcv = as_json(await session.call_tool(
                "run_config", {"run_id": run_id, "action": "verify"}))
            check("run_config verifies reproducible",
                  rcv.get("status") == "ok"
                  and rcv.get("reproducible") is True,
                  json.dumps(rcv)[:300])

            # 18. Cleanup (live, last -- it removes temp files).
            (TMP / "runs" / "verify-cleanup-test.sh").write_text(
                "#!/bin/sh\necho hi\n")
            cu = as_json(await session.call_tool(
                "cleanup_run", {"target": TARGET}))
            check("cleanup_run proposal lists the leftover",
                  cu.get("status") == "proposal_only",
                  json.dumps(cu)[:300])
            cu2 = as_json(await session.call_tool(
                "cleanup_run", {"target": TARGET, "approved": True,
                                "remove": True}))
            check("cleanup_run removes the listed leftover",
                  cu2.get("status") == "ok"
                  and not (TMP / "runs" /
                           "verify-cleanup-test.sh").exists()
                  and (TMP / "findings.json").exists()
                  and (TMP / "scope.txt").exists()
                  and (TMP / "stages_state.json").exists(),
                  json.dumps(cu2)[:400])

    srv.shutdown()


asyncio.run(main())
print("== Part B done: %d passed, %d failed ==" % (passed, failed))
print(f"\nRESULT: {passed} passed, {failed} failed")
if __name__ == "__main__":
    sys.exit(1 if failed else 0)
