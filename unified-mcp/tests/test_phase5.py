#!/usr/bin/env python3
"""Phase 5 (Fix loop + reporting) tests for the Verdict MCP
(2026-11-29).

Covers the Phase 5 mechanisms from the Perception/Continuum
research (AWS model):
  * Revalidation jobs: replay the recorded PoC live; Active when
    it still reproduces, Resolved when it does not, inconclusive
    when the replay fails or is partial (NEVER Resolved on an
    error). The original finding is untouched; history is linked.
  * Retest-previous-findings-first: Active first, then
    inconclusive, then previously Resolved, then never revalidated;
    false positives / accepted risks / unreplayable findings are
    skipped with reasons.
  * Verification diff scan: revalidate the fixed finding's class/
    area; a previously Resolved neighbour that now reproduces is a
    regression.
  * Fix packages: full evidence, verify.sh for confirmed findings
    only, fix.diff only from a supplied unified diff (never
    invented), pr-body.md only for non-public targets.
  * Shield before patch: time-bound (max 90 days), auto-retires
    when the finding revalidates Resolved; the finding stays Active
    until then.
  * Honest report: §2.4 Coverage (evaluated vs never evaluated),
    empty §3/§4 messages that distinguish "found nothing" from
    "never evaluated", Phase 4 validation rows per finding, and the
    hardened R15 count check (an honest zero needs every upstream
    stage terminal).
  * Cost/usage dashboard: requests / wall time / templates run /
    per-stage breakdown from the Phase 1 counters + manifest; no
    dollars invented.
  * Taxonomy gap fix: "Unauthorized data access" classifies as
    broken-access-control (not unknown) with attack-path edges.
  * Cleanup (R17): revalidation registries are listed as cleanable
    run artifacts; shields.json and fix packages are NOT leftovers.

Runs against a TEMP PIPELINE_DIR (never the real one) + a local
127.0.0.1 fixture server whose /search and /sqli endpoints can be
FLIPPED from vulnerable to fixed mid-test -- so the live
revalidation / diff-scan / regression behaviour is proved against
real traffic, not just units. No production containers, databases,
or targets are touched. Captcha stays PARKED (no mechanism
anywhere).
Usage: <hexstrike venv python> test_phase5.py
"""
import asyncio
import http.client
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

PORT = 18766
TARGET = "http://127.0.0.1:%d/login" % PORT
HOST = "127.0.0.1"
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import new_run_dir as _new_run_dir  # noqa: E402
TMP = _new_run_dir("verdict-phase5-")
FIXED = {"fixed": False}  # flipped mid-test: the "patch" lands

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
            q = qs.get("q", [""])[0] or qs.get("term", [""])[0]
            if FIXED["fixed"]:
                self._send(200, "<html>Results for: %s</html>"
                           % q.replace("<", "&lt;").replace(">", "&gt;"))
            else:
                self._send(200, "<html>Results for: %s</html>" % q)
        elif path == "/headers":
            # Deliberately missing X-Frame-Options / CSP.
            self._send(200, "<html>ok</html>")
        elif path == "/sqli":
            ident = qs.get("id", [""])[0]
            if "'" in ident and not FIXED["fixed"]:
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
        elif path == "/admin":
            self._send(403, "forbidden")
        else:
            self._send(404, "not found")

    def do_POST(self):
        SEEN.append(("POST", self.path))
        self._send(200, "posted")


def _start_fixture():
    srv = http.server.ThreadingHTTPServer((HOST, PORT), _H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _mk_finding(title, url, severity, parameter="", category="",
                stage="B", poc_status="unvalidated", confidence=None,
                payload="", fingerprint=""):
    f = {"stage": stage, "tool": "deepeye", "target": TARGET,
         "finding": title, "title": title, "severity": severity,
         "url": url, "parameter": parameter, "category": category,
         "poc_status": poc_status,
         "fingerprint": fingerprint or ("fp-" + title[:12]),
         "evidence": "fixture"}
    if confidence:
        f["confidence"] = confidence
    if payload:
        f["payload"] = payload
    return f


FIXTURES = [
    _mk_finding("Reflected cross-site scripting on /search",
                "http://127.0.0.1:%d/search" % PORT, "high",
                parameter="q", category="xss",
                payload="<script>alert(1)</script>"),
    _mk_finding("SQL injection on /sqli",
                "http://127.0.0.1:%d/sqli" % PORT, "critical",
                parameter="id", category="sqli", payload="' OR 1=1--"),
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
                confidence="high",
                payload="<script>alert(1)</script>"),
    _mk_finding("Hardcoded secret in source",
                "http://127.0.0.1:%d/login" % PORT, "high",
                category="static", stage="D"),
    _mk_finding("Reflected cross-site scripting on /search (term)",
                "http://127.0.0.1:%d/search" % PORT, "high",
                parameter="term", category="xss",
                payload="<script>alert(2)</script>"),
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
# Stages A-G done (the fix loop lives in E/F/G -- the gate needs the
# earlier stages done), R pending (the report is generated by the
# test itself).
(TMP / "stages_state.json").write_text(json.dumps(
    {"version": 2, "target": TARGET,
     "stages": {s: {"status": ("done" if s in "ABCDEFG" else "pending"),
                   "run_status": ("complete" if s in "ABCDEFG"
                                  else "not-established"),
                   "ts": None, "how": None, "reason": None,
                   "startedAt": "2026-11-29T00:00:00Z",
                   "updatedAt": "2026-11-29T01:00:00Z",
                   "lastProgressAt": "2026-11-29T01:00:00Z",
                   "progressCounters": {"requests": 100},
                   "budget": {"requests": 60000},
                   "budget_used": {"requests": 100}}
               for s in "A B C D E F G R".split()}}))

# The report generator lives under PIPELINE_DIR/report/ (the MCP
# invokes it there) -- copy the real report/ dir into TMP so the
# live generate_report test runs the real generator and writes the
# report under TMP/reports/ (the generator derives its dirs from
# its own location, never from the real pipeline dir).
(TMP / "report").mkdir(parents=True, exist_ok=True)
# Every module and template in report/ (report_sections.py included), not a fixed
# list: the generator imports its sibling modules from its own folder.
for _src in sorted(Path(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "report")).iterdir()):
    if _src.is_file() and _src.suffix in (".py", ".html") and ".bak" not in _src.name:
        shutil.copy(_src, TMP / "report" / _src.name)

os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import discovery_validation as D
import fixloop_reporting as F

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
# Module-level checks on fixloop_reporting (+ taxonomy + generator).
print("== Part A: module-level ==")

# 1. Revalidation outcome decision (pure function).
o, r = F.decide_revalidation_outcome("disproved")
check("disproved deterministic -> Resolved", o == "resolved", str((o, r)))
o, r = F.decide_revalidation_outcome("proven")
check("proven deterministic -> Active", o == "active", str((o, r)))
o, r = F.decide_revalidation_outcome("not-applicable",
                                     markers_observed=2, markers_total=2)
check("not-applicable + all markers -> Active", o == "active",
      str((o, r)))
o, r = F.decide_revalidation_outcome("not-applicable",
                                     markers_observed=0, markers_total=2,
                                     endpoint_status=200)
check("not-applicable + no markers on a 200 -> Resolved", o == "resolved",
      str((o, r)))
o, r = F.decide_revalidation_outcome("not-applicable",
                                     markers_observed=1, markers_total=2)
check("partial markers -> inconclusive", o == "inconclusive",
      str((o, r)))
o, r = F.decide_revalidation_outcome("inconclusive",
                                     markers_observed=0, markers_total=2,
                                     endpoint_status=200)
check("inconclusive deterministic + no markers on a 200 -> Resolved "
      "(markers decide when det cannot)", o == "resolved",
      str((o, r)))
o, r = F.decide_revalidation_outcome("proven",
                                     replay_error="connection refused")
check("replay error -> inconclusive (never Resolved on an error)",
      o == "inconclusive", str((o, r)))
o, r = F.decide_revalidation_outcome(None, has_replay=False)
check("no recorded PoC -> inconclusive", o == "inconclusive",
      str((o, r)))
o, r = F.decide_revalidation_outcome("not-applicable",
                                     markers_observed=0, markers_total=0)
check("no markers to grade -> inconclusive", o == "inconclusive",
      str((o, r)))

# 2. Revalidation registry: history, latest, conclusive, close, reopen.
xss = FIXTURES[0]
xss_key = D._vuln_key(xss)
rec = F.record_revalidation(TMP, TARGET, xss_key, xss["finding"],
                            {"method": "revalidation", "outcome": "active",
                             "reason": "still reproduces"})
check("revalidation attempt 1 recorded (Active)",
      rec["status"] == "active" and len(rec["history"]) == 1
      and rec["history"][0]["attempt"] == 1, str(rec)[:300])
rec = F.record_revalidation(TMP, TARGET, xss_key, xss["finding"],
                            {"method": "revalidation",
                             "outcome": "inconclusive",
                             "reason": "probe error"})
check("inconclusive attempt does not erase the conclusive one",
      rec["status"] == "inconclusive"
      and F.latest_conclusive_revalidation(
          TMP, TARGET, xss_key)["outcome"] == "active",
      str(rec)[:200])
rec = F.record_revalidation(TMP, TARGET, xss_key, xss["finding"],
                            {"method": "revalidation",
                             "outcome": "resolved",
                             "reason": "could not reproduce"})
check("Resolved attempt recorded (history 3)",
      rec["status"] == "resolved" and len(rec["history"]) == 3,
      str(rec)[:200])
cl = F.close_revalidation_record(TMP, TARGET, xss_key, "fix verified")
check("close after Resolved works",
      cl["ok"] and cl["record"]["closed"] is True, str(cl)[:200])
cl2 = F.close_revalidation_record(TMP, TARGET, xss_key, "again")
check("double close refused", not cl2["ok"], str(cl2))
rec = F.record_revalidation(TMP, TARGET, xss_key, xss["finding"],
                            {"method": "revalidation", "outcome": "active",
                             "reason": "regression -- reproduces again"})
check("Active revalidation reopens a closed finding",
      rec["status"] == "active" and rec["closed"] is False
      and "reopened" in (rec.get("closed_reason") or ""),
      str(rec)[:300])
summ = F.revalidation_summary(TMP, TARGET)
check("revalidation summary counts the record",
      summ["records"] == 1 and summ["counts"]["active"] == 1,
      str(summ))
# Clean the registry so the live tests start from a clean state.
# A8 (2026-11-29 dry-run fix): the registry lives in registries/,
# not runs/ -- unlink the real path, not the stale runs/ copy.
F.revalidation_path(TMP, TARGET).unlink(missing_ok=True)

# 3. Retest-previous-findings-first.
D.record_personalization_edit(TMP, {
    "kind": "false_positive", "reason": "human reviewed: not real",
    "vuln_id": D._vuln_key(FIXTURES[2])})
D.record_personalization_edit(TMP, {
    "kind": "accepted_risk", "reason": "accepted by the human",
    "vuln_id": D._vuln_key(FIXTURES[4])})
order = F.retest_order(TMP, TARGET, FIXTURES)
retest_ids = [e["vuln_id"] for e in order["retest_first"]]
skipped_ids = {s["vuln_id"]: s["reason"] for s in order["skipped"]}
check("retest order skips the false positive + accepted risk",
      D._vuln_key(FIXTURES[2]) in skipped_ids
      and D._vuln_key(FIXTURES[4]) in skipped_ids, str(skipped_ids))
check("retest order skips unreplayable findings (no PoC/validation)",
      D._vuln_key(FIXTURES[3]) in skipped_ids
      and "unconfirmed" in skipped_ids[D._vuln_key(FIXTURES[3])],
      str(skipped_ids))
check("replayable findings are in the retest list (XSS, SQLi)",
      D._vuln_key(FIXTURES[0]) in retest_ids
      and D._vuln_key(FIXTURES[1]) in retest_ids, str(retest_ids))
check("retest list honours priorities (never-revalidated last)",
      all(e["priority"] == 3 for e in order["retest_first"]),
      str(order["retest_first"]))
(TMP / "runs" / "personalization.json").unlink(missing_ok=True)

# 4. Shields.
sh_bad = F.record_shield(TMP, TARGET, xss_key, xss["finding"],
                         "magic-wall", "blocks x", 7)
check("bad shield type refused", not sh_bad["ok"], str(sh_bad))
sh_bad2 = F.record_shield(TMP, TARGET, xss_key, xss["finding"],
                          "waf-rule", "blocks x", 0)
check("0-day shield refused (expiry required)", not sh_bad2["ok"],
      str(sh_bad2))
sh_bad3 = F.record_shield(TMP, TARGET, xss_key, xss["finding"],
                          "waf-rule", "blocks x", 91)
check("91-day shield refused (max 90)", not sh_bad3["ok"],
      str(sh_bad3))
sh = F.record_shield(TMP, TARGET, xss_key, xss["finding"],
                     "waf-rule", "block <script> in q", 7)
check("7-day shield recorded active",
      sh["ok"] and sh["shield"]["effective_status"] == "active"
      and sh["shield"]["expires_days"] == 7, str(sh))
sh_long = F.record_shield(TMP, TARGET, xss_key, xss["finding"],
                          "block", "block /search", 45)
check("45-day shield warns (over the 30-day caution threshold)",
      sh_long["ok"] and sh_long["warning"] is not None, str(sh_long))
act = F.active_shields(TMP, TARGET)
check("two active shields listed", len(act) == 2, str(act))
retired = F.auto_retire_shields_for_resolved(TMP, TARGET, xss_key,
                                             "test: patch landed")
check("auto-retire on Resolved retires both shields",
      len(retired) == 2
      and len(F.active_shields(TMP, TARGET)) == 0, str(retired))
rt = F.retire_shield(TMP, retired[0], "already retired?")
check("retiring an already-retired shield is refused",
      not rt["ok"], str(rt))
rt2 = F.retire_shield(TMP, "shield-nope", "nope")
check("retiring an unknown shield is refused", not rt2["ok"],
      str(rt2))
# Expiry is computed at read time, never by rewriting the file.
sh_exp = F.record_shield(TMP, TARGET, xss_key, xss["finding"],
                         "waf-rule", "short shield", 1)
import datetime as _dt
_past = _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=2)
view = F.shield_view(sh_exp["shield"], now=_past)
check("expired shield shows expired (computed, not rewritten)",
      view["effective_status"] == "expired"
      and F.load_shields(TMP)["shields"][-1]["status"] == "active",
      str(view))
F.retire_shield(TMP, sh_exp["shield"]["shield_id"], "test cleanup")

# 5. Fix packages.
rec_val = {"validation_status": "validated", "confidence": "high",
           "deterministic": {"result": "proven"},
           "prove": {"evidence_level": "proven"}}
pkg_val = D.evidence_package(TMP, TARGET, FIXTURES[8], rec_val, [])
pkg = F.build_fix_package(TMP, TARGET, FIXTURES[8], pkg_val,
                          "Context-encode all untrusted output.",
                          diff="diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-x\n+y\n",
                          visibility="private")
check("fix package for a validated finding has verify.sh + fix.diff "
      "+ pr-body.md",
      any(p.endswith("verify.sh") for p in pkg["files"])
      and any(p.endswith("fix.diff") for p in pkg["files"])
      and any(p.endswith("pr-body.md") for p in pkg["files"]),
      str(pkg))
check("fix package dir is runs/fix-<vuln_id>",
      pkg["package_dir"].endswith(
          "runs/fix-%s" % D._vuln_key(FIXTURES[8])), str(pkg))
pkg_unval = F.build_fix_package(TMP, TARGET, FIXTURES[0],
                                D.evidence_package(TMP, TARGET,
                                                   FIXTURES[0], {}, []),
                                "Context-encode all untrusted output.")
check("unvalidated finding gets NO verify.sh (confirmed only)",
      not any(p.endswith("verify.sh") for p in pkg_unval["files"]),
      str(pkg_unval))
pkg_nodiff = F.build_fix_package(TMP, TARGET, FIXTURES[0],
                                 D.evidence_package(TMP, TARGET,
                                                    FIXTURES[0], {}, []),
                                 "fix it", diff="not a diff at all")
check("a non-diff is never stored as fix.diff",
      not any(p.endswith("fix.diff") for p in pkg_nodiff["files"])
      and any("not a unified diff" in w
              for w in pkg_nodiff["warnings"]), str(pkg_nodiff))
pkg_pub = F.build_fix_package(TMP, TARGET, FIXTURES[8], pkg_val,
                              "fix it", visibility="public")
check("public target: downloadable diff only, never a pr-body",
      not any(p.endswith("pr-body.md") for p in pkg_pub["files"])
      and any("never open a PR" in w for w in pkg_pub["warnings"]),
      str(pkg_pub))

# 6. Honest coverage.
all_done = {"target": TARGET, "stages": {
    s: {"status": "done", "run_status": "complete"}
    for s in "ABCDEFG"}}
cov = F.coverage_report(all_done)
check("coverage complete when every stage ran",
      cov["coverage_complete"] is True
      and cov["never_evaluated"] == [], str(cov))
pend = {"target": TARGET, "stages": {
    "A": {"status": "done", "run_status": "complete"},
    "B": {"status": "pending"},
    "C": {"status": "na", "reason": "no pentagi model"},
    "D": {"status": "pending"}, "E": {"status": "pending"},
    "F": {"status": "pending"}, "G": {"status": "pending"}}}
cov2 = F.coverage_report(pend)
check("pending stages are never evaluated, na is not applicable",
      cov2["never_evaluated"] == ["B", "D", "E", "F", "G"]
      and cov2["not_applicable"] == ["C"]
      and cov2["coverage_complete"] is False, str(cov2))
note = F.coverage_note(pend)
check("coverage note says NOT a clean result when stages never ran",
      note.startswith("NOT a clean result") and "B, D, E, F, G" in note,
      note)
note_ok = F.coverage_note(all_done)
check("coverage note says 'found nothing' when all ran",
      "found nothing" in note_ok, note_ok)
html_cov = F.coverage_html(pend)
check("coverage HTML lists NEVER EVALUATED stages",
      "NEVER EVALUATED" in html_cov and "2.4 Coverage" in html_cov,
      html_cov[:300])

# 7. Usage dashboard.
(TMP / "runs" / "manifest.jsonl").write_text(
    "\n".join(json.dumps(r) for r in [
        {"stage": "A", "tool": "redamon_recon", "target": TARGET,
         "status": "ok", "wall_time_s": 600, "requests_actual": 5000,
         "requests_expected": 5000},
        {"stage": "B", "tool": "nuclei", "target": TARGET,
         "status": "ok", "wall_time_s": 300, "requests_actual": 15000,
         "requests_expected": 15000},
        {"stage": "B", "tool": "nuclei", "target": TARGET,
         "status": "ok", "wall_time_s": 300, "requests_actual": 15000,
         "requests_expected": 15000}]) + "\n")
dash = F.usage_dashboard_data(TMP, TARGET)
check("dashboard totals requests from stage counters",
      dash["totals"]["requests_used"] == 8 * 100, str(dash["totals"]))
check("dashboard templates = installed set x nuclei runs (derived, labelled)",
      dash["totals"]["templates_run"] == 2 * F.NUCLEI_TEMPLATES
      and "derived" in dash["totals"]["templates_note"],
      str(dash["totals"]))
check("dashboard reports no money (zero-spend by design)",
      "not applicable" in dash["cost"]["money"], str(dash["cost"]))
check("dashboard manifest per-stage aggregates requests",
      dash["manifest_per_stage"]["B"]["requests_actual"] == 30000,
      str(dash["manifest_per_stage"]))

# 8. Taxonomy gap fix (live module check).
cls, aud = D.classify_vuln(FIXTURES[7])
check("Unauthorized data access -> broken-access-control (not "
      "unknown)", cls == "broken-access-control", str((cls, aud)))
check("broken-access-control auditor has deterministic + assertions",
      aud["deterministic"] == "idor-roles"
      and aud["assertions"] == ["broken-access-control-A1",
                                "broken-access-control-A2"],
      str(aud))
cls_auth, _ = D.classify_vuln(FIXTURES[6])
check("Authentication bypass still classifies as auth",
      cls_auth == "auth", cls_auth)
check("13 vuln classes (12 + broken-access-control)",
      len(D.VULN_CLASSES) == 13, str(len(D.VULN_CLASSES)))
paths = D.build_attack_paths(TMP, TARGET, FIXTURES)
chain_titles = [[s["finding"] for s in ch["steps"]]
                for ch in paths["chains"]]
check("broken-access-control has attack-path edges "
      "(info-disclosure -> it)",
      any("Unauthorized data access on /api/data" in c
          for c in chain_titles), str(chain_titles))

# 9. Cleanup R17: a STALE runs/ revalidation copy (pre-A8
# migration) is still a cleanable leftover; the live registry now
# lives in registries/ and is never listed (A8, 2026-11-29).
# shields.json and fix packages are NOT leftovers.
(TMP / "runs" / ("revalidation-%s.json" % F._slug(TARGET))).write_text(
    json.dumps({"version": 1, "target": TARGET, "records": {}}))
left = D.list_leftovers(TMP)
check("revalidation registry listed as a cleanable leftover",
      any("revalidation-" in l["path"] for l in left), str(left))
check("shields.json is never listed as a leftover",
      not any("shields.json" in l["path"] for l in left), str(left))
check("fix packages are never listed as leftovers",
      not any("/fix-" in l["path"] for l in left), str(left))
(TMP / "runs" / ("revalidation-%s.json" % F._slug(TARGET))).unlink(
    missing_ok=True)
# 10. Honest report, end to end: the R15 count check hardened
# (Phase 5) + the generator's "never evaluated" empty sections.
# The server module is imported with PIPELINE_DIR=TMP, so its
# count check reads TMP's files -- swap them temporarily.
import server as S

_saved_findings = (TMP / "findings.json").read_text()
_saved_state = (TMP / "stages_state.json").read_text()
(TMP / "findings.json").write_text(json.dumps({"findings": [],
                                               "runs": []}))
(TMP / "stages_state.json").write_text(json.dumps(
    {"version": 2, "target": TARGET,
     "stages": {s: {"status": ("done" if s in "AC" else "pending"),
                   "run_status": ("complete" if s in "AC"
                                  else "not-established")}
               for s in "A B C D E F G R".split()}}))
st, det = S._report_count_check(TARGET, {"validated": 0,
                                         "unvalidated": 0})
check("zero findings + stages never ran -> ok-partial (NOT an "
      "honest zero)", st == "ok-partial" and "never ran" in det, det)
st, det = S._report_count_check(TARGET, {"validated": 0,
                                         "unvalidated": 0})
check("count mismatch still beats coverage (degraded first)",
      S._report_count_check(
          TARGET, {"validated": 1, "unvalidated": 0})[0] == "degraded",
      "mismatch did not return degraded")
(TMP / "stages_state.json").write_text(json.dumps(
    {"version": 2, "target": TARGET,
     "stages": {s: {"status": "done", "run_status": "complete"}
               for s in "A B C D E F G R".split()}}))
st, det = S._report_count_check(TARGET, {"validated": 0,
                                         "unvalidated": 0})
check("zero findings + all stages terminal -> honest zero ok",
      st == "ok" and "honest zero" in det, det)
(TMP / "findings.json").write_text(_saved_findings)
(TMP / "stages_state.json").write_text(_saved_state)

# Generator: zero findings, pending stages -> the empty §3 says
# "never evaluated", never "found nothing".
_gen = TMP / "gen-test"
_gen.mkdir(exist_ok=True)
(_gen / "findings-zero.json").write_text(
    json.dumps({"findings": [], "runs": []}))
(_gen / "stages-pending.json").write_text(json.dumps(
    {"version": 2, "target": TARGET,
     "stages": {s: {"status": ("done" if s in "AC" else "pending"),
                   "run_status": ("complete" if s in "AC"
                                  else "not-established")}
               for s in "ABCDEFG"}}))
(_gen / "stages-done.json").write_text(json.dumps(
    {"version": 2, "target": TARGET,
     "stages": {s: {"status": "done", "run_status": "complete"}
               for s in "ABCDEFG"}}))
for _label, _state in (("pending", _gen / "stages-pending.json"),
                       ("done", _gen / "stages-done.json")):
    _out = _gen / ("out-" + _label)
    _res = subprocess.run(
        [sys.executable, str(TMP / "report" / "generate_report.py"),
         "--findings", str(_gen / "findings-zero.json"),
         "--out-dir", str(_out), "--target", TARGET,
         "--stage-state", str(_state)],
        capture_output=True, text=True, timeout=120)
    _summ = {}
    for _line in (_res.stdout or "").splitlines():
        if _line.startswith("REPORT_JSON:"):
            _summ = json.loads(_line[len("REPORT_JSON:"):])
    _html = ""
    if _summ.get("report_path"):
        _html = Path(_summ["report_path"]).read_text()
    if _label == "pending":
        check("generator: zero findings + pending stages -> §3 says "
              "'never evaluated', coverage_complete False",
              _res.returncode == 0
              and "never ran" in _html
              and _summ.get("coverage_complete") is False
              and _summ.get("validated") == 0, str(_summ)[:200])
        check("generator: pending stages show NEVER EVALUATED in "
              "§2.4", "<td>NEVER EVALUATED</td>" in _html, "")
    else:
        check("generator: zero findings + all stages done -> §3 "
              "says 'found nothing', coverage_complete True",
              _res.returncode == 0
              and "found nothing" in _html
              and _summ.get("coverage_complete") is True,
              str(_summ)[:200])
print("== Part A done: %d passed, %d failed ==\n" % (passed, failed))


# ------------------------------------------------------------------ Part B
# Live MCP tests (stdio client against the deployed server, fixture
# HTTP server as the "deployed app" with a flippable fix).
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

P5_TOOLS = ["revalidate_finding", "retest_previous_findings",
            "diff_scan", "build_fix_package", "record_shield",
            "retire_shield", "list_shields", "close_finding",
            "usage_dashboard"]


def text(res):
    return (res.content[0].text if res.content
            and hasattr(res.content[0], "text") else str(res.content))


def as_json(res):
    return json.loads(text(res))


async def main():
    global passed, failed
    srv = _start_fixture()
    # The fixture must answer before the MCP tests run.
    for _ in range(50):
        try:
            c = http.client.HTTPConnection(HOST, PORT, timeout=2)
            c.request("GET", "/login")
            if c.getresponse().status == 200:
                c.close()
                break
        except Exception:
            time.sleep(0.1)
    params = StdioServerParameters(command=PYTHON, args=[SERVER],
                                   env=SERVER_ENV)
    # Part A leaves shields + fix packages in TMP; clear them so
    # the live shield / fix-package checks start clean (Part A
    # already proved those module behaviours). A8: shields live in
    # registries/ now -- clear the real path (and any stale runs/
    # copy) or Part A's shields leak into Part B's counts.
    F.shields_path(TMP).unlink(missing_ok=True)
    (TMP / "runs" / "shields.json").unlink(missing_ok=True)
    for _fx in (FIXTURES[0], FIXTURES[8]):
        shutil.rmtree(TMP / "runs" / ("fix-%s" % D._vuln_key(_fx)),
                      ignore_errors=True)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # 1. Tool list: 64, all 9 Phase 5 tools present.
            tools = await session.list_tools()
            names = [t.name for t in tools.tools]
            check("91 tools listed live", len(names) == 91,
                  f"got {len(names)}: {names}")
            check("all 9 Phase 5 tools listed",
                  not (set(P5_TOOLS) - set(names)),
                  str(set(P5_TOOLS) - set(names)))

            # 2. verdict_status carries the Phase 5 section.
            st = as_json(await session.call_tool("verdict_status", {}))
            check("verdict_status ok with phase5 section",
                  st.get("status") == "ok" and "phase5" in st
                  and st["phase5"].get("coverage_complete") is True,
                  str(st.get("phase5"))[:300])

            xss_id = D._candidate_vuln_id(FIXTURES[0])
            xss2_id = D._candidate_vuln_id(FIXTURES[10])
            sqli_id = D._candidate_vuln_id(FIXTURES[1])
            unauth_id = D._vuln_key(FIXTURES[7])

            # 3. Taxonomy gap fix, live: audit the "Unauthorized data
            # access" finding.
            au = as_json(await session.call_tool(
                "audit_finding",
                {"target": TARGET, "vuln_id": unauth_id, "approved": True}))
            check("audit_finding classifies Unauthorized data access "
                  "as broken-access-control (live)",
                  au.get("status") == "ok"
                  and au.get("vuln_class") == "broken-access-control",
                  json.dumps(au)[:300])

            # 4. prove_finding records the PoC steps (Phase 5 stores
            # them in the validation record for replay).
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
            val_reg = json.loads(
                D.validation_path(TMP, TARGET).read_text())
            check("prove record stores poc_steps for replay",
                  bool((val_reg["records"][xss_id]["prove"]
                        .get("poc_steps"))),
                  str(val_reg["records"][xss_id]["prove"])[:300])
            # Prove the validated finding too, so its §3 container
            # in the report carries a Phase 4 validation row.
            val_id = D._candidate_vuln_id(FIXTURES[8])
            pr_val = as_json(await session.call_tool(
                "prove_finding",
                {"target": TARGET, "vuln_id": val_id, "approved": True,
                 "poc_steps": json.dumps([{
                     "method": "GET",
                     "path": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"}]),
                 "expected": json.dumps([{
                     "body_contains": "<script>alert(1)</script>"}])}))
            check("prove_finding proves the validated finding too",
                  pr_val.get("status") == "ok"
                  and pr_val.get("evidence_level") == "proven",
                  json.dumps(pr_val)[:200])

            # 5. revalidate BEFORE the fix -> Active (live traffic).
            seen_before = len(SEEN)
            rv1 = as_json(await session.call_tool(
                "revalidate_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True}))
            check("revalidate before the fix returns Active",
                  rv1.get("status") == "ok"
                  and rv1.get("outcome") == "active",
                  json.dumps(rv1)[:400])
            check("revalidation really sent the replay (live traffic)",
                  len(SEEN) > seen_before
                  and any("/search?q=" in p for _, p in SEEN),
                  str(SEEN[-3:]))
            check("revalidation history has 1 attempt, original "
                  "finding untouched in findings.json",
                  rv1.get("history_entries") == 1
                  and json.loads((TMP / "findings.json").read_text())
                  ["findings"][0].get("poc_status") == "unvalidated",
                  json.dumps(rv1)[:200])

            # 6. Shield before patch (live): record + list.
            sh = as_json(await session.call_tool(
                "record_shield",
                {"target": TARGET, "vuln_id": xss_id,
                 "shield_type": "waf-rule",
                 "description": "block <script> in q on /search",
                 "expires_days": 7, "approved": True}))
            check("record_shield records a 7-day WAF shield",
                  sh.get("status") == "ok"
                  and sh["shield"]["effective_status"] == "active"
                  and "NOT a fix" in sh.get("note", ""),
                  json.dumps(sh)[:400])
            shield_id = sh["shield"]["shield_id"]
            ls = as_json(await session.call_tool(
                "list_shields", {"target": TARGET}))
            check("list_shields shows the active shield",
                  ls.get("status") == "ok"
                  and ls["counts"]["active"] == 1
                  and ls["shields"][0]["shield_id"] == shield_id,
                  json.dumps(ls)[:300])

            # 7. The patch lands (flip the fixture), then revalidate
            # -> Resolved, and the shield auto-retires.
            FIXED["fixed"] = True
            rv2 = as_json(await session.call_tool(
                "revalidate_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True}))
            check("revalidate after the fix returns Resolved",
                  rv2.get("status") == "ok"
                  and rv2.get("outcome") == "resolved",
                  json.dumps(rv2)[:400])
            check("Resolved revalidation auto-retires the shield",
                  rv2.get("shields_retired") == [shield_id],
                  json.dumps(rv2)[:300])
            ls2 = as_json(await session.call_tool(
                "list_shields", {"target": TARGET}))
            check("shield shows retired after the patch landed",
                  ls2["counts"]["retired"] == 1
                  and ls2["counts"]["active"] == 0,
                  json.dumps(ls2)[:300])

            # 8. close_finding now works (conclusive Resolved).
            cl = as_json(await session.call_tool(
                "close_finding",
                {"target": TARGET, "vuln_id": xss_id, "approved": True}))
            check("close_finding closes after a Resolved revalidation",
                  cl.get("status") == "ok" and cl.get("closed") is True,
                  json.dumps(cl)[:300])

            # 9. close_finding refuses an Active finding (SQLi is
            # still vulnerable -- the fixture fix covers it too, so
            # use the header finding, which was never revalidated).
            hdr_id = D._vuln_key(FIXTURES[2])
            cl_no = as_json(await session.call_tool(
                "close_finding",
                {"target": TARGET, "vuln_id": hdr_id, "approved": True}))
            check("close_finding refuses with no conclusive "
                  "revalidation",
                  cl_no.get("status") == "refused"
                  and "no conclusive revalidation" in
                  cl_no.get("reason", ""), json.dumps(cl_no)[:300])

            # 10. Retest-previous-findings-first (live).
            rt = as_json(await session.call_tool(
                "retest_previous_findings", {"target": TARGET}))
            rt_ids = [e["vuln_id"] for e in rt.get("retest_first", [])]
            check("retest_previous_findings lists the XSS finding "
                  "first (Resolved -> verify the fix held)",
                  rt.get("status") == "ok" and rt_ids
                  and rt_ids[0] == xss_id, json.dumps(rt)[:400])
            check("retest list skips unreplayable findings",
                  hdr_id in [s["vuln_id"] for s in rt.get("skipped", [])],
                  json.dumps(rt.get("skipped"))[:300])

            # 11. Diff scan: the second XSS finding shares the
            # class + path template (/search), so it is a neighbour.
            # Flip the fix OFF first: both XSS findings reproduce
            # again -- the neighbour was Resolved? No: it was never
            # revalidated, so this diff scan records it Active.
            FIXED["fixed"] = False
            ds = as_json(await session.call_tool(
                "diff_scan",
                {"target": TARGET, "vuln_id": xss_id, "approved": True}))
            check("diff_scan revalidates the fixed finding (Active "
                  "again -- the fix was reverted)",
                  ds.get("status") == "ok"
                  and ds["fixed"]["outcome"] == "active",
                  json.dumps(ds)[:400])
            check("diff_scan checks the same-area neighbour (term)",
                  any(n["vuln_id"] == xss2_id
                      for n in ds.get("neighbours", [])),
                  json.dumps(ds.get("neighbours"))[:400])
            check("closed finding reopened by the Active diff scan",
                  F.latest_revalidation(TMP, TARGET, xss_id) is not None
                  and json.loads(
                      F.revalidation_path(TMP, TARGET).read_text())
                  ["records"][xss_id]["closed"] is False,
                  "closed flag still True after an Active revalidation")

            # 12. Regression: flip the fix ON, diff-scan the SQLi
            # finding (it resolves), then flip the fix OFF and
            # diff-scan again -- the SQLi finding regresses.
            FIXED["fixed"] = True
            ds_sqli1 = as_json(await session.call_tool(
                "diff_scan",
                {"target": TARGET, "vuln_id": sqli_id, "approved": True}))
            check("diff_scan on SQLi after the fix -> Resolved",
                  ds_sqli1.get("status") == "ok"
                  and ds_sqli1["fixed"]["outcome"] == "resolved",
                  json.dumps(ds_sqli1)[:300])
            FIXED["fixed"] = False
            ds_sqli2 = as_json(await session.call_tool(
                "diff_scan",
                {"target": TARGET, "vuln_id": sqli_id, "approved": True}))
            check("diff_scan on SQLi after the fix is reverted -> "
                  "Active again (the fix regressed)",
                  ds_sqli2.get("status") == "ok"
                  and ds_sqli2["fixed"]["outcome"] == "active",
                  json.dumps(ds_sqli2)[:300])

            # 13. Fix package (live, stage G).
            fp = as_json(await session.call_tool(
                "build_fix_package",
                {"target": TARGET, "vuln_id": xss_id,
                 "diff": "diff --git a/app.py b/app.py\n--- a/app.py\n"
                         "+++ b/app.py\n@@ -1 +1 @@\n-x\n+y\n",
                 "visibility": "private", "approved": True}))
            check("build_fix_package writes the package live",
                  fp.get("status") == "ok"
                  and any(p.endswith("fix.diff") for p in fp["files"])
                  and any(p.endswith("pr-body.md") for p in fp["files"]),
                  json.dumps(fp)[:400])
            check("fix package dir exists on disk",
                  (TMP / "runs" / ("fix-%s" % xss_id)).is_dir(),
                  str(list((TMP / "runs").iterdir())[:5]))

            # 14. Usage dashboard (live).
            ud = as_json(await session.call_tool(
                "usage_dashboard", {"target": TARGET}))
            check("usage_dashboard reports requests + templates, no "
                  "money",
                  ud.get("status") == "ok"
                  and ud["totals"]["requests_used"] == 800
                  and ud["totals"]["templates_run"] == 2 * F.NUCLEI_TEMPLATES
                  and "not applicable" in ud["cost"]["money"],
                  json.dumps(ud.get("totals"))[:300])
            check("usage_dashboard shows the revalidation summary",
                  ud.get("revalidation", {}).get("records", 0) >= 3,
                  json.dumps(ud.get("revalidation"))[:200])

            # 15. Classify the scope domain first (Phase 3 setup --
            # the dry run's safety self-check needs the
            # classification, or it fails open), then the dry run.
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
            check("dry_run passes (64 tools, incl. Phase 5)",
                  dr.get("status") == "pass"
                  and dr_checks.get("tools_registered") == "pass",
                  json.dumps(dr)[:600])

            # R15 (WS-FIX): the report reconciles its finding count against
            # the triage count the pipeline records. Run the approved triage
            # first, as a real run does, so the count comes from the pipeline.
            tri = as_json(await session.call_tool(
                "triage_findings", {"target": TARGET, "approved": True}))
            check("triage_findings records the triage count (R15)",
                  tri.get("status") == "ok", json.dumps(tri)[:300])
            # 16. Honest report (live, stage R): the generator runs
            # with --stage-state + --validation-registry, so §2.4
            # Coverage shows Evaluated and the §3 finding carries a
            # Phase 4 validation row.
            rep = as_json(await session.call_tool(
                "generate_report", {"target": TARGET, "approved": True}))
            check("generate_report ok with the count check passing",
                  rep.get("status") == "ok"
                  and rep.get("count_check", "").startswith(
                      "counts reconcile"), json.dumps(rep)[:400])
            html_text = Path(rep["report_path"]).read_text()
            check("report has §2.4 Coverage with Evaluated stages",
                  "2.4 Coverage" in html_text
                  and "<td>Evaluated</td>" in html_text
                  and "<td>NEVER EVALUATED</td>" not in html_text,
                  html_text[html_text.find("2.4 Coverage"):
                            html_text.find("2.4 Coverage") + 400])
            check("report §3 finding carries a Phase 4 validation row",
                  "Validation (Phase 4)" in html_text,
                  "no validation row in report")
            # The 2026-12-01 report upgrade renumbered the sections (1.1-1.5, 2.1-2.9,
            # 6.x, 9.x). The contract is what must hold: validated findings in their own
            # section, unvalidated candidates separate and labelled NOT CONFIRMED.
            check("report keeps the contract markers (executive summary, detailed findings, "
                  "unvalidated candidates requiring manual review, NOT CONFIRMED labels, "
                  "copy-to-clipboard)",
                  "Executive Summary" in html_text
                  and "Detailed Findings" in html_text
                  and "Unvalidated Candidates" in html_text
                  and "Requires Manual Review" in html_text
                  and "NOT CONFIRMED" in html_text
                  and "copyToClipboard" in html_text,
                  "contract markers missing")
            check("report summary says coverage complete",
                  rep["summary"].get("coverage_complete") is True
                  and rep["summary"].get("validated") == 1
                  and rep["summary"].get("unvalidated") == 10,
                  json.dumps(rep.get("summary"))[:400])

    srv.shutdown()


asyncio.run(main())
print("== Part B done: %d passed, %d failed ==\n" % (passed, failed))
print(f"RESULT: {passed} passed, {failed} failed")
if __name__ == "__main__":
    sys.exit(1 if failed else 0)
