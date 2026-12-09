#!/usr/bin/env python3
"""Regression tests for the dry-run + hidden-bug-hunt fixes
(2026-11-29 fix pass). Covers, live against a local fixture where
the fix is behavioural:

  H2  corrupt stage/degraded state is degraded + logged, never silent
  H5  templates-run vs planned coverage at completion (evidence +
      coverage gates, redamon complete-partial on a 0/0 recon)
  H9  report terminality reads run state, not gate status
  S12 stale PoC on a 404/moved endpoint is inconclusive, never Resolved
  S3  deleted classification fails closed (classification-vanished)
  S7  re-logged-in session is persisted
  S1  pre-execution budget check in deterministic_probe (names both caps)
  cosmetic  refused shield returns "refused", not "error"
  BUG-1 hexstrike_tool passes the target correctly per tool (live httpx
        + nuclei proposal; full live nuclei is verified in the fix
        report against the dry-run fixture, not in this suite -- a full
        14k-template run takes ~15 min)
  BUG-2 pause fences in-flight completions; resume reconciles them
  A1  dry_run plan_timeouts reads the real plan keys
  A3  dashboard wall time uses the manifest's recorded times
  A4  dashboard templates_run is measured, not the stale constant
  A5  manifest records measured actuals; unrecorded reads "not recorded"
  A6  the report surfaces revalidation outcomes per finding
  A7  deepeye_scan dedupes on import (no exact duplicates on re-scan)
  A8  validation/revalidation registries live in registries/, migrate
      from runs/, and are never listed as cleanable leftovers
  18  Deep Eye import drops out-of-scope-host findings and Open Port
      findings on non-target ports

Runs against a TEMP PIPELINE_DIR (never the real one) + a local
127.0.0.1 fixture server. No production containers, databases, or
targets are touched. Captcha stays PARKED.
Usage: <hexstrike venv python> test_dryrun_fixes.py
"""
import asyncio
import http.client
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

PORT = 18767
TARGET = "http://127.0.0.1:%d/login" % PORT
HOST = "127.0.0.1"
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import find_report_generator, new_run_dir as _new_run_dir  # noqa: E402
TMP = _new_run_dir("verdict-dryrun-fixes-")
HEXPY = os.environ.get("MCP_TEST_PYTHON", sys.executable)

os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import context_planning as C  # noqa: E402
import discovery_validation as D  # noqa: E402
import fixloop_reporting as F  # noqa: E402
import server as S  # noqa: E402
import target_credentials as TC  # noqa: E402

# --- local fixture server ----------------------------------------------
SEEN = []  # (method, path, has_auth, has_cookie)
FX = {"sessions": {}, "csrf": set()}


class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html", extra=None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)
        cookie = self.headers.get("Cookie", "") or ""
        auth = self.headers.get("Authorization", "") or ""
        SEEN.append(("GET", self.path, bool(auth), bool(cookie)))
        sid = ""
        m = re.search(r"session=([A-Za-z0-9_-]+)", cookie)
        if m:
            sid = m.group(1)
        if path == "/login":
            token = "tok-%d" % int(time.time())
            FX["csrf"].add(token)
            self._send(200, '<html><form action="/login" method="post">'
                            '<input type="hidden" name="csrf_token" '
                            'value="%s">'
                            '<input name="username">'
                            '<input name="password"></form></html>' % token)
        elif path == "/dashboard":
            if sid and sid in FX["sessions"]:
                self._send(200, "<html>Welcome dashboard</html>")
            else:
                self._send(401, "unauthorized")
        elif path == "/protected":
            if sid and sid in FX["sessions"]:
                self._send(200, "<html>Welcome dashboard</html>")
            else:
                self._send(401, "unauthorized")
        elif path == "/basic":
            import base64
            want = "Basic " + base64.b64encode(
                b"fxbasic:fxbasic-pass").decode()
            if auth == want:
                self._send(200, "basic ok")
            else:
                self._send(401, "unauthorized")
        elif path == "/search":
            q = qs.get("q", [""])[0]
            self._send(200, "<html>Results for: %s</html>" % q)
        elif path == "/moved":
            self._send(404, "not found")
        elif path == "/":
            self._send(200, "<html>index</html>")
        else:
            self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        SEEN.append(("POST", self.path, False, False))
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/login":
            form = urllib.parse.parse_qs(body)
            user = (form.get("username") or [""])[0]
            pw = (form.get("password") or [""])[0]
            tok = (form.get("csrf_token") or [""])[0]
            if user == "alice" and pw == "wonderland" and tok in FX["csrf"]:
                sid = "sess-%d" % int(time.time() * 1000)
                FX["sessions"][sid] = True
                self._send(200, "<html>Welcome dashboard -- /dashboard"
                           "</html>",
                           extra={"Set-Cookie": "session=%s; Path=/" % sid})
            else:
                self._send(401, "login failed")
        else:
            self._send(404, "not found")


def start_fixture():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# --- harness ------------------------------------------------------------
passed, failed = 0, 0


def check(cid, cond, evidence=""):
    global passed, failed
    print(("PASS " if cond else "FAIL ") + cid + " :: " + str(evidence)[:300])
    if cond:
        passed += 1
    else:
        failed += 1


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_ts():
    """A record time inside the current run. seed_state() backdates
    scope.txt one hour (scope.txt mtime is the run start, P6), so a
    record stamped one minute ago belongs to the current run."""
    return (datetime.now(timezone.utc)
            - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _entry(status="pending", run_status="not-established", **kw):
    e = {"status": status, "run_status": run_status, "ts": None,
         "how": None, "reason": None, "startedAt": _now_iso(),
         "updatedAt": _now_iso(), "lastProgressAt": _now_iso(),
         "progressCounters": {}, "budget": {"requests": 60000},
         "budget_used": {"requests": 0}}
    e.update(kw)
    return e


STAGE_KEYS = list("ABCDEFG") + ["R"]


def seed_state(stages, findings=None, scope=None):
    (TMP / "scope.txt").write_text("# scope\n%s\n" % (scope or TARGET))
    _started = (datetime.now(timezone.utc) - timedelta(hours=1)).timestamp()
    os.utime(TMP / "scope.txt", (_started, _started))
    (TMP / "findings.json").write_text(json.dumps(
        {"findings": findings or [], "runs": []}))
    st = {"version": 2, "target": scope or TARGET,
          "stages": {s: _entry(**v) for s, v in stages.items()}}
    for s in STAGE_KEYS:
        st["stages"].setdefault(s, _entry())
    (TMP / "stages_state.json").write_text(json.dumps(st, indent=2))
    return st


def all_done():
    return {s: {"status": "done", "run_status": "complete"}
            for s in STAGE_KEYS}


def mk_finding(title, url, sev, poc="unvalidated", param="",
               cat="", payload="", stage="B"):
    return {"stage": stage, "tool": "deepeye", "target": TARGET,
            "finding": title, "title": title, "severity": sev,
            "url": url, "parameter": param, "category": cat,
            "poc_status": poc, "fingerprint": "fp-" + title[:10],
            "evidence": "dryrun-fixes-fixture", "payload": payload}


def store_basic(user, pw):
    p = TMP / (".target-basic-auth-%s.env" % "127_0_0_1")
    p.write_text("BASIC_AUTH_USER=%s\nBASIC_AUTH_PASS=%s\n" % (user, pw))
    os.chmod(p, 0o600)


def store_app(email, pw):
    p = TMP / (".target-app-accounts-%s.env" % "127_0_0_1")
    p.write_text("APP_USER=%s:%s\n" % (email, pw))
    os.chmod(p, 0o600)


def save_prompt():
    S._creds.save_login_prompt(TARGET, "USER", {
        "kind": "form", "login_url": TARGET,
        "fields": {"username": "username", "password": "password"},
        "csrf_field": "csrf_token",
        "success_signal": {"status": 200, "url_contains": "/dashboard",
                           "body_contains": "Welcome"}})


def reset_tmp():
    if TMP.exists():
        shutil.rmtree(TMP)
    (TMP / "runs").mkdir(parents=True)
    (TMP / "reports").mkdir(parents=True)
    (TMP / "unified-mcp").mkdir(parents=True)
    S._DEGRADED["flag"] = False
    S._DEGRADED["reasons"] = []


XSS = mk_finding("Reflected XSS on /search",
                 "http://127.0.0.1:%d/search" % PORT, "high",
                 param="q", cat="xss",
                 payload="<script>alert(1)</script>")


# ============================ H2 =========================================
def t_h2():
    reset_tmp()
    seed_state(all_done(), findings=[XSS])
    # corrupt stage state -> degraded flag + log line, not a silent reset
    (TMP / "runs" / "degraded.json").unlink(missing_ok=True)
    S._DEGRADED["flag"] = False
    S._DEGRADED["reasons"] = []
    log_before = ""
    if (TMP / "mcp-server.log").exists():
        log_before = (TMP / "mcp-server.log").read_text(errors="replace")
    (TMP / "stages_state.json").write_text("{corrupt json!!!")
    data = S.load_stage_state()
    log_after = (TMP / "mcp-server.log").read_text(errors="replace") \
        if (TMP / "mcp-server.log").exists() else ""
    new_log = log_after[len(log_before):]
    check("H2-corrupt-stage-state-is-degraded-not-silent",
          data["stages"]["A"]["status"] == "pending"
          and S._degraded_state()["degraded"] is True
          and any("stages_state.json" in r
                  for r in S._degraded_state()["reasons"])
          and ("corrupt" in new_log.lower()
               or "stages_state" in new_log.lower()),
          "degraded=%s reasons=%s new_log=%r"
          % (S._degraded_state()["degraded"],
             S._degraded_state()["reasons"], new_log[:200]))
    # corrupt degraded file -> reasons salvaged, not dropped
    (TMP / "runs" / "degraded.json").write_text(
        '[{"ts": "2026-11-29T00:00:00Z", "reason": "disk: unknown '
        '(check failed: test)"},')
    loaded = S._load_degraded()
    check("H2-corrupt-degraded-file-salvages-reasons",
          any("disk: unknown" in str(r.get("reason", ""))
              for r in loaded),
          "_load_degraded()=%s" % loaded)
    (TMP / "runs" / "degraded.json").unlink(missing_ok=True)
    # corrupt findings.json -> degraded note, file untouched
    (TMP / "findings.json").write_text("{corrupt")
    S._DEGRADED["flag"] = False
    S._DEGRADED["reasons"] = []
    got = S.load_findings()
    check("H2-corrupt-findings-is-degraded-not-silent",
          got.get("findings") == []
          and S._degraded_state()["degraded"] is True
          and (TMP / "findings.json").read_text() == "{corrupt",
          "degraded=%s file_preserved=%s"
          % (S._degraded_state()["degraded"],
             (TMP / "findings.json").read_text()))
    seed_state(all_done(), findings=[XSS])


# ============================ H5 =========================================
def t_h5():
    reset_tmp()
    seed_state({"A": {"status": "pending", "run_status": "running",
                      "progressCounters": {"templates_executed": 0,
                                           "requests_sent": 120,
                                           "endpoints_found": 3}}})
    fd = json.loads((TMP / "findings.json").read_text())
    fd["runs"] = [{"stage": "A", "tool": "redamon_recon", "target": TARGET,
                   "command": "recon (fixture)", "status": "completed",
                   "ts": _run_ts(),
                   "summary": "RedAmon recon completed (project fx, "
                              "imported 0 new unvalidated candidate(s) "
                              "from triage, 0 triage findings total)."}]
    (TMP / "findings.json").write_text(json.dumps(fd))
    ev_ok, ev_detail, _hint = S._stage_evidence("A", TARGET)
    check("H5-evidence-gate-refuses-bare-zero-coverage-A",
          ev_ok is False and "0 triage" in ev_detail,
          "ev_ok=%s detail=%s" % (ev_ok, ev_detail))
    v, detail = S._stage_coverage_check("A", TARGET)
    check("H5-coverage-check-A-refuses-bare-record",
          v == "refuse", "verdict=%s detail=%s" % (v, detail))
    # A liveness record IS coverage (dry-run-1 path must keep working).
    fd["runs"] = [{"stage": "A", "tool": "deterministic_probe",
                   "target": TARGET, "command": "liveness probe",
                   "status": "ok", "ts": _run_ts(),
                   "summary": "liveness probe: 8/9 live (9 requests, 0.8s)"}]
    (TMP / "findings.json").write_text(json.dumps(fd))
    ev_ok2, _, _ = S._stage_evidence("A", TARGET)
    check("H5-liveness-record-still-counts-as-A-coverage",
          ev_ok2 is True, "ev_ok=%s" % ev_ok2)
    # Stage C: 0 templates + no runs/findings -> refuse.
    seed_state({"C": {"status": "pending", "run_status": "running"}})
    v, _ = S._stage_coverage_check("C", TARGET)
    check("H5-coverage-check-C-refuses-with-nothing",
          v == "refuse", "verdict=%s" % v)
    # H5 residual (2026-11-29): a sweep run record with NO
    # measured templates_run (degenerate/crashed run) must NOT
    # be a clean ok -- the old code accepted it because the
    # refuse branch required no C runs at all. Refuse, with
    # the shortfall named.
    fd = json.loads((TMP / "findings.json").read_text())
    fd["runs"] = [{"stage": "C", "tool": "hexstrike_tool",
                   "target": TARGET, "command": "nuclei -u x",
                   "status": "ok", "summary": "sweep ok", "ts": _run_ts()}]
    (TMP / "findings.json").write_text(json.dumps(fd))
    v, detail = S._stage_coverage_check("C", TARGET)
    check("H5-coverage-check-C-refuses-unmeasured-sweep-run",
          v == "refuse" and "unmeasured" in detail
          and "0 templates" in detail,
          "verdict=%s detail=%s" % (v, detail))
    # Same gap via the manifest alone: a C manifest row with
    # no templates_run key (run record removed) also refuses.
    fd["runs"] = []
    (TMP / "findings.json").write_text(json.dumps(fd))
    (TMP / "runs" / "manifest.jsonl").write_text(
        json.dumps({"tool": "hexstrike_tool", "serving_stage": "C",
                    "target": TARGET, "status": "ok",
                    "command": "nuclei -u x", "wall_time_s": 12.5, "ts": _run_ts()})
        + "\n")
    v, detail = S._stage_coverage_check("C", TARGET)
    check("H5-coverage-check-C-refuses-manifest-row-no-templates-run",
          v == "refuse" and "unmeasured" in detail,
          "verdict=%s detail=%s" % (v, detail))
    # A manifest row with templates_run explicitly 0 refuses too.
    (TMP / "runs" / "manifest.jsonl").write_text(
        json.dumps({"tool": "hexstrike_tool", "serving_stage": "C",
                    "target": TARGET, "status": "ok",
                    "command": "nuclei -u x", "templates_run": 0, "ts": _run_ts()})
        + "\n")
    v, detail = S._stage_coverage_check("C", TARGET)
    check("H5-coverage-check-C-refuses-templates-run-zero",
          v == "refuse" and "unmeasured" in detail,
          "verdict=%s detail=%s" % (v, detail))
    # Stage C: measured templates far below planned -> partial.
    fd["runs"] = [{"stage": "C", "tool": "hexstrike_tool",
                   "target": TARGET, "command": "nuclei -u x",
                   "status": "ok", "summary": "sweep ok", "ts": _run_ts()}]
    (TMP / "findings.json").write_text(json.dumps(fd))
    (TMP / "runs" / "manifest.jsonl").write_text(
        json.dumps({"stage": "C", "tool": "nuclei", "target": TARGET,
                    "status": "ok", "templates_run": 100, "ts": _run_ts()}) + "\n")
    v, detail = S._stage_coverage_check("C", TARGET)
    check("H5-coverage-check-C-partial-when-far-below-plan",
          v == "partial" and "shortfall" in detail,
          "verdict=%s detail=%s" % (v, detail))
    # Stage C: a full measured run -> ok.
    (TMP / "runs" / "manifest.jsonl").write_text(
        json.dumps({"stage": "C", "tool": "nuclei", "target": TARGET,
                    "status": "ok", "ts": _run_ts(),
                    "templates_run": S.OPT_NUCLEI_TEMPLATES,
                    "requests_planned": 1000, "requests_completed": 1000}) + "\n")
    v, _ = S._stage_coverage_check("C", TARGET)
    check("H5-coverage-check-C-ok-on-a-full-measured-run",
          v == "ok", "verdict=%s" % v)


# ============================ H9 =========================================
def t_h9():
    reset_tmp()
    seed_state(all_done(), findings=[XSS])
    st, det = S._report_count_check(
        TARGET, {"validated": 0, "unvalidated": 1})
    check("H9-clean-all-done-still-ok",
          st == "ok" and "counts reconcile" in det,
          "%s :: %s" % (st, det))
    seed_state({s: ({"status": "done", "run_status": "complete"}
                   if s != "E" else
                   {"status": "done", "run_status": "running"})
                for s in STAGE_KEYS}, findings=[XSS])
    st, det = S._report_count_check(
        TARGET, {"validated": 0, "unvalidated": 1})
    check("H9-done-gate-plus-running-run-is-ok-partial-not-ok",
          st == "ok-partial" and "E" in det and "running" in det,
          "%s :: %s" % (st, det))
    # false-positive accounting: mismatch is degraded.
    seed_state(all_done(), findings=[dict(XSS, poc_status="false_positive")])
    st, det = S._report_count_check(
        TARGET, {"validated": 0, "unvalidated": 0,
                 "false_positive_human_reviewed": 0})
    check("H9-false-positive-count-mismatch-is-degraded",
          st == "degraded", "%s :: %s" % (st, det))


# ============================ S12 ========================================
def t_s12():
    det = D.deterministic_validate(
        "xss", XSS, {"status": 404, "body": "not found",
                     "marker": "<script>alert(1)</script>",
                     "url": "http://127.0.0.1:%d/moved" % PORT})
    check("S12-deterministic-XSS-on-404-is-inconclusive",
          det["result"] == "inconclusive" and "404" in det["reason"],
          str(det))
    det = D.deterministic_validate(
        "xss", XSS, {"status": 200, "body": "Results for: hi",
                     "marker": "<script>alert(1)</script>",
                     "url": "http://127.0.0.1:%d/search" % PORT})
    check("S12-deterministic-XSS-on-200-marker-absent-still-disproved",
          det["result"] == "disproved", str(det))
    out, reason = F.decide_revalidation_outcome(
        "disproved", "marker NOT reflected",
        markers_observed=0, markers_total=1, endpoint_status=404)
    check("S12-decide-disproved-plus-404-is-inconclusive",
          out == "inconclusive" and "404" in reason,
          "%s :: %s" % (out, reason))
    out, reason = F.decide_revalidation_outcome(
        "disproved", "marker NOT reflected",
        markers_observed=0, markers_total=1, endpoint_status=200)
    check("S12-decide-disproved-plus-200-still-resolved",
          out == "resolved", "%s :: %s" % (out, reason))


# ============================ S3 =========================================
def t_s3():
    reset_tmp()
    seed_state(all_done(), findings=[XSS])
    # Never classified -> attack traffic FAILS CLOSED (fixed 2026-11-29:
    # the old fail-open let attacks through with no classification).
    raw = S._verified_domain_check_scope(
        "http://127.0.0.1:%d/search?q=x" % PORT, "attack", TARGET)
    check("S3-never-classified-attack-fails-closed",
          raw.get("allowed") is False
          and raw.get("code") == "classification-missing",
          str(raw))
    # Classify, then delete the file mid-run -> fail closed.
    ok, _e = C.classify_domain(TMP, TARGET, "127.0.0.1", "Target")
    assert ok, "classify_domain failed"
    raw2 = S._verified_domain_check_scope(
        "http://127.0.0.1:%d/search?q=x" % PORT, "attack", TARGET)
    check("S3-classified-target-allowed",
          raw2.get("allowed") is True and raw2.get("code") == "ok",
          str(raw2))
    cpath = C.classification_path(TMP, TARGET)
    assert cpath.exists()
    cpath.unlink()
    raw3 = S._verified_domain_check_scope(
        "http://127.0.0.1:%d/search?q=x" % PORT, "attack", TARGET)
    check("S3-deleted-classification-fails-closed",
          raw3.get("allowed") is False
          and raw3.get("code") == "classification-vanished",
          str(raw3))
    raw4 = S._verified_domain_check_scope(
        "http://127.0.0.1:%d/" % PORT, "navigation", TARGET)
    check("S3-vanished-classification-fails-closed-for-navigation-too",
          raw4.get("allowed") is False
          and raw4.get("code") == "classification-vanished",
          str(raw4))
    # The marker survives the file (it lives in registries/).
    check("S3-seen-marker-survives-the-deleted-file",
          C.classification_was_seen(TMP, TARGET) is True, "")
    # get_scope_classification surfaces the warning.
    got = S.get_scope_classification(TARGET)
    check("S3-get_scope_classification-warns-vanished",
          "classification-vanished" in str(got.get("warning", "")),
          str(got.get("warning", "")))
    # H5-gap fix, minor note 1 (2026-11-29): the replay and
    # the revalidate_finding refusal carry the literal
    # machine-readable code, not just the prose reason.
    rep = S._replay_finding_proof(TARGET, XSS, {})
    check("S3-replay-refusal-carries-vanished-code",
          rep.get("ok") is False
          and rep.get("code") == "classification-vanished",
          str(rep)[:300])
    rj = S.revalidate_finding(
        TARGET, vuln_id=S._candidate_vuln_id(XSS), approved=True)
    check("S3-revalidate-refusal-carries-vanished-code",
          rj.get("status") == "refused"
          and rj.get("code") == "classification-vanished",
          str(rj)[:300])


# ============================ A8 =========================================
def t_a8():
    reset_tmp()
    seed_state(all_done(), findings=[XSS])
    # Old runs/ locations migrate to registries/ on first read.
    (TMP / "runs" / "validation-127_0_0_1.json").write_text(json.dumps(
        {"version": 1, "target": TARGET,
         "records": {"k1": {"vuln_id": "k1"}}}))
    (TMP / "runs" / "revalidation-127_0_0_1.json").write_text(json.dumps(
        {"version": 1, "target": TARGET,
         "records": {"k1": {"vuln_id": "k1", "status": "resolved",
                            "history": []}}}))
    (TMP / "runs" / "shields.json").write_text(json.dumps(
        {"version": 1, "shields": []}))
    val = D.load_validation(TMP, TARGET)
    reval = F.load_revalidation(TMP, TARGET)
    sh = F.load_shields(TMP)
    check("A8-old-validation-registry-migrates-to-registries",
          val.get("records", {}).get("k1", {}).get("vuln_id") == "k1"
          and D.validation_path(TMP, TARGET).exists()
          and not (TMP / "runs" / "validation-127_0_0_1.json").exists(),
          "new=%s old_gone=%s" % (
              D.validation_path(TMP, TARGET).exists(),
              not (TMP / "runs" / "validation-127_0_0_1.json").exists()))
    check("A8-old-revalidation-registry-migrates-to-registries",
          reval.get("records", {}).get("k1", {}).get("status") == "resolved"
          and F.revalidation_path(TMP, TARGET).exists()
          and not (TMP / "runs" / "revalidation-127_0_0_1.json").exists(),
          "")
    check("A8-old-shields-migrate-to-registries",
          isinstance(sh.get("shields"), list)
          and F.shields_path(TMP).exists()
          and not (TMP / "runs" / "shields.json").exists(),
          "")
    leftovers = D.list_leftovers(TMP)
    names = [Path(p["path"]).name for p in leftovers]
    check("A8-registries-are-never-listed-as-leftovers",
          not any(n.startswith(("validation-", "revalidation-"))
                  or n == "shields.json" for n in names),
          "leftovers=%s" % names)
    # New writes go straight to registries/.
    F.record_revalidation(TMP, TARGET, "k2", "t",
                          {"outcome": "active", "reason": "x"})
    check("A8-new-revalidation-writes-land-in-registries",
          F.revalidation_path(TMP, TARGET).exists()
          and not (TMP / "runs" / "revalidation-127_0_0_1.json").exists(),
          "")


# ============================ A3/A4/A5 ===================================
def t_dashboard():
    reset_tmp()
    seed_state(all_done(), findings=[XSS])
    # Manifest: stage C nuclei ran 912.8 s (wall), 14,065 templates
    # measured; stage B deepeye has no measured request actual.
    (TMP / "runs" / "manifest.jsonl").write_text("\n".join(json.dumps(r)
        for r in [
            {"stage": "C", "tool": "nuclei", "target": TARGET,
             "status": "ok", "wall_time_s": 912.8,
             "requests_expected": 15000, "requests_actual": None,
             "templates_run": 14065},
            {"stage": "B", "tool": "deepeye_scan", "target": TARGET,
             "status": "ok", "wall_time_s": 85.5,
             "requests_expected": 867, "requests_actual": None},
            {"stage": "A", "tool": "deterministic_probe", "target": TARGET,
             "status": "ok", "wall_time_s": 0.8,
             "requests_expected": 9, "requests_actual": 9}]) + "\n")
    dash = F.usage_dashboard_data(TMP, TARGET)
    check("A3-dashboard-stage-C-wall-uses-manifest-912s",
          abs(dash["per_stage"]["C"]["wall_time_s"] - 912.8) < 0.01
          and dash["per_stage"]["C"].get("wall_time_source") == "manifest",
          str(dash["per_stage"]["C"]))
    check("A3-dashboard-total-wall-includes-the-912s-run",
          dash["totals"]["wall_time_s"] >= 912.8,
          str(dash["totals"]["wall_time_s"]))
    check("A4-dashboard-templates_run-is-measured-14065",
          dash["totals"]["templates_run"] == 14065
          and "measured" in dash["totals"]["templates_note"],
          str(dash["totals"]["templates_note"]))
    check("A5-dashboard-actual-is-not-recorded-not-zero",
          dash["totals"]["requests_actual_measured"] == 9
          and dash["manifest_per_stage"]["B"]["requests_actual"] == 0
          and dash["manifest_per_stage"]["B"].get(
              "requests_actual_recorded") is False,
          str(dash["manifest_per_stage"].get("B")))
    # No measured templates at all -> derived, labelled.
    (TMP / "runs" / "manifest.jsonl").write_text(
        json.dumps({"stage": "C", "tool": "nuclei", "target": TARGET,
                    "status": "ok", "wall_time_s": 10,
                    "requests_expected": 15000}) + "\n")
    dash2 = F.usage_dashboard_data(TMP, TARGET)
    check("A4-dashboard-falls-back-to-derived-when-unmeasured",
          dash2["totals"]["templates_run"] == F.NUCLEI_TEMPLATES
          and "derived" in dash2["totals"]["templates_note"],
          str(dash2["totals"]["templates_note"]))


# ============================ BUG-1 (module) =============================
def t_bug1_args():
    cases = {
        "nuclei": "-u %s" % TARGET,
        "httpx": "-u %s" % TARGET,
        "katana": "-u %s" % TARGET,
        "sqlmap": "-u %s" % TARGET,
        "gobuster": "-u %s" % TARGET,
        "ffuf": "-u %s/FUZZ" % TARGET.rstrip("/"),
        "nikto": "-h %s" % TARGET,
        "subfinder": "-d 127.0.0.1",
        "amass": "enum -d 127.0.0.1",
        "rustscan": "-a 127.0.0.1",
        "wpscan": "--url %s" % TARGET,
        "arjun": "-u %s" % TARGET,
        "openssl": "-connect 127.0.0.1:18080" if False else None,
        "nmap": "",
        "masscan": "",
        "whatweb": "",
        "wafw00f": "",
        "testssl.sh": "",
    }
    for tool, want in cases.items():
        if tool == "openssl":
            got = S._tool_target_arg(tool, "https://example.com:8443/", "")
            check("BUG-1-target-arg-openssl",
                  got == "-connect example.com:8443", "got=%r" % got)
            continue
        got = S._tool_target_arg(tool, TARGET, "")
        check("BUG-1-target-arg-%s" % tool, got == want,
              "got=%r want=%r" % (got, want))
    check("BUG-1-dalfox-takes-url-subcommand",
          S._dalfox_target_arg(TARGET, "") == "url %s" % TARGET, "")
    check("BUG-1-dalfox-keeps-explicit-mode",
          S._dalfox_target_arg(TARGET, "url") == TARGET, "")
    check("BUG-1-explicit-u-is-never-duplicated",
          S._tool_target_arg("nuclei", TARGET,
                             "-u http://127.0.0.1:18767") == "", "")
    check("BUG-1-templates-loaded-parsed",
          S._parse_templates_loaded(
              {"output": "[INF] Templates loaded: 14,065 (and 3 skipped)"})
          == 14065, "")
    check("BUG-1-templates-loaded-v311-format-parsed",
          S._parse_templates_loaded(
              {"stderr": "[INF] Templates loaded for current scan: "
                         "14,065\n[INF] Targets loaded: 1"})
          == 14065, "")
    check("BUG-1-templates-loaded-absent-is-None",
          S._parse_templates_loaded({"output": "no results"}) is None, "")


# ============================ A7 + item 18 ===============================
def t_deepeye_filter():
    reset_tmp()
    seed_state(all_done(), findings=[XSS])
    e1 = mk_finding("Open Port 22", "127.0.0.1:22", "info", cat="Open Port")
    e1["payload"] = "22"
    e2 = mk_finding("Open Port 18080", "127.0.0.1:18767", "info",
                    cat="Open Port")
    e2["payload"] = "18767"
    e3 = mk_finding("XSS here", "http://127.0.0.1:18767/search", "high",
                    cat="xss", param="q", payload="<script>")
    e4 = mk_finding("Other host port", "10.9.9.9:5432", "info",
                    cat="Open Port")
    dup = dict(XSS)
    kept, dups, dropped = S._deepeye_import_filter(
        [e1, e2, e3, e4, dup, dict(e3)], TARGET)
    check("18-open-port-on-non-target-port-dropped",
          not any(k.get("finding") == "Open Port 22" for k in kept)
          and any(d["title"] == "Open Port 22" for d in dropped),
          "kept=%s dropped=%s" % (
              [k.get("finding") for k in kept],
              [d["title"] for d in dropped]))
    check("18-open-port-on-target-port-kept",
          any(k.get("finding") == "Open Port 18080" for k in kept),
          "kept=%s" % [k.get("finding") for k in kept])
    check("18-off-host-finding-dropped",
          not any(k.get("finding") == "Other host port" for k in kept),
          "kept=%s" % [k.get("finding") for k in kept])
    check("A7-exact-duplicates-skipped-on-import",
          dups == 2, "dups=%d (existing XSS + in-batch XSS)" % dups)
    check("A7-new-finding-kept",
          any(k.get("finding") == "XSS here" for k in kept),
          "kept=%s" % [k.get("finding") for k in kept])


# ============================ A6 =========================================
def t_a6():
    reset_tmp()
    seed_state(all_done(), findings=[XSS])
    # The generator is located relative to this file (repo report/ dir, or
    # next to the modules for the staging layout; VERDICT_GENERATOR
    # overrides). A unified-mcp copied alone has no generator: say so and
    # skip, rather than failing on a path that was never going to exist.
    _gen = find_report_generator()
    if _gen is None:
        print("SKIP A6 generator-dependent check: no report/generate_report.py "
              "found (set VERDICT_GENERATOR to run it)")
        return
    gen = str(_gen)
    reval_path = TMP / "registries" / "revalidation-127_0_0_1.json"
    reval_path.parent.mkdir(parents=True, exist_ok=True)
    vid = S._candidate_vuln_id(XSS)
    reval_path.write_text(json.dumps({
        "version": 1, "target": TARGET,
        "records": {vid: {
            "vuln_id": vid, "finding": XSS["finding"],
            "status": "resolved", "closed": True,
            "closed_reason": "closed after fix",
            "history": [{"attempt": 1, "outcome": "active",
                         "reason": "reproduced"},
                        {"attempt": 2, "outcome": "resolved",
                         "reason": "marker NOT reflected",
                         "ts": "2026-11-29T00:00:00Z"}],
            "latest": {"attempt": 2, "outcome": "resolved",
                       "reason": "marker NOT reflected",
                       "ts": "2026-11-29T00:00:00Z"},
            "updated_at": "2026-11-29T00:00:00Z"}}}))
    outdir = TMP / "reports"
    res = subprocess.run(
        [sys.executable, gen, "--findings", str(TMP / "findings.json"),
         "--target", TARGET,
         "--stage-state", str(TMP / "stages_state.json"),
         "--revalidation-registry", str(reval_path),
         "--out-dir", str(outdir)],
        capture_output=True, text=True, timeout=120)
    summ = {}
    for line in (res.stdout or "").splitlines():
        if line.startswith("REPORT_JSON:"):
            summ = json.loads(line[len("REPORT_JSON:"):])
    html = ""
    if summ.get("report_path"):
        html = Path(summ["report_path"]).read_text(errors="replace")
    check("A6-report-surfaces-Resolved-outcome",
          "Resolved" in html and "Revalidation (Phase 5)" in html,
          "resolved_in_html=%s row=%s rc=%s"
          % ("Resolved" in html, "Revalidation (Phase 5)" in html,
             res.returncode))
    check("A6-report-summary-carries-revalidation-counts",
          summ.get("revalidation", {}).get("resolved") == 1
          and summ.get("revalidation", {}).get("closed") == 1,
          str(summ.get("revalidation")))
    check("A6-report-still-shows-validated-finding",
          XSS["finding"] in html, "")


def main():
    srv = start_fixture()
    print("fixture on %d" % PORT)
    try:
        t_h2()
        t_h5()
        t_h9()
        t_s12()
        t_s3()
        t_a8()
        t_dashboard()
        t_bug1_args()
        t_deepeye_filter()
        t_a6()
        asyncio.run(mcp_probe())
    finally:
        srv.shutdown()
    print("test_dryrun_fixes done: %d passed, %d failed"
          % (passed, failed))
    return 0 if failed == 0 else 1


# ============================ MCP-probe section ==========================
# Live tool-level checks via a stdio MCP client against the server.py
# in this same tree (so the suite tests the deployed copy, wherever
# the tree is deployed -- fixwork or live).

from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

SERVER_PY = str(Path(__file__).resolve().parent.parent / "server.py")
MCP_ENV = {"PIPELINE_DIR": str(TMP),
           "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": os.environ.get("HOME", "")}


def _text(res):
    return (res.content[0].text if res.content
            and hasattr(res.content[0], "text") else str(res.content))


def _j(res):
    return json.loads(_text(res))


async def _wait_fixture():
    for _ in range(50):
        try:
            c = http.client.HTTPConnection(HOST, PORT, timeout=2)
            c.request("GET", "/login")
            if c.getresponse().status == 200:
                c.close()
                return True
        except Exception:
            time.sleep(0.1)
    return False


async def mcp_probe():
    global passed, failed
    if not await _wait_fixture():
        check("fixture-answers", False, "fixture did not answer on %d"
              % PORT)
        return
    params = StdioServerParameters(command=HEXPY, args=[SERVER_PY],
                                   env=MCP_ENV)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = [t.name for t in tools.tools]
            check("mcp-91-tools-listed-live (current contract)", len(names) == 91,
                  "got %d" % len(names))

            # ---- H5: mark_stage_done refuses a bare 0/0 A record ----
            reset_tmp()
            seed_state({"A": {"status": "pending",
                              "run_status": "running",
                              "progressCounters": {
                                  "templates_executed": 0}}})
            fd = json.loads((TMP / "findings.json").read_text())
            fd["runs"] = [{
                "stage": "A", "tool": "redamon_recon", "target": TARGET,
                "command": "recon (fixture)", "status": "completed",
                "ts": _run_ts(),
                "summary": "RedAmon recon completed (project fx, "
                           "imported 0 new unvalidated candidate(s) "
                           "from triage, 0 triage findings total)."}]
            (TMP / "findings.json").write_text(json.dumps(fd))
            r = _j(await session.call_tool(
                "mark_stage_done", {"stage": "A", "approved": True}))
            check("H5-mark_stage_done-A-refuses-bare-zero-record",
                  r.get("status") == "refused"
                  and "coverage" in str(r.get("reason", "")).lower(),
                  str(r)[:300])
            # A liveness record IS coverage -> the same call passes.
            fd["runs"] = [{
                "stage": "A", "tool": "deterministic_probe",
                "target": TARGET, "command": "liveness probe",
                "status": "ok", "ts": _run_ts(),
                "summary": "liveness probe: 8/9 live (9 requests, 0.8s)"}]
            (TMP / "findings.json").write_text(json.dumps(fd))
            r = _j(await session.call_tool(
                "mark_stage_done", {"stage": "A", "approved": True}))
            check("H5-mark_stage_done-A-ok-with-a-liveness-record",
                  r.get("status") in ("ok", "ok-partial"),
                  str(r)[:300])

            # ---- H5 residual live: C sweep record + manifest row,
            # no templates_run measured -> mark_stage_done refuses.
            reset_tmp()
            seed_state({"A": {"status": "done", "run_status": "complete"},
                        "B": {"status": "done", "run_status": "complete"},
                        "C": {"status": "pending",
                              "run_status": "running"}})
            fd = json.loads((TMP / "findings.json").read_text())
            fd["runs"] = [{"stage": "C", "tool": "hexstrike_tool",
                           "target": TARGET, "command": "nuclei sweep",
                           "status": "completed",
                           "summary": "nuclei sweep completed"}]
            (TMP / "findings.json").write_text(json.dumps(fd))
            (TMP / "runs" / "manifest.jsonl").write_text(json.dumps(
                {"tool": "hexstrike_tool", "serving_stage": "C",
                 "target": TARGET, "status": "ok",
                 "command": "nuclei -u " + TARGET,
                 "wall_time_s": 12.5}) + "\n")
            r = _j(await session.call_tool(
                "mark_stage_done", {"stage": "C", "approved": True}))
            st = json.loads((TMP / "stages_state.json").read_text())
            check("H5-live-mark_stage_done-C-refuses-unmeasured-sweep",
                  r.get("status") == "refused"
                  and st["stages"]["C"].get("status") != "done",
                  str(r)[:300])

            # ---- S1: bulk probe over both budgets -> refused, 0 sent
            reset_tmp()
            used = {"A": 60000, "B": 60000, "C": 59500, "D": 60000,
                    "E": 60000, "F": 60000, "G": 60000}
            seed_state({s: {"status": "done", "run_status": "complete",
                            "budget_used": {"requests": used[s]}}
                        for s in "ABCDEFG"} |
                       {"C": {"status": "pending", "run_status": "running",
                              "budget_used": {"requests": 59500}}})
            seen_before = len(SEEN)
            eps = json.dumps([{"path": "/p%d" % i, "method": "GET"}
                              for i in range(700)])
            r = _j(await session.call_tool(
                "deterministic_probe",
                {"target": TARGET, "stage": "C", "approved": True,
                 "endpoints": eps}))
            check("S1-bulk-probe-over-both-budgets-refused",
                  r.get("status") == "cap_exceeded_needs_decision"
                  and isinstance(r.get("budget_refusals"), list)
                  and len(r.get("budget_refusals", [])) >= 2,
                  str(r)[:400])
            check("S1-refusal-names-both-caps",
                  "stage" in str(r.get("reason", "")).lower()
                  and "run" in str(r.get("reason", "")).lower(),
                  str(r.get("reason", ""))[:300])
            check("S1-zero-requests-sent-on-budget-refusal",
                  len(SEEN) == seen_before,
                  "seen %d -> %d" % (seen_before, len(SEEN)))

            # ---- S7: re-logged-in session is persisted ----
            reset_tmp()
            seed_state(all_done(), findings=[XSS])
            store_app("alice", "wonderland")
            save_prompt()
            r = _j(await session.call_tool(
                "auth_verify", {"target": TARGET, "role": "USER", "approved": True}))
            check("S7-auth_verify-creates-a-session",
                  r.get("status") == "ok"
                  and TC.load_replay_session(TARGET) is not None,
                  str(r)[:300])
            old = TC.load_replay_session(TARGET) or {}
            old_cookie = (old.get("cookie") or "")
            r = _j(await session.call_tool(
                "deterministic_probe",
                {"target": TARGET, "path": "/protected", "method": "GET",
                 "stage": "E", "approved": True}))
            check("S7-probe-with-live-session-200",
                  r.get("status") == "ok"
                  and r.get("status_code") == 200,
                  str(r)[:300])
            FX["sessions"].clear()  # the session dies server-side
            r = _j(await session.call_tool(
                "deterministic_probe",
                {"target": TARGET, "path": "/protected", "method": "GET",
                 "stage": "E", "approved": True}))
            new = TC.load_replay_session(TARGET) or {}
            new_cookie = (new.get("cookie") or "")
            check("S7-probe-after-expiry-still-200-via-relogin",
                  r.get("status") == "ok"
                  and r.get("status_code") == 200,
                  str(r)[:300])
            check("S7-relogged-in-session-persisted",
                  bool(new_cookie) and new_cookie != old_cookie
                  and "re-login" in str(r.get("auth_note", "")),
                  "old=%s new=%s note=%s"
                  % (old_cookie[:30], new_cookie[:30],
                     r.get("auth_note", "")))

            # ---- Cosmetic: refused shield -> "refused" ----
            vid = S._candidate_vuln_id(XSS)
            r = _j(await session.call_tool(
                "record_shield",
                {"target": TARGET, "vuln_id": vid,
                 "shield_type": "waf-rule", "description": "block xss",
                 "expires_days": 100, "approved": True}))
            check("cosmetic-refused-shield-returns-refused",
                  r.get("status") == "refused"
                  and "expires_days" in str(r.get("reason", "")),
                  str(r)[:300])

            # ---- BUG-1: live httpx sends real requests; nuclei -u ----
            reset_tmp()
            seed_state({"A": {"status": "done", "run_status": "complete"},
                        "B": {"status": "done", "run_status": "complete"},
                        "C": {"status": "pending",
                              "run_status": "running"}})
            # Attack traffic is fail-closed: the fixture host must be
            # classified Target first (a human classification step).
            cls = _j(await session.call_tool(
                "classify_scope_domain",
                {"target": TARGET, "domain": "127.0.0.1",
                 "classification": "Target", "approved": True}))
            check("BUG-1-fixture-classified-target",
                  cls.get("status") == "ok", str(cls)[:200])
            seen_before = len([s for s in SEEN if s[1] == "/login"])
            r = _j(await session.call_tool(
                "hexstrike_tool",
                {"tool": "httpx", "target": TARGET, "approved": True}))
            hit_login = len([s for s in SEEN if s[1] == "/login"]) \
                > seen_before
            check("BUG-1-live-httpx-hits-the-fixture",
                  r.get("status") in ("ok", "complete-at-budget")
                  and hit_login,
                  "status=%s login_hits=%s result=%s"
                  % (r.get("status"), hit_login, str(r)[:300]))
            r = _j(await session.call_tool(
                "hexstrike_tool",
                {"tool": "nuclei", "target": TARGET, "approved": False}))
            prop = str(r.get("command", "")) + str(r)
            _root = S._nuclei_scan_target(TARGET)
            check("BUG-1-nuclei-proposal-passes-target-with--u",
                  (("-u %s" % _root) in prop or ("-u %s" % TARGET) in prop)
                  and "nuclei" in prop.lower(),
                  prop[:300])

            # ---- BUG-2: pause fences an in-flight completion ----
            reset_tmp()
            seed_state({"A": {"status": "done", "run_status": "complete"},
                        "B": {"status": "pending",
                              "run_status": "running"}})
            # start_run's readiness preflight needs auth status known.
            store_app("alice", "wonderland")
            save_prompt()
            _av = _j(await session.call_tool(
                "auth_verify", {"target": TARGET, "role": "USER", "approved": True}))
            check("BUG-2-auth_verify-ok-for-readiness",
                  _av.get("status") == "ok"
                  and _av.get("states", {}).get("app:USER") == "Success",
                  str(_av)[:300])
            r = _j(await session.call_tool(
                "start_run", {"target": TARGET, "approved": True}))
            sid = (r.get("session_id") or ""
                   or (r.get("session") or {}).get("session_id") or "")
            check("BUG-2-start_run-ok", r.get("status") == "ok"
                  and bool(sid), str(r)[:200])
            r = _j(await session.call_tool(
                "pause_run", {"session_id": sid, "approved": True}))
            check("BUG-2-pause-ok-with-B-running",
                  r.get("status") == "ok"
                  and "B" in (r.get("paused_stages") or []),
                  str(r)[:300])
            # The in-flight tool completes while paused.
            S.set_stage_status("B", "done", run_status="complete",
                               how="deepeye_scan (in-flight)",
                               reason="scan finished while paused")
            st_now = S.load_stage_state()
            held = (TMP / "runs" /
                    ("paused-completions-%s.json" % sid))
            check("BUG-2-in-flight-completion-is-held-not-applied",
                  st_now["stages"]["B"]["status"] == "pending"
                  and st_now["stages"]["B"]["run_status"] == "paused"
                  and held.exists(),
                  "B=%s held_exists=%s"
                  % (st_now["stages"]["B"], held.exists()))
            r = _j(await session.call_tool(
                "resume_run", {"session_id": sid, "approved": True}))
            st_after = S.load_stage_state()
            check("BUG-2-resume-succeeds-and-applies-the-held-completion",
                  r.get("status") == "ok"
                  and any(isinstance(d, dict)
                          and d.get("stage") == "B"
                          for d in (r.get("held_completions_applied")
                                    or []))
                  and st_after["stages"]["B"]["status"] == "done"
                  and st_after["stages"]["B"]["run_status"] == "complete",
                  "resume=%s B=%s"
                  % (str(r)[:200], st_after["stages"]["B"]))
            # Clean between-calls pause/resume still works.
            r = _j(await session.call_tool(
                "pause_run", {"session_id": sid, "approved": True}))
            r2 = _j(await session.call_tool(
                "resume_run", {"session_id": sid, "approved": True}))
            check("BUG-2-clean-pause-resume-still-works",
                  r.get("status") == "ok" and r2.get("status") == "ok",
                  "pause=%s resume=%s" % (r.get("status"),
                                          r2.get("status")))

            # ---- A1: dry_run counts the real plan tasks ----
            reset_tmp()
            seed_state(all_done(), findings=[XSS])
            plan = {"version": 1, "target": TARGET,
                    "managed_tasks": [
                        {"id": "managed-sqli", "timeout_seconds": 1800},
                        {"id": "managed-xss", "timeout_seconds": 1200},
                        {"id": "managed-idor", "timeout_seconds": 900}],
                    "guided_tasks": [
                        {"id": "guided-1", "timeout_seconds": 600},
                        {"id": "guided-2", "timeout_seconds": 600}]}
            (C.plan_path(TMP, TARGET)).write_text(json.dumps(plan))
            r = _j(await session.call_tool("dry_run", {"target": TARGET}))
            checks = (r.get("checks") or [])
            pt = next((c for c in checks
                       if c.get("check") == "plan_timeouts"), {})
            check("A1-dry_run-plan_timeouts-counts-real-tasks",
                  pt.get("status") == "pass"
                  and "5 plan tasks" in str(pt.get("detail", "")),
                  str(pt))

            # ---- S12 live: revalidate a finding whose endpoint moved
            reset_tmp()
            moved = mk_finding("Reflected XSS on /moved",
                               "http://127.0.0.1:%d/moved" % PORT, "high",
                               poc="validated", param="q", cat="xss",
                               payload="<script>alert(1)</script>")
            seed_state(all_done(), findings=[moved])
            r = _j(await session.call_tool(
                "revalidate_finding",
                {"target": TARGET,
                 "vuln_id": S._candidate_vuln_id(moved),
                 "approved": True}))
            check("S12-live-revalidate-on-moved-endpoint-inconclusive",
                  r.get("outcome") == "inconclusive"
                  and "404" in str(r.get("reason", "")),
                  str(r)[:400])

            # ---- S3 live: revalidate with a vanished
            # classification refuses with the literal code.
            reset_tmp()
            van = mk_finding("Reflected XSS on /search",
                             "http://127.0.0.1:%d/search" % PORT, "high",
                             poc="validated", param="q", cat="xss",
                             payload="<script>alert(1)</script>")
            seed_state(all_done(), findings=[van])
            okc, _e = C.classify_domain(TMP, TARGET, "127.0.0.1",
                                        "Target")
            assert okc, "classify_domain failed (live S3)"
            C.classification_path(TMP, TARGET).unlink()
            r = _j(await session.call_tool(
                "revalidate_finding",
                {"target": TARGET,
                 "vuln_id": S._candidate_vuln_id(van),
                 "approved": True}))
            check("S3-live-revalidate-vanished-code",
                  r.get("status") == "refused"
                  and r.get("code") == "classification-vanished",
                  str(r)[:400])


if __name__ == "__main__":
    sys.exit(main())
