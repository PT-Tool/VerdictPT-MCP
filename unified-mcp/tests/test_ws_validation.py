#!/usr/bin/env python3
"""WS-VALID (Phase 4) tests: validation layers, evidence hygiene, collaborator
path, velocity reservation, prove taxonomy, coverage data, gated view.

Runs offline. Every fixture is a local HTTP server on 127.0.0.1 with port 0
(no real host is contacted). Each run uses its own temp PIPELINE_DIR, so the
live state files are never touched.
Usage: <hexstrike venv python> -I tests/test_ws_validation.py
"""
import http.server
import json
import os
import sys
import threading
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
MCP_DIR = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(MCP_DIR))

from _harness import new_run_dir  # noqa: E402

TMP = new_run_dir("verdict-ws-valid-")
os.environ["PIPELINE_DIR"] = str(TMP)  # degraded.py reads this at import

import discovery_validation as D  # noqa: E402

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS: " + name)
    else:
        failed += 1
        print("FAIL: " + name + "  :: " + str(detail)[:300])


# ----------------------------------------------------------- local fixture
class _App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        body = b"not found"
        status = 404
        if u.path == "/xss":
            body = ("<html><body>search: %s</body></html>"
                    % q.get("q", [""])[0]).encode()
            status = 200
        elif u.path == "/sqli":
            val = q.get("id", ["1"])[0]
            if "'" in val:
                body = b"You have an error in your SQL syntax near ''' at line 1"
            else:
                body = b"row 1: alice"
            status = 200
        elif u.path == "/ssrf":
            target = q.get("url", [""])[0]
            try:
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({}))
                opener.open(target, timeout=5).read()
            except Exception:
                pass
            body = b"fetched"
            status = 200
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _App)
_srv.daemon_threads = True
threading.Thread(target=_srv.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d" % _srv.server_address[1]
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def probe(url):
    """Deterministic probe: one GET, recorded as status/headers/body/url."""
    try:
        with _OPENER.open(url, timeout=10) as r:
            return {"status": r.status,
                    "headers": {k.lower(): v for k, v in r.headers.items()},
                    "body": r.read().decode("utf-8", "replace"), "url": url}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "headers": {}, "body": "", "url": url}


# ------------------------------------------------ 1. specialists + sheets
for cls in D.VULN_CLASSES:
    n = len(D.ASSERTIONS.get(cls, []))
    check("#4 assertion sheet for %s has 2-4 assertions" % cls,
          2 <= n <= 4, n)
aud = D.auditor_for("sqli")
check("#2 specialist pass is data: prompt, toolset, stop criterion, assertions",
      bool(aud["prompt"]) and aud["toolset"] and aud["stop_criterion"]
      and aud["assertions"] == ["sqli-A1", "sqli-A2"], aud)

# ------------------------------------------- 2. deterministic-first (#10)
ass_ok = D.assertion_validate("sqli", {
    "sqli-A1": {"difference": True, "detail": "row count changed"},
    "sqli-A2": {"control_result": "row 1", "injected_result": "error"}})
check("assertion proofs satisfy the sqli sheet", ass_ok["all_satisfied"],
      ass_ok)
rec_no_llm = {"deterministic": {"result": "proven"},
              "assertions": ass_ok,
              "prove": {"evidence_level": "proven"}}
c = D.compute_confidence(rec_no_llm)
check("#10 LLM is OPTIONAL: deterministic + assertions + proven prove validates",
      c["validation_status"] == "validated" and c["confidence"] == "high", c)
rec_no_prove = dict(rec_no_llm, prove={"evidence_level": "observed"})
c2 = D.compute_confidence(rec_no_prove)
check("prove must be proven: observed prove does not validate",
      c2["validation_status"] == "not validated yet", c2)
c3 = D.compute_confidence({"deterministic": {"result": "not-applicable",
                                             "by_design": True},
                           "assertions": ass_ok,
                           "prove": {"evidence_level": "proven"}})
check("no-check class (auth) validates by design with assertions + prove",
      c3["validation_status"] == "validated", c3)
c4 = D.compute_confidence({"deterministic": {"result": "not-applicable"},
                           "assertions": ass_ok,
                           "prove": {"evidence_level": "proven"}})
check("not-applicable WITHOUT by_design does not validate",
      c4["validation_status"] != "validated", c4)
orig = D.VULN_CLASSES["xss"]["deterministic"]
D.VULN_CLASSES["xss"]["deterministic"] = "no-such-check"
dv = D.deterministic_validate("xss", {}, {"marker": "m", "body": "m"})
D.VULN_CLASSES["xss"]["deterministic"] = orig
check("named-but-unimplemented check is inconclusive, never not-applicable",
      dv["result"] == "inconclusive", dv)
check("unknown class with no check is not-applicable BY DESIGN",
      D.deterministic_validate("nope", {}, {})["result"] == "not-applicable"
      and D.deterministic_validate("nope", {}, {}).get("by_design") is True)
check("unknown class now has a 2-assertion sheet",
      len(D.ASSERTIONS["unknown"]) == 2)

# ---------------------------------------------------- 3. SSRF attribution
tok = "collab-test1234abcd5678"
cb_remote_other = {"token": tok, "callbacks": [
    {"path": "/" + tok, "query": "", "client": "198.51.100.9"}]}
ssrf_ev = {"status": 200, "body": "fetched", "url": BASE + "/ssrf",
           "server_ip": "203.0.113.7"}
d_other = D.deterministic_validate("ssrf", {}, ssrf_ev, cb_remote_other)
check("SSRF: a callback from a non-target source is ignored",
      d_other["result"] == "inconclusive", d_other)
cb_remote_ok = {"token": tok, "callbacks": [
    {"path": "/" + tok, "query": "", "client": "203.0.113.7"}]}
d_ok = D.deterministic_validate("ssrf", {}, ssrf_ev, cb_remote_ok)
check("SSRF: a callback from the target address proves it",
      d_ok["result"] == "proven" and d_ok["evidence"]["source_verified"],
      d_ok)
d_legacy = D.deterministic_validate("ssrf", {}, {"status": 200, "body": "x",
                                                 "url": BASE},
                                    cb_remote_ok)
check("SSRF without a probe-supplied address is proven but source-unverified",
      d_legacy["result"] == "proven"
      and d_legacy["evidence"]["source_verified"] is False, d_legacy)
c_unv = D.compute_confidence({"deterministic": d_legacy,
                              "assertions": ass_ok,
                              "prove": {"evidence_level": "proven"}})
check("unverified SSRF source cannot validate a finding",
      c_unv["validation_status"] == "not validated yet", c_unv)
d_loop = D.deterministic_validate(
    "ssrf", {}, dict(ssrf_ev, server_ip="127.0.0.1"),
    {"token": tok, "callbacks": [{"path": "/" + tok, "client": "127.0.0.1"}]})
check("same-host target: loopback callback is inconclusive (self-callback)",
      d_loop["result"] == "inconclusive"
      and "same-host" in d_loop["reason"], d_loop)

# ----------------------------------------------- 4. collaborator (#11)
PDIR = TMP / "collab"
PDIR.mkdir(parents=True, exist_ok=True)
RUN = "ws-valid-run-1"
mint = D.mint_collaborator_token(PDIR, RUN)
started = D.start_collaborator_listener(PDIR, RUN)
check("collaborator listener starts on loopback, ephemeral port",
      started.get("running") and started.get("port"), started)
urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
    "http://127.0.0.1:%d/%s" % (started["port"], mint["token"]), timeout=5
).read()
D.stop_collaborator_listener(RUN)   # hits must survive the stop
cbs = D.collaborator_callbacks(PDIR, RUN)
hit = [c for c in cbs["callbacks"] if mint["token"] in c.get("path", "")]
check("collaborator hit persisted across listener stop (was lost before)",
      len(hit) == 1 and hit[0].get("client") == "127.0.0.1", cbs)
bare = D.record_collaborator_callback(PDIR, RUN, {"token": mint["token"]})
check("external callback without source/service is refused",
      not bare["ok"], bare)
ext = D.record_collaborator_callback(
    PDIR, RUN, {"token": mint["token"], "source": "oast-svc",
                "client": "203.0.113.7"})
check("external callback with source is recorded with its client address",
      ext["ok"] and ext["callback"].get("client") == "203.0.113.7", ext)

# ----------------------------------------------- 5. velocity atomicity (#24)
VDIR = TMP / "vel"
r1 = D.reserve_velocity(VDIR, "R", 6, cap_override=10, now=1000.0)
r2 = D.reserve_velocity(VDIR, "R", 6, cap_override=10, now=1000.0)
check("reserve_velocity records only what the cap allows",
      r1["allowed"] and not r2["allowed"] and r2["count"] == 6, (r1, r2))
slots, lock = [], threading.Lock()


def _grab():
    r = D.reserve_velocity(VDIR, "C", 1, cap_override=10, now=2000.0)
    with lock:
        slots.append(r["allowed"])


ths = [threading.Thread(target=_grab) for _ in range(30)]
for t in ths:
    t.start()
for t in ths:
    t.join()
check("concurrent reservations never exceed the cap (exactly 10 of 30)",
      sum(1 for s in slots if s) == 10, sum(1 for s in slots if s))

# ------------------------------------------- 6. atomic JSON writes (H-new)
JP = TMP / "concurrent.json"


def _writer(i):
    for k in range(20):
        D._write_json(JP, {"writer": i, "k": k, "pad": "x" * 2000})


ws = [threading.Thread(target=_writer, args=(i,)) for i in range(12)]
for t in ws:
    t.start()
for t in ws:
    t.join()
try:
    parsed = json.loads(JP.read_text())
    ok_json = isinstance(parsed, dict) and "writer" in parsed
except Exception as exc:
    ok_json, parsed = False, str(exc)
check("concurrent writers never leave a corrupt JSON file", ok_json, parsed)

# ----------------------------------------------- 7. failure taxonomy (R11)
check("transient: timeout wording with 4000 ms still retries (no 400 match)",
      D.classify_failure("timed out after 4000 ms")["cause"] == "transient")
check("transient: 'connection refused by peer' retries (was unreachable)",
      D.classify_failure("connection refused by peer")["cause"] == "transient")
check("terminal kept: 'connection refused' does not retry",
      D.classify_failure("connection refused")["retry"] is False)
check("terminal kept: 401 unauthorized",
      D.classify_failure("401 unauthorized")["cause"] == "terminal")
check("a number inside a longer number is not a status code",
      D.classify_failure("reply size 14030 bytes, unknown")["cause"]
      == "terminal")

# ----------------------------------------------- 8. redaction (#5)
SECRET_HDR = "Q2FwYXQtU0VDUkVU"
cmd = ('curl -s -H "Authorization: Basic %s" -b "session=TOPSECRET123" '
       '-u admin:hunter2 "http://user:pass@127.0.0.1/x?token=ABCSECRET99"'
       % SECRET_HDR)
red = D.redact_secrets(cmd)
for leak in (SECRET_HDR, "TOPSECRET123", "hunter2", "pass@", "ABCSECRET99"):
    check("redaction removes %r" % leak[:12], leak not in red, red)
check("redaction keeps the command shape", "curl -s -H" in red, red)
tokv = "Bearer eyJhbGciOiJIUzI1NiJ9SECRETTOKEN"
check("Bearer tokens are masked", "SECRETTOKEN" not in D.redact_secrets(tokv))
finding_s = {"stage": "E", "tool": "deterministic_probe", "target": BASE,
             "finding": "Reflected XSS", "category": "xss",
             "severity": "high", "url": BASE + "/xss",
             "poc": {"commands": [cmd],
                     "output": "Set-Cookie: sid=SIDSECRET77; path=/"},
             "evidence": {"request": {"headers": {
                 "Authorization": "Basic REQSECRET55"}}}}
rec_v = {"deterministic": {"result": "proven"},
         "llm": {"verdict": "exploitable"}, "assertions": ass_ok,
         "prove": {"evidence_level": "proven"}}
script = D.build_verification_script(finding_s, rec_v)
check("verification script carries no credential",
      not any(s in script for s in (SECRET_HDR, "TOPSECRET123", "hunter2",
                                    "ABCSECRET99")), script[:300])
pkg = D.evidence_package(TMP, BASE, finding_s, record=rec_v)
pkg_text = json.dumps(pkg)
check("evidence package carries no credential (command, output, request)",
      not any(s in pkg_text for s in (SECRET_HDR, "TOPSECRET123",
                                      "SIDSECRET77", "REQSECRET55")),
      pkg_text[:300])

# ------------------------------------------- 9. minimal-impact PoC (#24)
check("minimal PoC (single GET) passes policy",
      D.poc_policy_check({"commands": ["curl -s '%s/xss?q=x'" % BASE]})["ok"])
check("PoC with DELETE is refused",
      not D.poc_policy_check({"commands": ["curl -X DELETE http://x/y"]})["ok"])
check("PoC with sqlmap OS shell is refused",
      not D.poc_policy_check({"commands": ["sqlmap -u http://x --os-shell"]})["ok"])
check("PoC with a POST is refused unless allow_post",
      not D.poc_policy_check({"commands": ["curl -d a=b http://x"]})["ok"]
      and D.poc_policy_check({"commands": ["curl -d a=b http://x"],
                              "allow_post": True})["ok"])
check("PoC with more than 3 commands is refused",
      not D.poc_policy_check({"commands": ["curl http://x"] * 4})["ok"])
check("PoC declaring more requests than the budget is refused",
      not D.poc_policy_check({"commands": ["curl http://x"],
                              "requests": 50})["ok"])
check("PoC with rm -rf is refused",
      not D.poc_policy_check({"commands": ["rm -rf /tmp/x"]})["ok"])

# ----------------------------------------- 10. prove budget + taxonomy (H10)
check("prove budget refuses before any request when it would overflow",
      not D.prove_budget_check(3, used=8)["allowed"])
check("prove budget allows a request inside budget",
      D.prove_budget_check(10, used=0)["allowed"])
check("prove taxonomy: proven", D.prove_failure_code(
    [{"status": 200, "body": "m"}],
    {"evidence_level": "proven"})["code"] == "proven")
check("prove taxonomy: scope refusal",
      D.prove_failure_code([{"error": "target out-of-scope"}],
                           {"evidence_level": "not-established"})["code"]
      == "scope-refused")
check("prove taxonomy: timeout", D.prove_failure_code(
    [{"error": "request timed out"}],
    {"evidence_level": "not-established"})["code"] == "step-timeout")
check("prove taxonomy: auth missing", D.prove_failure_code(
    [{"status": 403, "body": ""}],
    {"evidence_level": "inferred", "markers_observed": []})["code"]
      == "auth-missing")
check("prove taxonomy: environment mismatch (404)", D.prove_failure_code(
    [{"status": 404, "body": ""}],
    {"evidence_level": "inferred", "markers_observed": []})["code"]
      == "environment-mismatch")
check("prove taxonomy: no steps", D.prove_failure_code(
    [], {"evidence_level": "not-established"})["code"] == "no-steps")
check("prove taxonomy: budget exhausted",
      D.prove_failure_code([{"status": 200, "body": "x"}],
                           {"evidence_level": "inferred",
                            "markers_observed": []},
                           budget_used=11)["code"] == "budget-exhausted")

# -------------------------------------------- 11. coverage data (#25)
STATES = {"stages": {"A": {"status": "done", "reason": ""},
                     "B": {"status": "pending"},
                     "C": {"status": "done"},
                     "D": {"status": "na", "reason": "no source code"},
                     "E": {"status": "running"}}}
RUNS = [{"stage": "A", "target": "http://203.0.113.7/login"}]
FIND = []
cm = D.coverage_matrix(["203.0.113.7"], STATES, RUNS, FIND)
row = cm["items"][0]["stages"]
check("#25 tested: stage done with evidence for the item",
      row["A"]["status"] == "tested", row["A"])
check("#25 not-tested with why: stage pending",
      row["B"]["status"] == "not-tested" and row["B"]["why"] == "stage not run yet",
      row["B"])
check("#25 not-tested: marked done but no evidence for this item",
      row["C"]["status"] == "not-tested" and "no evidence" in row["C"]["why"],
      row["C"])
check("#25 not-applicable carries the recorded reason",
      row["D"]["status"] == "not-applicable"
      and row["D"]["why"] == "no source code", row["D"])
check("#25 'tested, zero findings' is not 'not tested'",
      row["A"]["findings"] == 0 and row["A"]["status"] == "tested")

# ---------------------------------------- 12. layered build on the fixture
xss_payload = "<script>alert(1)</script>"
xss_url = BASE + "/xss?q=" + urllib.parse.quote(xss_payload)
xss_probe = dict(probe(xss_url), marker=xss_payload)
xss_find = {"stage": "E", "category": "xss", "finding": "Reflected XSS",
            "target": BASE, "url": BASE + "/xss", "severity": "high"}
xss_rec = D.build_validation_record(
    "xss", xss_find, probe_evidence=xss_probe,
    llm_verdict={"verdict": "exploitable", "reasoning": "reflected verbatim",
                 "attempts": [{"tool": "deterministic_probe",
                               "command": "GET /xss", "observed": "reflected"}]},
    assertion_proofs={"xss-A1": {"reflected": True, "marker": xss_payload},
                      "xss-A2": {"context": "HTML body"}},
    prove_results=[xss_probe],
    expected_markers=[{"body_contains": xss_payload}])
check("layered build: reflected XSS on the fixture validates (high)",
      xss_rec["validation_status"] == "validated"
      and xss_rec["confidence"] == "high", xss_rec)

sqli_url = BASE + "/sqli?id=" + urllib.parse.quote("1'")
sqli_probe = probe(sqli_url)
# PRECISION: a single-response error marker is now "observed", not proof
# (training fixtures emit it too). Supply a control response that does NOT
# contain the marker so this is a genuine differential (the fixture's /sqli
# returns "row 1: alice" for a benign id -> real divergence).
sqli_ctrl = probe(BASE + "/sqli?id=1")
sqli_probe["control"] = sqli_ctrl
sqli_rec = D.build_validation_record(
    "sqli", {"stage": "E", "category": "sqli", "finding": "SQL injection",
             "target": BASE, "url": BASE + "/sqli"},
    probe_evidence=sqli_probe,
    assertion_proofs={"sqli-A1": {"difference": True, "detail": "error page"},
                      "sqli-A2": {"control_result": "row 1: alice",
                                  "injected_result": "SQL syntax error"}},
    prove_results=[sqli_probe],
    expected_markers=[{"body_contains": "SQL syntax"}])
check("layered build: error-based SQLi on the fixture validates (high)",
      sqli_rec["validation_status"] == "validated", sqli_rec)

# A bare single-response error marker (no control) must NOT validate -- that is
# the WebGoat/DVWA training-fixture false positive this precision fix closes.
sqli_bare_probe = probe(sqli_url)
sqli_bare_rec = D.build_validation_record(
    "sqli", {"stage": "E", "category": "sqli", "finding": "SQL injection",
             "target": BASE, "url": BASE + "/sqli"},
    probe_evidence=sqli_bare_probe,
    assertion_proofs={"sqli-A1": {"difference": True, "detail": "error page"},
                      "sqli-A2": {"control_result": "row 1: alice",
                                  "injected_result": "SQL syntax error"}},
    prove_results=[sqli_bare_probe],
    expected_markers=[{"body_contains": "SQL syntax"}])
check("single-response error marker alone does NOT validate (anti-fixture)",
      sqli_bare_rec["validation_status"] != "validated", sqli_bare_rec)

neg_probe = dict(probe(BASE + "/xss?q=hello"), marker=xss_payload)
neg_rec = D.build_validation_record("xss", xss_find, probe_evidence=neg_probe,
                                    prove_results=[neg_probe])
check("layered build: a non-reflecting endpoint is failed, not validated",
      neg_rec["validation_status"] == "failed", neg_rec)

PDIR2 = TMP / "collab2"
PDIR2.mkdir(parents=True, exist_ok=True)
RUN2 = "ws-valid-ssrf"
m2 = D.mint_collaborator_token(PDIR2, RUN2)
st2 = D.start_collaborator_listener(PDIR2, RUN2)
ssrf_probe = dict(probe(BASE + "/ssrf?url=" + urllib.parse.quote(
    "http://127.0.0.1:%d/%s" % (st2["port"], m2["token"]), safe="")),
    server_ip="127.0.0.1")
cbs2 = D.collaborator_callbacks(PDIR2, RUN2)
ssrf_det = D.deterministic_validate(
    "ssrf", {}, ssrf_probe,
    {"token": m2["token"], "callbacks": cbs2["callbacks"]})
D.stop_collaborator_listener(RUN2)
check("SSRF fixture: the server fetched the collaborator URL (callback seen)",
      len(cbs2["callbacks"]) >= 1, cbs2)
check("SSRF fixture: same-host callback is NOT proof (inconclusive)",
      ssrf_det["result"] == "inconclusive", ssrf_det)

# ------------------------------------------- 13. confidence-gated view (#3)
recs = {D._vuln_key(xss_find): xss_rec, D._vuln_key(
    {"stage": "E", "category": "sqli", "finding": "SQL injection",
     "target": BASE}): sqli_rec}
allf = [xss_find, {"stage": "E", "category": "sqli", "finding": "SQL injection",
                   "target": BASE, "url": BASE + "/sqli"},
        {"stage": "E", "category": "xss", "finding": "Reflected XSS",
         "target": BASE, "url": BASE + "/xss", "poc_status": "unvalidated"}]
gv = D.gated_view(allf, recs, min_confidence="high")
check("gated view: nothing is hidden (shown + labelled = total)",
      gv["hidden"] == 0 and gv["counts"]["shown"] + gv["counts"]["labelled"]
      == gv["counts"]["total"] == 3, gv["counts"])
check("gated view: unverified findings are shown labelled, not dropped",
      all(x["label"] for x in gv["labelled"]), gv["labelled"][:1])

# ---------------------------------------------------------------- summary
print("")
print("WS-VALID TEST: %d passed, %d failed" % (passed, failed))
if __name__ == "__main__":
    sys.exit(1 if failed else 0)
