#!/usr/bin/env python3
"""WS-FIX (Phase 5) suite: fix loop, revalidation, shields, fix packages,
count reconciliation, replication, per-scope coverage, audit trail, fix queue,
leftovers, and the rung-5 end-to-end report run through the real generator.

Hermetic: every run uses a temp PIPELINE_DIR (set BEFORE the modules import),
TEST-NET addresses only (192.0.2.0/24), and no network traffic.

Usage: <hexstrike venv python> -I tests/test_ws_fix.py
"""
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MCP_DIR = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(MCP_DIR))

from _harness import new_run_dir, find_report_generator  # noqa: E402

TMP = new_run_dir("ws-fix-")
os.environ["PIPELINE_DIR"] = str(TMP)  # degraded.py reads this at import

import discovery_validation as D  # noqa: E402
import fixloop_reporting as F  # noqa: E402

TARGET = "http://192.0.2.50/login"
PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL %s :: %s" % (name, str(detail)[:300]))


def finding(title, status, sev="high", poc_cmds=None, target=TARGET,
            stage="B", url="http://192.0.2.50/search", param="q"):
    f = {"stage": stage, "tool": "deepeye", "target": target,
         "finding": title, "title": title, "severity": sev,
         "poc_status": status, "url": url, "parameter": param,
         "payload": "<x>", "evidence": "probe response",
         "fingerprint": "fp-" + "".join(c for c in title.lower() if c.isalnum()),
         "category": "xss"}
    if poc_cmds is not None:
        f["poc"] = {"commands": poc_cmds, "output": "reflected"}
    return f


def state(triaged=None, d_status="na", target=TARGET):
    stages = {s: {"status": "done", "run_status": "complete", "reason": None}
              for s in "ABCDEFG"}
    stages["D"] = ({"status": "na", "run_status": "not-established",
                    "reason": "no source code supplied"}
                   if d_status == "na" else
                   {"status": d_status, "run_status": "not-established",
                    "reason": None})
    stages["F"]["progressCounters"] = (
        {} if triaged is None else {"findings_triaged": triaged})
    return {"version": 2, "target": target, "stages": stages}


# ------------------------------------------------ R12 outcome: S12 fidelity
print("== R12 revalidation outcome (S12: marker-absent needs a 200) ==")
o, r = F.decide_revalidation_outcome(None, markers_observed=0,
                                     markers_total=2, endpoint_status=200)
check("absent marker on a 200 -> resolved", o == "resolved", (o, r))
for st in (302, 500, None):
    o, r = F.decide_revalidation_outcome(None, markers_observed=0,
                                         markers_total=2, endpoint_status=st)
    check("absent marker on status %s -> inconclusive" % st,
          o == "inconclusive", (o, r))
o, r = F.decide_revalidation_outcome(None, markers_observed=2,
                                     markers_total=2, endpoint_status=500)
check("all markers observed -> active even on 500 (reproduction signal)",
      o == "active", (o, r))

# --------------------------------- P4 corrupt registry is never overwritten
print("== P4 corrupt registry refused, bytes preserved ==")
reg_path = F.revalidation_path(TMP, TARGET)
reg_path.parent.mkdir(parents=True, exist_ok=True)
garbage = b'{"records": {"half-written'
reg_path.write_bytes(garbage)
key = "fp-corrupt-test"
res = F.record_revalidation(TMP, TARGET, key, "t",
                            {"outcome": "active", "method": "revalidation"})
check("record refused on a corrupt registry",
      res.get("ok") is False and res.get("status") == "unrecorded", res)
check("corrupt registry bytes NOT overwritten",
      reg_path.read_bytes() == garbage)
copies = list(reg_path.parent.glob(reg_path.name + ".corrupt-*"))
check("corrupt bytes preserved aside", len(copies) == 1
      and copies[0].read_bytes() == garbage, copies)
rep = F.load_revalidation(TMP, TARGET)
check("readers see an empty registry (no crash)", rep.get("records") == {})
reg_path.unlink()
for p in reg_path.parent.glob(reg_path.name + ".corrupt-*"):
    p.unlink()

# ----------------------------------- R12 record / reopen / close / benign
print("== R12 record, reopen on regression, close, benign check ==")
k1 = "fp-alpha"
rec = F.record_revalidation(TMP, TARGET, k1, "Alpha XSS",
                            {"outcome": "active", "method": "revalidation"})
check("active attempt recorded (ok=True)", rec.get("ok") is True
      and rec.get("status") == "active", rec)
rec = F.record_revalidation(TMP, TARGET, k1, "Alpha XSS",
                            {"outcome": "resolved", "method": "revalidation"})
check("resolved attempt recorded", rec.get("status") == "resolved", rec)
cl = F.close_revalidation_record(TMP, TARGET, k1, "fix verified")
check("close after resolved", cl.get("ok") is True, cl)
bc = F.record_benign_check(TMP, TARGET, k1, "passed",
                           "GET /search?q=hello -> 200, normal page")
check("benign check passed is recorded", bc.get("ok") is True, bc)
bad = F.record_benign_check(TMP, TARGET, k1, "maybe")
check("benign outcome must be passed/failed/not-run",
      bad.get("refused") is True, bad)
secret_bc = F.record_benign_check(TMP, TARGET, "fp-alpha", "not-run",
                                  "login with password=TopSecretPw")
check("benign detail is redacted", "TopSecretPw" not in json.dumps(
    F.load_revalidation(TMP, TARGET)), "secret reached the registry")
rec = F.record_revalidation(TMP, TARGET, k1, "Alpha XSS",
                            {"outcome": "active", "method": "revalidation"})
check("an Active attempt reopens a closed record (regression)",
      rec.get("closed") is False and "regression" in str(
          rec.get("closed_reason", "")), rec)
F.record_benign_check(TMP, TARGET, k1, "passed", "ok")
F.close_revalidation_record(TMP, TARGET, k1, "fixed again")
rec = F.load_revalidation(TMP, TARGET)["records"][k1]
decl = F.fix_declared_status(dict(rec, status="resolved"))
check("declared fixed needs resolved + closed + benign passed",
      decl["declared_fixed"] is True and decl["label"] == "fixed (verified)",
      decl)
nb = F.fix_declared_status({"status": "resolved", "closed": True,
                            "benign_check": {"outcome": "not-run"}})
check("resolved without benign check is NOT declared fixed",
      nb["declared_fixed"] is False and "not-run" in nb["why"], nb)
brk = F.fix_declared_status({"status": "resolved", "closed": True,
                             "benign_check": {"outcome": "failed"}})
check("benign failure is labelled broken, not fixed",
      brk["declared_fixed"] is False and "BROKEN" in brk["label"], brk)
check("active is open, inconclusive is neither",
      F.fix_declared_status({"status": "active"})["label"].startswith("open")
      and "inconclusive" in F.fix_declared_status(
          {"status": "inconclusive"})["label"])

# -------------------------------------------------- P4 shields + expiry
print("== shields: fail-closed expiry, refused corrupt file, failed writes ==")
sh = F.record_shield(TMP, TARGET, k1, "Alpha XSS", "waf-rule",
                     "blocks <script> on /search", 7)
check("shield recorded", sh.get("ok") is True, sh)
sid = sh["shield"]["shield_id"]
bad_exp = {"shield_id": "shield-noexp", "target": TARGET, "vuln_id": "fp-x",
           "status": "active", "expires_at": None}
check("no parseable expiry -> invalid, not active",
      F.shield_view(bad_exp)["effective_status"] == "invalid", bad_exp)
check("invalid shield never counts as active",
      all(v["shield_id"] != "shield-noexp"
          for v in F.active_shields(TMP, TARGET)))
sp = F.shields_path(TMP)
sp.parent.mkdir(parents=True, exist_ok=True)
sg = b'{"shields": [truncated'
sp.write_bytes(sg)
rs = F.record_shield(TMP, TARGET, "fp-b", "B", "block", "x", 3)
check("record_shield refused on a corrupt shields.json",
      rs.get("ok") is False and sp.read_bytes() == sg, rs)
for p in sp.parent.glob(sp.name + ".corrupt-*"):
    p.unlink()
sp.unlink()
sh2 = F.record_shield(TMP, TARGET, k1, "Alpha XSS", "waf-rule",
                      "again", 2)
sid = sh2["shield"]["shield_id"]
reg_dir = F.shields_path(TMP).parent
os.chmod(reg_dir, 0o500)
try:
    rt = F.retire_shield(TMP, sid, "patch landed")
    check("retire reports failure when the registry cannot be written",
          rt.get("ok") is False and "NOT retired" in rt.get("reason", ""), rt)
    ar = F.auto_retire_shields_for_resolved(TMP, TARGET, k1, "resolved")
    check("auto-retire claims nothing retired when the write fails",
          ar == [], ar)
finally:
    os.chmod(reg_dir, 0o700)
rt = F.retire_shield(TMP, sid, "patch landed")
check("retire succeeds once the registry is writable", rt.get("ok") is True, rt)

# ------------------------------------------- #19 fix packages + #21 gating
print("== #19 fix packages: fail-closed delivery, evidence, redaction ==")
secrets = ["dXNlcjpTZWNyZXQxMjM=", "Secret123", "Hunter2", "abc123SECRET",
           "TopSecretPw", "sid=ZZZ"]
cmds = ["curl -s -H 'Authorization: Basic dXNlcjpTZWNyZXQxMjM=' http://192.0.2.50/a",
        "curl -s -u admin:Secret123 http://192.0.2.50/b",
        "curl -s 'https://alice:Hunter2@192.0.2.50/c'",
        "curl -s -b 'session=abc123SECRET' http://192.0.2.50/d",
        "password=TopSecretPw curl http://192.0.2.50/e --cookie sid=ZZZ"]
fv = finding("Reflected XSS in search", "validated", poc_cmds=cmds)
ev_pkg = {"vuln_class": "xss", "validation": {"status": "validated",
                                              "confidence": "high"},
          "verification_script": "#!/bin/sh\ncurl -s http://192.0.2.50/a\n",
          "finding": fv}
diff_ok = ("--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-old\n+new\n")
pkg = F.build_fix_package(TMP, TARGET, fv, ev_pkg, "Encode output.",
                          diff=diff_ok, visibility="private")
names = [Path(p).name for p in pkg["files"]]
check("private: pr-body.md + fix.diff + verify.sh written",
      {"pr-body.md", "fix.diff", "verify.sh"} <= set(names), names)
pdir = Path(pkg["package_dir"])
body = (pdir / "pr-body.md").read_text(encoding="utf-8")
check("PR body embeds risk, PoC, remediation",
      all(s in body for s in ("## Risk assessment", "## Proof of concept",
                              "## Remediation", "Severity: high",
                              "Encode output.")), body[:300])
check("PR body never claims the patch is fixed",
      "NOT 'fixed'" in body, body[:300])
leaked = [s for s in secrets
          if s in body or s in (pdir / "evidence.json").read_text(encoding="utf-8")]
check("no credential reaches pr-body.md or evidence.json", not leaked, leaked)
pkg_default = F.build_fix_package(TMP, TARGET, fv, ev_pkg, "fix",
                                  diff=diff_ok)
check("visibility omitted: NO pr-body (fail closed)",
      not any(p.endswith("pr-body.md") for p in pkg_default["files"])
      and any("not declared as 'private'" in w
              for w in pkg_default["warnings"]), pkg_default)
pkg_pub = F.build_fix_package(TMP, TARGET, fv, ev_pkg, "fix",
                              diff=diff_ok, visibility="public")
check("public: downloadable diff only",
      not any(p.endswith("pr-body.md") for p in pkg_pub["files"])
      and any("never open a PR" in w for w in pkg_pub["warnings"]))
pkg_hdr = F.build_fix_package(TMP, TARGET, fv, ev_pkg, "fix",
                              diff="--- a\n+++ b\nnot a hunk\n",
                              visibility="private")
check("headers without an @@ hunk are not a diff",
      not any(p.endswith("fix.diff") for p in pkg_hdr["files"]), pkg_hdr)

# --------------------------------------------- R15 count reconciliation
print("== R15 count reconciliation and terminal state ==")
rows = [finding("a", "validated"), finding("b", "unvalidated"),
        finding("c", "false_positive")]
cc = F.count_check(state(triaged=3), rows)
check("triaged == emitted reconciles", cc["reconciled"] is True, cc)
cc2 = F.count_check(state(triaged=4), rows)
check("mismatch does not reconcile", cc2["reconciled"] is False
      and "3 finding(s) emitted but 4 triaged" in cc2["reasons"][0], cc2)
cc3 = F.count_check(state(triaged=None), rows)
check("missing triage count does not reconcile",
      cc3["reconciled"] is False, cc3)
cc4 = F.count_check(state(triaged=4), rows + [finding("d", "weird-status")])
check("unknown status is flagged, not silently dropped",
      cc4["unknown_status"] == 1, cc4)
check("run_state partial on a count mismatch",
      F.run_state(state(triaged=4), rows) == "partial")
check("run_state complete when counts reconcile",
      F.run_state(state(triaged=3), rows) == "complete")
check("run_state without findings keeps the stage rule",
      F.run_state(state(triaged=None)) == "complete")

# ------------------------------------------------------- R16 replication
print("== R16 replication labels ==")
lab0 = F.replication_label({"finding": "x"}, 3)
check("no observed_runs -> run identity not recorded",
      lab0["replicated"] is None and "not recorded" in lab0["label"], lab0)
lab1 = F.replication_label({"observed_runs": ["r1"]}, 3)
check("one run of N -> unreplicated",
      lab1["replicated"] is False and "unreplicated (1 of 3" in lab1["label"],
      lab1)
lab2 = F.replication_label({"observed_runs": ["r1", "r2"]}, 3)
check("two runs -> replicated", lab2["replicated"] is True
      and "replicated (2 of 3" in lab2["label"], lab2)

# ----------------------------------------------- #25 per-scope-item coverage
print("== #25 per scope item: tested vs never evaluated ==")
runs = [{"target": "http://192.0.2.50/login", "stage": s, "status": "ok"}
        for s in "ABCEFG"]
runs.append({"target": "http://192.0.2.51/", "stage": "B", "status": "failed"})
sc = F.scope_coverage(["http://192.0.2.50/login", "192.0.2.51",
                       "192.0.2.52"], runs, not_applicable=["D"])
check("fully-run item is evaluated",
      sc[0]["verdict"].startswith("evaluated"), sc[0])
check("a failed run does not count as tested",
      sc[1]["tested_stages"] == [] and sc[1]["verdict"].startswith("never"),
      sc[1])
check("an item with no runs is never evaluated",
      sc[2]["verdict"].startswith("never"), sc[2])

# --------------------------------------------- audit trail (read-only check)
print("== shareable audit trail: hash chain verified read-only ==")
trail = TMP / "trail.jsonl"


def _mk_chain(entries):
    prev, lines = F.AUDIT_GENESIS, []
    for seq, body in enumerate(entries, 1):
        e = dict(body, seq=seq, prev_hash=prev)
        e["hash"] = F._chain_hash(prev, e)
        lines.append(json.dumps(e, sort_keys=True))
        prev = e["hash"]
    return "\n".join(lines) + "\n"


trail.write_text(_mk_chain([{"ts": "t1", "event": "run_start"},
                            {"ts": "t2", "event": "stage_done", "stage": "A"},
                            {"ts": "t3", "event": "report"}]),
                 encoding="utf-8")
v = F.verify_audit_chain(trail)
check("valid chain verifies", v["state"] == "verified" and v["length"] == 3, v)
txt = trail.read_text(encoding="utf-8").replace('"stage_done"', '"stage_fake"')
trail.write_text(txt, encoding="utf-8")
check("edited entry breaks the chain",
      F.verify_audit_chain(trail)["state"] == "broken", F.verify_audit_chain(trail))
check("absent trail is reported, not invented",
      F.verify_audit_chain(TMP / "nope.jsonl")["state"] == "absent")
trail.write_text("", encoding="utf-8")
check("empty trail is reported as empty",
      F.verify_audit_chain(trail)["state"] == "empty")

# ------------------------------------------------------------- fix queue
print("== fix queue: why prioritised, shield and closed ordering ==")
fa = finding("Alpha XSS", "validated", sev="high")
fb = finding("Beta SQLi", "validated", sev="critical")
fc = finding("Gamma IDOR", "validated", sev="high")
fd_ = finding("Delta open redirect", "validated", sev="low")
recs = {D._vuln_key(fa): {"status": "active"},
        D._vuln_key(fb): {"status": "resolved", "closed": True},
        D._vuln_key(fc): {"status": "inconclusive"}}
q = F.fix_queue([fa, fb, fc, fd_], recs, [], TARGET)
order = [e["finding"] for e in q]
check("active first, closed last, then by state",
      order[0] == "Alpha XSS" and order[-1] == "Beta SQLi"
      and order.index("Gamma IDOR") < order.index("Delta open redirect"), order)
check("every entry carries a why line",
      all(e["why"] for e in q), q)
qs = F.fix_queue([fa, fc], {D._vuln_key(fa): {"status": "active"},
                            D._vuln_key(fc): {"status": "active"}},
                 [{"vuln_id": D._vuln_key(fa), "status": "active",
                   "expires_at": "2099-01-01T00:00:00Z",
                   "shield_id": "s"}], TARGET)
check("an unshielded finding ranks above a shielded one at equal state",
      qs[0]["finding"] == "Gamma IDOR" and qs[1]["shielded"] is True, qs)

# ------------------------------------------------------- leftovers and usage
print("== R17 leftovers listed; #23 usage vs outcomes ==")
(TMP / "runs").mkdir(parents=True, exist_ok=True)
(TMP / "runs" / "poc-sandbox-stale.tmp").write_text("x", encoding="utf-8")
lo = F.leftovers_summary(TMP)
check("a stale temp file is listed with a warning",
      lo["count"] >= 1 and lo["warning"] and any(
          "poc-sandbox-stale" in i["path"] for i in lo["items"]), lo)
uo = F.usage_outcomes(TMP, TARGET)
check("usage_outcomes reports findings and an unrecorded rate",
      "findings" in uo and uo["requests_per_validated"] == "not recorded", uo)

# ------------------------------------- rung 5: full A-G run through the report
print("== rung 5: full A-G run -> report with reconciled counts ==")
GEN = find_report_generator()
check("report generator present", GEN is not None)
if GEN is not None:
    R5 = new_run_dir("ws-fix-r5-")
    (R5 / "scope.txt").write_text("# scope\n%s\n" % TARGET, encoding="utf-8")
    all_findings = [
        finding("Reflected XSS in search", "validated", sev="high",
                poc_cmds=["curl -s http://192.0.2.50/search?q=x"]),
        finding("Stored XSS in profile", "validated", sev="critical",
                poc_cmds=["curl -s http://192.0.2.50/profile?n=y"]),
        finding("Possible SQLi in filter", "unvalidated", sev="medium",
                poc_cmds=["curl -s http://192.0.2.50/filter?id=1"]),
        finding("Weak header on login", "unvalidated", sev="low"),
        finding("Verbose error page", "unvalidated", sev="info"),
        finding("Known false alarm", "false_positive", sev="low"),
    ]
    runs5 = [{"target": TARGET, "stage": s, "tool": "t", "status": "ok",
              "ts": "2026-11-29T10:00:00Z"} for s in "ABCEF"]
    runs5.append({"target": TARGET, "stage": "G", "tool": "draft_fixpr",
                  "status": "ok", "ts": "2026-11-29T10:00:00Z"})
    st5 = state(triaged=len(all_findings), d_status="na")
    (R5 / "stages_state.json").write_text(json.dumps(st5), encoding="utf-8")
    (R5 / "findings.json").write_text(json.dumps(
        {"findings": all_findings, "runs": runs5}), encoding="utf-8")
    # revalidation: one Active, one fixed-and-verified
    ka = D._vuln_key(all_findings[0])
    kb = D._vuln_key(all_findings[1])
    F.record_revalidation(R5, TARGET, ka, all_findings[0]["finding"],
                          {"outcome": "active", "method": "revalidation"})
    F.record_revalidation(R5, TARGET, kb, all_findings[1]["finding"],
                          {"outcome": "resolved", "method": "revalidation"})
    F.close_revalidation_record(R5, TARGET, kb, "fixed")
    F.record_benign_check(R5, TARGET, kb, "passed", "normal 200")
    F.record_shield(R5, TARGET, ka, all_findings[0]["finding"], "waf-rule",
                    "blocks reflected payload", 5)
    audit = R5 / "audit.jsonl"
    audit.write_text(_mk_chain([{"ts": "t1", "event": "run_start"},
                                {"ts": "t2", "event": "report"}]),
                     encoding="utf-8")
    (R5 / "runs").mkdir(parents=True, exist_ok=True)
    (R5 / "runs" / "poc-sandbox-x.tmp").write_text("x", encoding="utf-8")
    out = R5 / "out"
    cmd = [sys.executable, "-I", GEN,
           "--findings", str(R5 / "findings.json"),
           "--out-dir", str(out), "--target", TARGET, "--date", "2026-11-29",
           "--stage-state", str(R5 / "stages_state.json"),
           "--revalidation-registry", str(F.revalidation_path(R5, TARGET)),
           "--pipeline-dir", str(R5), "--audit-trail", str(audit),
           "--require-terminal"]
    env = dict(os.environ, PIPELINE_DIR=str(R5), PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
    last = (p.stdout.strip().splitlines() or [""])[-1]
    summ = json.loads(last[len("REPORT_JSON:"):]) if last.startswith(
        "REPORT_JSON:") else {}
    check("rung 5: complete run exits 0", p.returncode == 0,
          (p.returncode, p.stderr[-300:], p.stdout[-300:]))
    check("rung 5: run_state complete", summ.get("run_state") == "complete",
          summ)
    check("rung 5: counts add up (validated + unvalidated + false-positive "
          "== findings)",
          summ.get("validated", 0) + summ.get("unvalidated", 0)
          + summ.get("false_positive_human_reviewed", 0) == len(all_findings),
          summ)
    reports = list(out.glob("report_*.html"))
    html = reports[0].read_text(encoding="utf-8") if reports else ""
    check("rung 5: a report file is written", len(reports) == 1)
    check("rung 5: section 4.0 lists every unvalidated candidate",
          "4.0 Unvalidated Candidates" in html and all(
              f["finding"] in html for f in all_findings
              if f["poc_status"] == "unvalidated"), "")
    check("rung 5: each unvalidated candidate keeps its PoC in 4.0",
          "curl -s http://192.0.2.50/filter?id=1" in html)
    check("rung 5: counts reconcile banner present",
          "Counts reconcile" in html)
    check("rung 5: fix queue section present", "Fix queue" in html)
    check("rung 5: fixed-verified and open labels shown",
          "fixed (verified)" in html and "open -- still reproduces" in html)
    check("rung 5: audit trail verified",
          "Audit trail" in html and "verified" in html)
    check("rung 5: leftovers listed", "leftover item" in html)
    check("rung 5: scope-item coverage shown",
          "Scope-item coverage" in html)
    check("rung 5: no 'RUN NOT COMPLETE' banner on a complete run",
          "RUN NOT COMPLETE" not in html)

    # Negative: triage mismatch refuses under --require-terminal, writes nothing.
    bad_st = state(triaged=len(all_findings) + 2, d_status="na")
    (R5 / "stages_state.json").write_text(json.dumps(bad_st), encoding="utf-8")
    out2 = R5 / "out2"
    cmd2 = [c if c != str(out) else str(out2) for c in cmd]
    p2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=300,
                        env=env)
    check("rung 5 negative: count mismatch refused (exit 3)",
          p2.returncode == 3, (p2.returncode, p2.stdout[-200:]))
    check("rung 5 negative: nothing written on refusal",
          not out2.exists() or not list(out2.glob("report_*.html")))
    cmd3 = [c for c in cmd2 if c != "--require-terminal"]
    p3 = subprocess.run(cmd3, capture_output=True, text=True, timeout=300,
                        env=env)
    html3 = ""
    h3 = list(out2.glob("report_*.html")) if out2.exists() else []
    if h3:
        html3 = h3[0].read_text(encoding="utf-8")
    check("rung 5 negative: without the gate the report says NOT COMPLETE",
          p3.returncode == 0 and "RUN NOT COMPLETE" in html3
          and "COUNTS DO NOT RECONCILE" in html3, (p3.returncode,
                                                  p3.stdout[-200:]))

    # Negative: a stage never ran (D pending) -> incomplete -> refused.
    pend = state(triaged=len(all_findings), d_status="pending")
    (R5 / "stages_state.json").write_text(json.dumps(pend), encoding="utf-8")
    p4 = subprocess.run(cmd, capture_output=True, text=True, timeout=300,
                        env=env)
    check("rung 5 negative: a pending stage is refused",
          p4.returncode == 3, (p4.returncode, p4.stdout[-200:]))

# ------------------------------------------------ BUG-R1 (from BUGS hunt)
print("== BUG-R1: a non-standard poc_status is shown, never dropped ==")
if GEN is not None:
    BR = new_run_dir("ws-fix-r1-")
    fpath = BR / "r1-findings.json"
    fpath.write_text(json.dumps({"version": 1, "runs": [], "findings": [
        {"stage": "B", "tool": "deepeye", "target": "127.0.0.1",
         "title": "ZZ-VALIDATED-OK", "finding": "ZZ-VALIDATED-OK",
         "severity": "high", "poc_status": "validated", "evidence": "e",
         "poc": {"commands": ["echo ok"], "output": "ok"}},
        {"stage": "B", "tool": "deepeye", "target": "127.0.0.1",
         "title": "ZZ-PENDING-OK", "finding": "ZZ-PENDING-OK",
         "severity": "low", "poc_status": "unvalidated", "evidence": "e"},
        {"stage": "B", "tool": "deepeye", "target": "127.0.0.1",
         "title": "ZZ-ODD-STATUS", "finding": "ZZ-ODD-STATUS",
         "severity": "medium", "poc_status": "pending-review",
         "evidence": "e"}]}), encoding="utf-8")
    outb = BR / "out"
    pr = subprocess.run(
        [sys.executable, "-I", GEN, "--findings", str(fpath),
         "--out-dir", str(outb), "--target", "127.0.0.1",
         "--pipeline-dir", str(BR)],
        capture_output=True, text=True, timeout=300,
        env=dict(os.environ, PIPELINE_DIR=str(BR), PYTHONDONTWRITEBYTECODE="1"))
    htmls = "".join(h.read_text(encoding="utf-8")
                    for h in outb.glob("*.html"))
    last = (pr.stdout.strip().splitlines() or [""])[-1]
    summ1 = json.loads(last[len("REPORT_JSON:"):]) if last.startswith(
        "REPORT_JSON:") else {}
    check("BUG-R1: the odd-status finding is shown in Section 4.0",
          pr.returncode == 0 and "ZZ-ODD-STATUS" in htmls
          and "Unrecognised status" in htmls,
          (pr.returncode, pr.stderr[-200:]))
    check("BUG-R1: the summary counts the unrecognised finding",
          summ1.get("unrecognised") == 1, summ1)
    check("BUG-R1: the count check flags it (not reconciled)",
          F.count_check(state(triaged=3),
                        [finding("a", "validated"),
                         finding("b", "unvalidated"),
                         finding("ZZ-ODD", "pending-review")]
                        )["reconciled"] is False)

print("")
print("WS-FIX SUITE: %d passed, %d failed" % (PASS, FAIL))
if __name__ == "__main__":
    sys.exit(1 if FAIL else 0)
