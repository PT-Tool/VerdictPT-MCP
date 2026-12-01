#!/usr/bin/env python3
"""Readiness items for reports and shared modules (2026-11-29).

P3  report terminal state: a non-complete run is never called "Evaluated" or
    "All stages evaluated"; run_state is decided before the report is written
    (H9), and --require-terminal refuses with nothing written.
P5  degraded recording: the shared recorder keeps a corrupt degraded.json
    (moved aside, never overwritten) and the generator records unreadable
    inputs instead of treating them as empty.
T4  H12 evidence taxonomy: every consumer maps a level through
    normalize_evidence_level; an unknown level never reads as "proven".
T5  nikto UPDATES=no on EVERY per-run config, plain runs included, via an
    overlay (the system /etc/nikto/config.txt is never edited).
T7  H2 silent drops: corrupt degraded.json and unreadable report inputs are
    recorded, not silently dropped.

Offline. Every state file lives in a TEMP PIPELINE_DIR. Usage:
  <repo>/.venv/bin/python -I tests/test_readiness_reports.py
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
REPO = UNIFIED_MCP.parent
GENERATOR = REPO / "report" / "generate_report.py"
TMP = Path(tempfile.mkdtemp(prefix="verdict-readiness-reports-"))
PIPE = TMP / "pipe"
(PIPE / "runs").mkdir(parents=True)
TARGET = "http://192.0.2.50/login"
(PIPE / "scope.txt").write_text("# scope\n" + TARGET + "\n")
os.environ["PIPELINE_DIR"] = str(PIPE)
sys.path.insert(0, str(UNIFIED_MCP))

import degraded as D  # noqa: E402
import discovery_validation as DV  # noqa: E402
import fixloop_reporting as FX  # noqa: E402
import target_credentials as TC  # noqa: E402

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS: %s" % name)
    else:
        FAIL += 1
        print("FAIL: %s :: %s" % (name, str(extra)[:300]))


def reset_degraded():
    if D.DEGRADED_FILE.exists():
        D.DEGRADED_FILE.unlink()
    for p in D.DEGRADED_FILE.parent.glob("degraded.json.corrupt-*"):
        p.unlink()


def load_generator():
    spec = importlib.util.spec_from_file_location("gen_readiness", GENERATOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def stage(status, run=None, reason=None):
    e = {"status": status}
    if run is not None:
        e["run_status"] = run
    if reason:
        e["reason"] = reason
    return e


def state_of(**stages):
    base = {"A": stage("done", "complete"), "B": stage("done", "complete"),
            "C": stage("done", "complete"), "D": stage("na", "not-established",
                                                       "no source"),
            "E": stage("done", "complete"), "F": stage("done", "complete"),
            "G": stage("done", "complete")}
    for k, v in stages.items():
        base[k[1:]] = v
    return {"target": TARGET, "version": 2, "stages": base}


# ------------------------------------------------------------------ P5 / T7
def test_degraded():
    reset_degraded()
    D.note("unit_a", ValueError("boom"))
    rows = D.read_rows()
    check("P5: note() writes a degraded row",
          len(rows) == 1 and rows[0]["reason"].startswith("unit_a: boom"),
          rows)
    D.note("unit_a", ValueError("boom"))
    check("P5: identical reason is deduplicated",
          len(D.read_rows()) == 1, D.read_rows())
    D.note("unit_missing", FileNotFoundError("gone"))
    check("P5: a missing file is not a degraded condition",
          all("unit_missing" not in r["reason"] for r in D.read_rows()))

    # T7/H2: a corrupt degraded.json is preserved, never silently overwritten.
    reset_degraded()
    corrupt = '[{"ts": "x", "reason": "half-writ'
    D.DEGRADED_FILE.write_text(corrupt, encoding="utf-8")
    check("T7: read_rows() on a corrupt file returns [] without moving it",
          D.read_rows() == [] and D.DEGRADED_FILE.read_text() == corrupt)
    D.note("unit_b", KeyError("k"))
    kept = list(D.DEGRADED_FILE.parent.glob("degraded.json.corrupt-*"))
    check("T7: corrupt degraded.json is moved aside with original bytes",
          len(kept) == 1 and kept[0].read_text(encoding="utf-8") == corrupt,
          [p.name for p in kept])
    reasons = [r["reason"] for r in D.read_rows()]
    check("T7: the corruption itself is recorded as a degraded row",
          any("runs/degraded.json unreadable" in r for r in reasons), reasons)
    check("T7: the new event is recorded alongside the corruption row",
          any(r.startswith("unit_b") for r in reasons), reasons)

    # Non-list top level is also corrupt (not a valid degraded history).
    reset_degraded()
    D.DEGRADED_FILE.write_text('{"not": "a list"}', encoding="utf-8")
    D.note("unit_c", ValueError("c"))
    check("T7: a non-list degraded.json is treated as corrupt, not merged",
          len(list(D.DEGRADED_FILE.parent.glob("degraded.json.corrupt-*"))) == 1)
    reset_degraded()


# ------------------------------------------------------------------- P3 / H9
def test_coverage_p3():
    gen = load_generator()
    cases = {
        "complete": (state_of(), True, "complete"),
        "budget": (state_of(_C=stage("done", "complete-at-budget")), False,
                   "partial"),
        "partial": (state_of(_B=stage("done", "complete-partial")), False,
                    "partial"),
        "contradiction": (state_of(_E=stage("failed")), False, "incomplete"),
        "running": (state_of(_F=stage("done", "running")), False, "partial"),
    }
    for name, (st, want_complete, want_state) in cases.items():
        for label, mod in (("fixloop", FX), ("generator", gen)):
            cov = mod.coverage_report(st)
            note = mod.coverage_note(st)
            rs = mod.run_state(st)
            check("P3 %s/%s: coverage_complete is %s" % (label, name, want_complete),
                  cov["coverage_complete"] is want_complete, cov)
            check("P3 %s/%s: run_state is %s" % (label, name, want_state),
                  rs == want_state, rs)
            if not want_complete:
                check("P3 %s/%s: never 'All stages ... evaluated'" % (label, name),
                      "All stages" not in note, note)
                check("P3 %s/%s: states NOT a clean result" % (label, name),
                      note.startswith("NOT a clean result"), note)
    # Stage-level: complete-at-budget is NOT Evaluated.
    cov = FX.coverage_report(state_of(_C=stage("done", "complete-at-budget")))
    check("P3: a done stage that ended at budget is not evaluated",
          cov["stages"]["C"]["evaluated"] is False)
    # The contradiction case: a failed gate with no run_status must NOT be
    # reported as complete (it was before: coverage_complete stayed True).
    cov = gen.coverage_report(state_of(_E=stage("failed")))
    check("P3: failed gate with no run is never counted as complete",
          cov["coverage_complete"] is False and "E" in cov["never_evaluated"],
          cov)
    html = gen.coverage_html(state_of(_E=stage("failed")))
    check("P3: the failed stage's own row renders NEVER EVALUATED",
          re.search(r"<th>E — [^<]*</th><td>NEVER EVALUATED</td>", html)
          is not None, html[-400:])
    html = gen.coverage_html(state_of(_C=stage("done", "complete-at-budget")))
    check("P3: budget-ended stage renders PARTIAL",
          "PARTIAL" in html and "run state: complete-at-budget" in html)
    # Not supplied at all.
    check("P3: run_state(None) is unknown",
          gen.run_state(None) == "unknown" and FX.run_state(None) == "unknown")
    # All-N/A-except: a complete run with D not applicable is still complete.
    cov = FX.coverage_report(state_of())
    check("P3: a complete run with an explicit N/A stage is complete",
          cov["coverage_complete"] is True and cov["not_applicable"] == ["D"])
    # Drift guard: the two copies agree on every fixture.
    for name, (st, _c, _s) in cases.items():
        check("P3 drift: fixloop and generator agree on %s" % name,
              FX.coverage_report(st) == gen.coverage_report(st)
              and FX.coverage_note(st) == gen.coverage_note(st)
              and FX.run_state(st) == gen.run_state(st))


# --------------------------------------------- P3 / H9 generator end-to-end
def write_findings(path):
    findings = [{
        "target": TARGET, "finding": "Reflected XSS in search",
        "severity": "high", "poc_status": "validated",
        "parameter": "q", "endpoint": "/search",
        "evidence": "response reflected the payload",
        "cve_cwe": "CWE-79", "stage": "E", "tool": "deterministic_probe",
        "poc": {"commands": ["curl -s http://192.0.2.50/search?q=x"],
                "output": "x"},
    }, {
        "target": TARGET, "finding": "Candidate header issue",
        "severity": "low", "poc_status": "unvalidated",
        "parameter": "N/A", "endpoint": "/", "evidence": "header missing",
        "cve_cwe": "CWE-693", "stage": "B", "tool": "deepeye_scan",
    }]
    path.write_text(json.dumps({"target": TARGET, "findings": findings,
                                "runs": []}), encoding="utf-8")


def run_gen(out_dir, stage_path, extra=()):
    findings = out_dir.parent / "findings.json"
    if not findings.exists():
        write_findings(findings)
    cmd = [sys.executable, "-I", str(GENERATOR), "--findings", str(findings),
           "--out-dir", str(out_dir), "--target", TARGET,
           "--date", "2026-11-29"]
    if stage_path is not None:
        cmd += ["--stage-state", str(stage_path)]
    cmd += list(extra)
    env = dict(os.environ)
    env["PIPELINE_DIR"] = str(PIPE)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                          env=env)
    summary = None
    for line in proc.stdout.splitlines():
        if line.startswith("REPORT_JSON:"):
            summary = json.loads(line[len("REPORT_JSON:"):])
    return proc.returncode, summary, proc.stderr


def test_generator_h9():
    base = TMP / "gen"
    base.mkdir(exist_ok=True)
    st_path = base / "stage_state.json"

    # 1) --require-terminal + incomplete run: refused, NOTHING written.
    out1 = base / "refuse"
    st_path.write_text(json.dumps(state_of(_E=stage("pending"))))
    rc, summ, err = run_gen(out1, st_path, ["--require-terminal"])
    check("H9: --require-terminal refuses an incomplete run with exit 3",
          rc == 3 and summ and summ.get("status") == "refused", (rc, summ, err))
    check("H9: a refused run writes no report and no queue",
          not out1.exists() or not any(out1.iterdir()),
          list(out1.iterdir()) if out1.exists() else "none")

    # 2) --require-terminal + complete run: written, terminal true, no banner.
    out2 = base / "complete"
    # R15 (WS-FIX): a complete run must record its triage count, and it must
    # equal the findings emitted. The fixture writes 2 findings, so stage F
    # records findings_triaged=2. Without that count the run is "partial".
    _complete = state_of()
    _complete["stages"]["F"]["progressCounters"] = {"findings_triaged": 2}
    st_path.write_text(json.dumps(_complete))
    rc, summ, err = run_gen(out2, st_path, ["--require-terminal"])
    check("H9: a complete run passes --require-terminal (exit 0)",
          rc == 0 and summ and summ.get("terminal") is True
          and summ.get("run_state") == "complete", (rc, summ, err))
    html = next(out2.glob("report_*.html")).read_text(encoding="utf-8")
    check("H9: a complete run carries no RUN NOT COMPLETE banner",
          "RUN NOT COMPLETE" not in html)

    # 3) No flag + partial run: written, but says so, before any count.
    out3 = base / "partial"
    st_path.write_text(json.dumps(state_of(_C=stage("done", "complete-at-budget"))))
    rc, summ, err = run_gen(out3, st_path)
    check("P3: a partial run is written (no flag) with terminal false",
          rc == 0 and summ and summ.get("terminal") is False
          and summ.get("run_state") == "partial", (rc, summ, err))
    html = next(out3.glob("report_*.html")).read_text(encoding="utf-8")
    check("P3: a partial run's report carries the RUN NOT COMPLETE banner",
          "RUN NOT COMPLETE (partial)" in html)
    check("P3: the partial report never says 'All stages' evaluated",
          "All stages" not in html)

    # 4) Corrupt stage state: recorded in degraded, not silently empty.
    reset_degraded()
    out4 = base / "corrupt"
    st_path.write_text('{"stages": {"A": {"status": "do')
    rc, summ, err = run_gen(out4, st_path)
    rows = D.read_rows()
    check("H2: a corrupt --stage-state is recorded in runs/degraded.json",
          any("generate_report" in r["reason"] for r in rows), rows)
    check("H2: a corrupt stage state reads as incomplete, never complete",
          rc == 0 and summ and summ.get("run_state") == "incomplete",
          (rc, summ, err))
    reset_degraded()

    # 5) A missing stage-state file is NOT degraded (no such file = no state).
    out5 = base / "missing"
    rc, summ, err = run_gen(out5, base / "does-not-exist.json")
    check("H2: a missing stage-state file is not recorded as degraded",
          not any("generate_report" in r["reason"] for r in D.read_rows()))
    reset_degraded()


# ------------------------------------------------------------------ T5 nikto
NIKTO_FIXTURE = ("# fixture default\n"
                 "EXECDIR=/var/lib/nikto\n"
                 "PLUGINDIR=/var/lib/nikto/plugins\n"
                 "UPDATES=yes\n"
                 "CLIOPTS=\n")


def test_nikto():
    fixture = TMP / "nikto-default.txt"
    fixture.write_text(NIKTO_FIXTURE, encoding="utf-8")
    check("T5: _nikto_disable_updates turns UPDATES=yes off",
          "UPDATES=no" in TC._nikto_disable_updates(NIKTO_FIXTURE)
          and "UPDATES=yes" not in TC._nikto_disable_updates(NIKTO_FIXTURE))
    check("T5: an absent UPDATES key is added explicitly as no",
          TC._nikto_disable_updates("EXECDIR=/x\n").strip().endswith("UPDATES=no"))
    check("T5: a commented UPDATES line is not treated as the setting",
          "#UPDATES=yes" in TC._nikto_disable_updates("#UPDATES=yes\n")
          and TC._nikto_disable_updates("#UPDATES=yes\n").count("UPDATES=no") == 1)

    saved_default = TC.NIKTO_DEFAULT_CONFIG
    try:
        TC.NIKTO_DEFAULT_CONFIG = fixture
        stock = TC._build_nikto_config_text([], upstream=False)
        check("T5: non-upstream overlay keeps the Debian path keys",
              "EXECDIR=/var/lib/nikto" in stock and "UPDATES=no" in stock
              and "UPDATES=yes" not in stock, stock)
        up = TC._build_nikto_config_text([], upstream=True)
        check("T5: upstream overlay drops the Debian path keys and sets no",
              "EXECDIR" not in up and "UPDATES=no" in up
              and "UPDATES=yes" not in up, up)
        check("T5: the system default file is never edited",
              fixture.read_text(encoding="utf-8") == NIKTO_FIXTURE)

        # Plain run (no auth material): must still get a per-run overlay.
        orig_upstream = TC._nikto_is_upstream
        TC._nikto_is_upstream = lambda: False
        try:
            out = TMP / "plain-run.conf"
            path, mech = TC.nikto_config_for_run(TARGET, out)
            check("T5: a plain run (no auth) gets a per-run overlay",
                  path is not None and Path(path).exists() and mech == [],
                  (path, mech))
            text = Path(path).read_text(encoding="utf-8")
            check("T5: the plain-run overlay has UPDATES=no",
                  "UPDATES=no" in text and "UPDATES=yes" not in text, text)
            mode = oct(Path(path).stat().st_mode & 0o777)
            check("T5: the overlay is 0600", mode == "0o600", mode)
            Path(path).unlink()

            # Authenticated run: Basic auth line plus UPDATES=no. The creds
            # file is written into this test's own PIPELINE_DIR (the module
            # binds its paths at import, so the dir cannot be swapped later).
            # Written AFTER scope.txt so it is not "stale" (F-11 rule).
            basic_env = PIPE / ".target-basic-auth.env"
            basic_env.write_text(
                "BASIC_AUTH_USER=tester\nBASIC_AUTH_PASS=fixturepass\n")
            os.chmod(basic_env, 0o600)
            try:
                out2 = TMP / "auth-run.conf"
                p2, m2 = TC.nikto_config_for_run(TARGET, out2)
                t2 = Path(p2).read_text(encoding="utf-8") if p2 else ""
                check("T5: an authenticated run carries CLIOPTS and UPDATES=no",
                      p2 is not None and "CLIOPTS=-id tester:fixturepass" in t2
                      and "UPDATES=no" in t2 and "basic" in m2,
                      (m2, t2[-200:]))
                if p2:
                    Path(p2).unlink()
            finally:
                basic_env.unlink()
        finally:
            TC._nikto_is_upstream = orig_upstream

        # A missing default config must REFUSE, never fall back to stock.
        TC.NIKTO_DEFAULT_CONFIG = TMP / "no-such-config.txt"
        refused = False
        try:
            TC.nikto_config_for_run(TARGET, TMP / "refused.conf")
        except ValueError:
            refused = True
        check("T5: a missing default config refuses the run (ValueError)",
              refused)
    finally:
        TC.NIKTO_DEFAULT_CONFIG = saved_default


# ------------------------------------------------------------------- T4 / H12
def test_evidence_taxonomy():
    reset_degraded()
    check("T4: a known level normalizes to itself",
          DV.normalize_evidence_level("proven") == "proven")
    check("T4: an unknown level normalizes to not-established, never proven",
          DV.normalize_evidence_level("PROVEN") == "not-established"
          and DV.normalize_evidence_level("definitely") == "not-established")
    check("T4: a missing level normalizes to not-established",
          DV.normalize_evidence_level(None) == "not-established")
    check("T4: an unknown non-empty level is recorded as degraded",
          any("unknown evidence level" in r["reason"] for r in D.read_rows()),
          D.read_rows())
    check("T4: evidence_at_least orders the taxonomy",
          DV.evidence_at_least("proven", "observed")
          and DV.evidence_at_least("observed", "observed")
          and not DV.evidence_at_least("inferred", "observed")
          and not DV.evidence_at_least("bogus", "inferred"))
    try:
        DV.evidence_at_least("proven", "bogus")
        raised = False
    except ValueError:
        raised = True
    check("T4: an unknown minimum is refused", raised)

    marker = {"body_contains": "XSS-OK", "status": 200}
    full = DV.evaluate_proof(
        [{"step": 1, "status": 200, "body": "XSS-OK here", "headers": {}}],
        [marker])
    check("T4: all markers observed -> proven",
          full["evidence_level"] == "proven", full)
    part = DV.evaluate_proof(
        [{"step": 1, "status": 200, "body": "nothing", "headers": {}}],
        [{"body_contains": "XSS-OK"}, {"body_contains": "never"}])
    check("T4: no marker observed -> inferred",
          part["evidence_level"] == "inferred", part)
    none = DV.evaluate_proof([], [marker])
    check("T4: no step ran -> not-established",
          none["evidence_level"] == "not-established", none)

    base = {"deterministic": {"result": "proven"},
            "llm": {"verdict": "exploitable"},
            "assertions": {"all_satisfied": True}, "debate": {}}
    good = dict(base, prove={"evidence_level": "proven"})
    bogus = dict(base, prove={"evidence_level": "bogus"})
    check("T4: a proven prove step with all layers validates",
          DV.compute_confidence(good)["validation_status"] == "validated")
    check("T4: an unknown evidence level never validates a finding",
          DV.compute_confidence(bogus)["validation_status"] != "validated",
          DV.compute_confidence(bogus))
    reset_degraded()


def main():
    try:
        test_degraded()
        test_coverage_p3()
        test_generator_h9()
        test_nikto()
        test_evidence_taxonomy()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print("READINESS REPORTS TEST: %d passed, %d failed" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
