#!/usr/bin/env python3
"""Stage C (PentAGI), D (Shannon) and E (Strix) wiring: proposal, gate, execution path.

Isolated: every external call is replaced. No GraphQL request, no subprocess or Docker
command, no live state file (run folders, stage state, approvals.log) is touched.
Run: MCP_TEST_PYTHON=<py> <py> -I test_stage_cde_wiring.py
"""
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER_DIR = HERE.parent
sys.path.insert(0, str(SERVER_DIR))

spec = importlib.util.spec_from_file_location("server_cde", SERVER_DIR / "server.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

PASSES, FAILS = [], []


def check(name, cond, detail=""):
    print(("PASS: " if cond else "FAIL: ") + name + ("" if cond else "  " + str(detail)[:300]))
    (PASSES if cond else FAILS).append(name)


TMP = Path(tempfile.mkdtemp(prefix="cde-wiring-"))
TARGET = "https://app.example.test/login"
SRC = TMP / "repo"
SRC.mkdir()

# ---- isolate everything the tools would touch -------------------------------
S.PIPELINE_DIR = TMP              # keep run-session reads out of the live repo
S.STRIX_RUNS_DIR = TMP / "strix"
S.SHANNON_RUNS_DIR = TMP / "shannon"
S.target_in_scope = lambda t: (True, "")
S._verified_domain_check_scope = lambda *a, **k: {"allowed": True}
S._set_waiting = lambda *a, **k: None          # proposal() would write the live stage state
approval_rows = []
S.log_approval = lambda *a, **k: approval_rows.append(a)
gate_result = {"value": None}
S._check_stage_gate = lambda *a, **k: gate_result["value"]
S._brain_rows = lambda target: [{"title": "Reflected XSS", "url": TARGET, "parameter": "q",
                                 "severity": "high", "evidence": "", "finding": "xss"}]
S.PENTAGI_POLL_S = 0
live = {"pentagi_api": {"state": "up", "detail": "HTTP 200"},
        "shannon_temporal": {"state": "up", "detail": "port 7233 accepting"}}
S.live_service_status = lambda: dict(live)

real_run, real_popen = S.subprocess.run, S.subprocess.Popen
gql_calls = []
fake_gql = {"status": "finished"}


def fake_gql_fn(query, variables=None, timeout=60):
    gql_calls.append((query, variables))
    if "createFlow" in query:
        return {"createFlow": {"id": "42", "status": "created"}}
    if "flow(flowId" in query:
        return {"flow": {"id": 42, "status": fake_gql["status"]}}
    if "tasks(flowId" in query:
        return {"tasks": [{"id": 1, "status": "finished", "result": "OK"}]}
    if "messageLogs(flowId" in query:
        return {"messageLogs": [{"type": "report", "message": "", "result": "SUCCESS"}]}
    return {}


S._pentagi_gql = fake_gql_fn
S._pentagi_token = lambda: "test-token-not-real"

run_calls = []


def fake_run(args, **kw):
    run_calls.append((args, kw))
    cwd = Path(kw.get("cwd", TMP))
    (cwd / "strix_runs" / "run-fake").mkdir(parents=True, exist_ok=True)

    class R:
        returncode = 0
        stdout = ""
        stderr = ""
    return R()


popen_calls = []


class FakePopen:
    pid = os.getpid()

    def __init__(self, args, **kw):
        popen_calls.append((args, kw))
        self.pid = 4242424   # not a live pid: the run reads as complete


def reset():
    gql_calls.clear()
    run_calls.clear()
    popen_calls.clear()
    approval_rows.clear()
    gate_result["value"] = None
    fake_gql["status"] = "finished"
    live["pentagi_api"] = {"state": "up", "detail": "HTTP 200"}
    live["shannon_temporal"] = {"state": "up", "detail": "port 7233 accepting"}


try:
    S.subprocess.run = fake_run
    S.subprocess.Popen = FakePopen

    # ---- C: PentAGI ------------------------------------------------------------
    reset()
    r = S.pentagi_sweep(TARGET, approved=False)
    check("C unapproved: proposal only", r["status"] == "proposal_only", r)
    check("C unapproved: no GraphQL mutation", not any("createFlow" in q for q, _ in gql_calls))

    reset()
    gate_result["value"] = {"status": "refused", "reason": "stage order: A pending"}
    r = S.pentagi_sweep(TARGET, approved=True)
    check("C approved: stage gate refusal returned first", r.get("status") == "refused", r)
    check("C approved: gate blocks before any flow", not any("createFlow" in q for q, _ in gql_calls))

    reset()
    r = S.pentagi_sweep(TARGET, approved=True)
    check("C approved: flow created on claude-code",
          any(v and v.get("p") == "claude-code" for _, v in gql_calls if v), gql_calls)
    check("C approved: prompt names only the approved target",
          any(v and TARGET in str(v.get("i", "")) for _, v in gql_calls if v))
    check("C approved: status complete with flow id",
          r.get("status") == "complete" and r.get("flow_id") == "42", r)

    reset()
    live["pentagi_api"] = {"state": "down", "detail": "URLError"}
    r = S.pentagi_sweep(TARGET, approved=False)
    check("C PentAGI down: proposal shown first (API check deferred to execution)",
          r["status"] == "proposal_only", r)
    # Verify that approved=True with PentAGI down returns unavailable
    r2 = S.pentagi_sweep(TARGET, approved=True)
    check("C PentAGI down + approved=True: unavailable with the start command",
          r2["status"] == "unavailable" and "docker compose up" in r2["reason"], r2)

    reset()
    fake_gql["status"] = "running"
    r = S.pentagi_sweep(TARGET, action_id="flow:42")
    check("C status read: returns flow snapshot, no mutation",
          r.get("flow_id") == "42" and not any("createFlow" in q for q, _ in gql_calls), r)

    reset()
    S._verified_domain_check_scope = lambda *a, **k: {"allowed": False, "reason": "x"}
    r = S.pentagi_sweep(TARGET, approved=False)
    check("C domain refused: no proposal", r["status"] != "proposal_only", r)
    S._verified_domain_check_scope = lambda *a, **k: {"allowed": True}

    # ---- E: Strix ----------------------------------------------------------------
    reset()
    r = S.strix_validate(TARGET, approved=False)
    check("E unapproved: proposal only", r["status"] == "proposal_only", r)
    check("E unapproved: nothing run", not run_calls)

    reset()
    S._brain_rows = lambda t: []
    r = S.strix_validate(TARGET, approved=False)
    check("E no candidates: refused", r["status"] == "refused"
          and "unvalidated candidates" in r["reason"], r)
    S._brain_rows = lambda t: [{"title": "Reflected XSS", "url": TARGET, "parameter": "q",
                                "severity": "high", "evidence": "", "finding": "xss"}]

    reset()
    gate_result["value"] = {"status": "refused", "reason": "stage order"}
    r = S.strix_validate(TARGET, approved=True)
    check("E approved: gate refusal, nothing run", r.get("status") == "refused" and not run_calls, r)

    reset()
    r = S.strix_validate(TARGET, approved=True)
    check("E approved: Strix ran once", len(run_calls) == 1, run_calls)
    args, kw = run_calls[0] if run_calls else ([], {})
    # Stage E must be non-interactive with an explicit scan mode and a bounded
    # budget. The mode is "standard" by default (quick was too shallow to
    # prove/refute candidates -- see STRIX_SCAN_MODE); accept any valid mode.
    _mode = args[args.index("-m") + 1] if "-m" in args else None
    check("E approved: non-interactive run on the target with a valid mode + budget cap",
          "-n" in args and "-t" in args and TARGET in args
          and _mode in ("quick", "standard", "deep")
          and "--max-budget" in args and "--max-turns" in args, args)
    env = kw.get("env", {})
    check("E approved: model left to /model (STRIX_LLM=claude-code/)",
          env.get("STRIX_LLM") == "claude-code/", env.get("STRIX_LLM"))
    check("E approved: no billing variable in the child environment",
          not any(k in env for k in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")))
    check("E approved: instruction names the candidate and forbids other hosts",
          any("Reflected XSS" in a for a in args) and any("Do not test any other host" in a for a in args))
    check("E approved: result carries an import", "validated" in r and r.get("exit_code") == 0, r)

    # ---- D: Shannon --------------------------------------------------------------
    reset()
    r = S.shannon_whitebox(TARGET, source_dir="", approved=False)
    check("D without source_dir: not applicable", r["status"] == "not-applicable", r)

    reset()
    r = S.shannon_whitebox(TARGET, source_dir=str(SRC), approved=False)
    check("D unapproved: proposal only", r["status"] == "proposal_only", r)
    check("D unapproved: nothing started", not popen_calls)

    reset()
    gate_result["value"] = {"status": "refused", "reason": "stage order"}
    r = S.shannon_whitebox(TARGET, source_dir=str(SRC), approved=True)
    check("D approved: gate refusal, nothing started", r.get("status") == "refused" and not popen_calls, r)

    reset()
    live["shannon_temporal"] = {"state": "down", "detail": "refused"}
    r = S.shannon_whitebox(TARGET, source_dir=str(SRC), approved=False)
    check("D Temporal down: unavailable", r["status"] == "unavailable", r)

    reset()
    r = S.shannon_whitebox(TARGET, source_dir=str(SRC), approved=True)
    check("D approved: started in background", r["status"] == "started", r)
    check("D approved: node 22 runs the worker on the approved target and repo",
          popen_calls and TARGET in popen_calls[0][0] and str(SRC) in popen_calls[0][0],
          popen_calls)
    check("D approved: Temporal address set for the child",
          popen_calls and popen_calls[0][1].get("env", {}).get("TEMPORAL_ADDRESS") == "127.0.0.1:7233")
    run_name = r.get("run", "")
    rs = S._shannon_status(run_name, TARGET)
    check("D status: run reads complete once its pid is gone",
          rs["status"] == "complete", rs)
    dlv = SRC / ".shannon" / "deliverables"
    dlv.mkdir(parents=True, exist_ok=True)
    (dlv / "findings.md").write_text("SQLi candidate on /login")
    rs = S._shannon_status(run_name, TARGET)
    check("D status: deliverables imported as UNVALIDATED candidates",
          rs["deliverables"] and "UNVALIDATED" in rs["note"], rs)
finally:
    S.subprocess.run = real_run
    S.subprocess.Popen = real_popen

print()
print("STAGE C/D/E WIRING TEST: %d passed, %d failed" % (len(PASSES), len(FAILS)))
if __name__ == "__main__":
    sys.exit(1 if FAILS else 0)
