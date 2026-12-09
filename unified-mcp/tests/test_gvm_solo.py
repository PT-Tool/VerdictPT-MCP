#!/usr/bin/env python3
"""GVM solo step: the ask at start, the yes/no record, and the approval gate.

Isolated: GVM_CHOICE_FILE and GVM_LOG_DIR point at a temp dir, log_approval is
replaced, and run_cmd and subprocess.Popen are recorded instead of run. No
docker command runs and approvals.log is not written.
Run: MCP_TEST_PYTHON=<py> <py> -I test_gvm_solo.py
"""
import importlib.util
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER_DIR = HERE.parent
sys.path.insert(0, str(SERVER_DIR))

spec = importlib.util.spec_from_file_location("server_gvm", SERVER_DIR / "server.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

FAILS = []
PASSES = []


def check(name, cond, detail=""):
    print(("PASS: " if cond else "FAIL: ") + name + ("" if cond else "  " + str(detail)))
    (PASSES if cond else FAILS).append(name)


tmp = Path(tempfile.mkdtemp(prefix="gvm-solo-test-"))
S.PIPELINE_DIR = tmp          # keep run-session reads out of the live repo
S.GVM_CHOICE_FILE = tmp / "gvm-choice.json"
S.GVM_LOG_DIR = tmp / "gvm-solo"

approval_rows = []
S.log_approval = lambda *a, **k: approval_rows.append(a)

run_calls = []
run_result = {"ok": True, "output": ""}


def fake_run_cmd(cmd, timeout, cwd=None, env_extra=None, stage="", label=""):
    run_calls.append(cmd)
    if cmd.startswith("docker ps"):
        return {"ok": True, "output": "\n".join(preflight_running)}
    return dict(run_result)


S.run_cmd = fake_run_cmd

popen_calls = []


class FakePopen:
    def __init__(self, args, **kw):
        popen_calls.append(args)


S.subprocess.Popen = FakePopen

preflight_running = ["redamon-webapp", "shannon-temporal"]
preflight_free = [100.0]
S.shutil.disk_usage = lambda p: type("U", (), {"free": preflight_free[0] * 1e9})()


def reset():
    run_calls.clear()
    popen_calls.clear()
    approval_rows.clear()
    if S.GVM_CHOICE_FILE.exists():
        S.GVM_CHOICE_FILE.unlink()


# 1. No answer: the human is asked.
reset()
r = S.gvm_solo()
check("ask: empty answer returns a question", r["status"] == "question", r)
check("ask: options are yes and no", r.get("options") == ["yes", "no"], r)
check("ask: question text is the GVM question", "Do you want GVM" in r["question"], r)
check("ask: nothing executed", not run_calls and not popen_calls)

# 2. no: GVM stays off, recorded, nothing started.
reset()
r = S.gvm_solo(answer="no")
check("no: status off", r["status"] == "off", r)
check("no: choice recorded as off", (S._gvm_choice_read() or {}).get("choice") == "off")
check("no: no docker stop/down/up",
      not any(c.startswith(("docker stop", "./redamon.sh")) for c in run_calls), run_calls)
check("no: no Popen", not popen_calls)

# 3. yes without approval: proposal only, exact commands shown, nothing run.
reset()
r = S.gvm_solo(answer="yes")
check("yes unapproved: proposal_only", r["status"] == "proposal_only", r)
check("yes unapproved: command names Temporal stop, redamon down and up --gvm",
      all(s in r["command"] for s in ("docker stop shannon-temporal",
                                      "./redamon.sh down", "./redamon.sh up --gvm")), r)
check("yes unapproved: no stop/down/up executed",
      not any(c.startswith(("docker stop", "./redamon.sh")) for c in run_calls), run_calls)
check("yes unapproved: no Popen", not popen_calls)

# 4. yes approved but blocked (disk low): refused, nothing stopped.
reset()
preflight_free[0] = 5.0
r = S.gvm_solo(answer="yes", approved=True)
check("yes blocked: refused on low disk", r["status"] == "refused"
      and "GB free" in r["reason"], r)
check("yes blocked: nothing stopped",
      not any(c.startswith(("docker stop", "./redamon.sh")) for c in run_calls), run_calls)
preflight_free[0] = 100.0

# 5. yes approved, clean: Temporal stops, RedAmon down, GVM started, choice yes.
reset()
preflight_running[:] = ["redamon-webapp", "shannon-temporal"]
r = S.gvm_solo(answer="yes", approved=True)
check("yes approved: started", r["status"] == "started", r)
check("yes approved: Temporal stopped first",
      run_calls.index("docker stop shannon-temporal") < run_calls.index("./redamon.sh down"),
      run_calls)
check("yes approved: GVM started with up --gvm",
      popen_calls and popen_calls[0] == ["./redamon.sh", "up", "--gvm"], popen_calls)
check("yes approved: choice recorded as yes", (S._gvm_choice_read() or {}).get("choice") == "yes")
check("yes approved: EXECUTED logged", any(row[4] == "EXECUTED" for row in approval_rows),
      approval_rows)

# 6. yes approved but an outside container is running: refused.
reset()
preflight_running[:] = ["redamon-webapp", "pentagi"]
r = S.gvm_solo(answer="yes", approved=True)
check("yes outside-container: refused", r["status"] == "refused"
      and "pentagi" in r["reason"], r)
check("yes outside-container: no Popen", not popen_calls)
preflight_running[:] = ["redamon-webapp", "shannon-temporal"]

# 7. stop: proposal, then approved run brings Temporal back.
reset()
r = S.gvm_solo(answer="stop")
check("stop unapproved: proposal_only", r["status"] == "proposal_only", r)
check("stop unapproved: nothing run", not run_calls, run_calls)
reset()
r = S.gvm_solo(answer="stop", approved=True)
check("stop approved: stopped", r["status"] == "stopped", r)
check("stop approved: Temporal started again", "docker start shannon-temporal" in run_calls,
      run_calls)
check("stop approved: choice off", (S._gvm_choice_read() or {}).get("choice") == "off")

# 8. status is read-only; invalid answer refused.
reset()
r = S.gvm_solo(answer="status")
check("status: ok, no execution", r["status"] == "ok" and not popen_calls)
r = S.gvm_solo(answer="maybe")
check("invalid answer refused", r["status"] == "refused", r)

# 9. start_run carries the GVM question on its proposal (read the source: the proposal
# path needs a live scope entry and readiness files).
src = (SERVER_DIR / "server.py").read_text()
check("start_run attaches gvm_question to its proposal",
      '_p["gvm_question"] = GVM_QUESTION' in src)

print()
print("GVM SOLO TEST: %d passed, %d failed" % (len(PASSES), len(FAILS)))
if __name__ == "__main__":
    sys.exit(1 if FAILS else 0)
