#!/usr/bin/env python3
"""End-of-run choice (2026-11-29).

After every stage (A-G and R) is terminal, the console asks the human:
clear target credentials and session data, retest the scan, or keep
everything. Runs in a TEMP PIPELINE_DIR, makes no network calls, and never
touches the real credential files or tool admin logins.
Usage: <hexstrike venv python> tests/test_end_of_run.py
"""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-end-of-run-"))
TARGET = "http://192.0.2.20/login"
(TMP / "scope.txt").write_text("# scope\n" + TARGET + "\n")
(TMP / "findings.json").write_text(json.dumps({"findings": []}))
os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(UNIFIED_MCP))

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name} :: {extra}")


def write_creds():
    (TMP / ".target-app-accounts.env").write_text("APP_CUSTOMER=fixture@x.invalid:fixture\n")
    (TMP / ".target-basic-auth.env").write_text("BASIC_AUTH_USER=u\nBASIC_AUTH_PASS=p\n")
    (TMP / ".target-replay-session-192_0_2_20.json").write_text(json.dumps({"cookie": "c=1"}))
    # Tool admin logins must never be touched by this feature.
    (TMP / ".redamon-admin.env").write_text("ADMIN=keep\n")


def set_stages(done_all: bool, skip: str = ""):
    data = S._default_stage_state(TARGET)
    for s in S.STAGES:
        if done_all and s != skip:
            data["stages"][s]["status"] = "done"
    S.save_stage_state(data)


def run():
    global S
    import server as S  # noqa: E402
    import target_credentials as tc  # noqa: E402

    # 1. Pending while a stage is open.
    set_stages(done_all=True, skip="E")
    r = S.end_of_run()
    check("end_of_run is pending while E is open",
          r.get("status") == "pending" and "E" in r.get("pending_stages", []), str(r)[:200])
    check("pending response asks no question", "question" not in r)
    r = S.end_of_run_action("retest", approved=True)
    check("end_of_run_action refused while the run is open",
          r.get("status") == "refused", str(r)[:200])

    # 2. Ready once every stage is terminal (done or na).
    set_stages(done_all=True)
    write_creds()
    r = S.end_of_run()
    check("end_of_run is ready when all stages are done", r.get("status") == "ready", str(r)[:200])
    check("ready response carries the question",
          "clear the stored credentials" in r.get("question", ""))
    actions = [o["action"] for o in r.get("options", [])]
    check("three options: clear_credentials, retest, keep",
          actions == ["clear_credentials", "retest", "keep"], str(actions))
    check("ready response lists the credential files it would delete",
          ".target-app-accounts.env" in r["options"][0]["detail"])
    check("ready response never prints a credential value",
          "fixture@x.invalid" not in json.dumps(r) and "u" != "" and "c=1" not in json.dumps(r))

    # 3. Unapproved actions change nothing.
    creds_before = tc.list_target_credentials()
    r = S.end_of_run_action("clear_credentials")
    check("clear_credentials without approval is a proposal",
          r.get("status") == "proposal_only", str(r)[:200])
    check("unapproved clear deletes no credential file",
          tc.list_target_credentials() == creds_before and creds_before != [],
          str(tc.list_target_credentials()))
    r = S.end_of_run_action("retest")
    check("retest without approval is a proposal", r.get("status") == "proposal_only")
    check("unapproved retest keeps stages done",
          S.load_stage_state()["stages"]["G"]["status"] == "done")

    # 4. Unknown action is refused.
    r = S.end_of_run_action("delete_everything", approved=True)
    check("unknown action refused", r.get("status") == "refused", str(r)[:200])

    # 5. Approved keep: no change.
    r = S.end_of_run_action("keep", approved=True)
    check("approved keep succeeds without changes",
          r.get("status") == "ok" and (TMP / ".target-app-accounts.env").exists())

    # 6. Approved retest: stages reset, credentials and findings kept.
    r = S.end_of_run_action("retest", approved=True)
    check("approved retest succeeds", r.get("status") == "ok", str(r)[:200])
    check("retest resets every stage to pending",
          all(S.load_stage_state()["stages"][s]["status"] == "pending" for s in S.STAGES))
    check("retest keeps the target credentials",
          (TMP / ".target-app-accounts.env").exists() and (TMP / ".target-basic-auth.env").exists())
    check("retest keeps findings.json", (TMP / "findings.json").exists())

    # 7. Approved clear: removes target credentials only.
    set_stages(done_all=True)
    write_creds()
    r = S.end_of_run_action("clear_credentials", approved=True)
    check("approved clear succeeds", r.get("status") == "ok", str(r)[:200])
    left = tc.list_target_credentials()
    check("no target credential files remain", left == [], str(left))
    check("clear removed the app-account, basic-auth and replay files",
          set(r.get("removed", [])) == {".target-app-accounts.env", ".target-basic-auth.env",
                                       ".target-replay-session-192_0_2_20.json"},
          str(r.get("removed")))
    check("clear keeps findings.json", (TMP / "findings.json").exists())
    check("clear keeps the tool admin login (not a target credential)",
          (TMP / ".redamon-admin.env").exists())
    check("clear keeps the scope", (TMP / "scope.txt").exists())


if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nEND OF RUN TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
