"""Brain wiring suite (Verdict, 2026-12-01). Run standalone:
  <hexstrike venv python> -I tests/test_brain_wiring.py

Covers the one brain (console_brain.py) and the three brain-wired MCP tools
(pentagi_sweep C, strix_validate E, shannon_whitebox D):
  * the brain runs with billing variables stripped, no tools, no MCP servers,
    and a timeout (checked with a fake `claude` on PATH, no network);
  * the planner's rules (scope, methods, headers, bodies, controls, limits);
  * planning sends nothing, and approval runs exactly one saved action;
  * stage order is checked before an approved action runs;
  * source review (D) works on a fixture tree and keeps only known files;
  * one real approved probe runs against a local fixture server.

Everything writes to a temp PIPELINE_DIR. No live brain call, no live scope.
"""
import http.server
import json
import os
import stat
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
UNIFIED = HERE.parent
sys.path.insert(0, str(UNIFIED))

RUN = Path(tempfile.mkdtemp(prefix="verdict-brain-test-"))
(RUN / "runs").mkdir(parents=True, exist_ok=True)
(RUN / "scope.txt").write_text("127.0.0.1\n", encoding="utf-8")
import shutil as _sh  # noqa: E402
_sh.copy(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "ports.json"), RUN / "ports.json")
os.environ["PIPELINE_DIR"] = str(RUN)
os.environ["VERDICT_TEST_MODE"] = "1"

import console_brain as CB  # noqa: E402
import brain_stages as BS  # noqa: E402

CB.BRAIN_CWD = RUN / "brain-cwd"
CB.CALL_LOG = RUN / "runs" / "brain-calls.jsonl"
BS.PLAN_DIR = RUN / "runs" / "brain-plans"

FAILS = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else " :: " + str(detail)))
    if not ok:
        FAILS.append(name)


def in_scope_stub(url):
    return (url.startswith("https://ok.example"), "host not in scope")


ALLOWED = {"dalfox", "sqlmap", "nuclei"}

# ------------------------------------------------------------ 1. the brain
os.environ["ANTHROPIC_API_KEY"] = "sk-test-not-real"
os.environ["CLAUDE_CODE_OAUTH_TOKEN"] = "oauth-test-not-real"
env = CB.child_env()
check("brain: billing variables are removed from the child environment",
      "ANTHROPIC_API_KEY" not in env and "CLAUDE_CODE_OAUTH_TOKEN" not in env)
check("brain: the caller's own environment is not changed",
      os.environ.get("ANTHROPIC_API_KEY") == "sk-test-not-real")
del os.environ["ANTHROPIC_API_KEY"]
del os.environ["CLAUDE_CODE_OAUTH_TOKEN"]

FAKE = Path(tempfile.mkdtemp(prefix="fake-claude-"))
REC = FAKE / "record.txt"
script = FAKE / "claude"
script_text = (
    "#!/bin/sh\n"
    "cat > /dev/null\n"
    "{ for a in \"$@\"; do printf '%s\\n' \"ARG:$a\"; done; } > 'REC_PATH'\n"
    "printf 'ENV_ANTHROPIC_API_KEY=%s\\n' \"${ANTHROPIC_API_KEY:-unset}\" >> 'REC_PATH'\n"
    "if [ \"${FAKE_MODE:-ok}\" = sleep ]; then sleep 5; fi\n"
    "if [ \"${FAKE_MODE:-ok}\" = err ]; then\n"
    "  printf '%s' '{\"type\":\"result\",\"is_error\":true,\"result\":\"boom\"}'; exit 1; fi\n"
    "printf '%s' '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,"
    "\"result\":\"OK-TEXT\",\"session_id\":\"s1\",\"duration_ms\":5}'\n"
).replace("REC_PATH", str(REC))
script.write_text(script_text, encoding="utf-8")
script.chmod(script.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
ORIG_PATH = os.environ.get("PATH", "")
os.environ["PATH"] = str(FAKE) + os.pathsep + ORIG_PATH
os.environ["ANTHROPIC_API_KEY"] = "sk-test-not-real"

r = CB.ask("hello brain", "suite-ok", timeout_s=20)
check("brain: a reply comes back as text", r["status"] == "ok" and r["text"] == "OK-TEXT", r)
rec = REC.read_text(encoding="utf-8")
check("brain: no tools are granted (--tools with an empty value)",
      "ARG:--tools\nARG:\n" in rec, rec)
check("brain: no MCP servers and no saved session",
      "ARG:--strict-mcp-config" in rec and "ARG:--no-session-persistence" in rec, rec)
check("brain: the billing key does not reach the claude process",
      "ENV_ANTHROPIC_API_KEY=unset" in rec, rec)
log_text = CB.CALL_LOG.read_text(encoding="utf-8") if CB.CALL_LOG.exists() else ""
check("brain: the call log records purpose and sizes, never the prompt",
      "suite-ok" in log_text and "hello brain" not in log_text, log_text[-200:])

os.environ["FAKE_MODE"] = "sleep"
r = CB.ask("x", "suite-timeout", timeout_s=1)
check("brain: a reply that never comes is a timeout, not a hang", r["status"] == "timeout", r)
os.environ["FAKE_MODE"] = "err"
r = CB.ask("x", "suite-err")
check("brain: an error result is reported as error", r["status"] == "error", r)
os.environ["FAKE_MODE"] = "ok"

check("brain: an empty prompt is refused", CB.ask("   ", "x")["status"] == "refused")
check("brain: an oversize prompt is refused",
      CB.ask("a" * (CB.MAX_PROMPT_CHARS + 1), "x")["status"] == "refused")
os.environ["PATH"] = str(RUN)            # no claude on PATH
r = CB.ask("x", "suite-missing")
check("brain: no claude on PATH is unavailable (no crash)", r["status"] == "unavailable", r)
os.environ["PATH"] = ORIG_PATH

check("extract: JSON inside a code fence is found",
      CB.extract_json_object('```json\n{"a": 1}\n```') == {"a": 1})
check("extract: braces inside strings do not end the object",
      CB.extract_json_object('x {"a": "}{", "b": [1]} y') == {"a": "}{", "b": [1]})
check("extract: no JSON gives None", CB.extract_json_object("no json here") is None)

# ------------------------------------------------- 2. planner rules (pure)
good_probe = {"kind": "probe", "class": "sqli-error", "method": "GET",
              "url": "https://ok.example/app/item?id=1%27", "expect": "SQL syntax",
              "why": "quote breaks the query"}
acc, rej = BS.validate_actions({"actions": [good_probe]}, in_scope_stub, ALLOWED)
check("planner: a valid probe is accepted with an id", len(acc) == 1 and acc[0]["id"].startswith("a"), rej)
check("planner: the accepted probe keeps its path and query",
      acc and acc[0]["path"] == "/app/item?id=1%27", acc)


def refused(raw, label):
    a, r = BS.validate_actions({"actions": [raw]}, in_scope_stub, ALLOWED)
    check("planner refuses: " + label, not a and bool(r), (a, r))


refused(dict(good_probe, url="https://evil.example/x"), "out-of-scope host")
refused(dict(good_probe, url="ftp://ok.example/x"), "non-http scheme")
refused(dict(good_probe, url="https://ok.example/a/../b"), "'..' path segment")
refused(dict(good_probe, method="PUT"), "PUT (destructive)")
refused(dict(good_probe, method="DELETE"), "DELETE (destructive)")
refused(dict(good_probe, headers={"Cookie": "a=b"}), "Cookie header")
refused(dict(good_probe, headers={"Authorization": "x"}), "Authorization header")
refused(dict(good_probe, headers={"X-A": "1\r\nInjected: 1"}), "header line break")
refused(dict(good_probe, body="a" * 2001), "body over the limit")
refused(dict(good_probe, expect=""), "no expect marker")

acc, rej = BS.validate_actions({"actions": [
    {"kind": "hexstrike", "tool": "dalfox", "target": "https://ok.example/x?q=1",
     "extra_args": "--silence", "why": "ok"},
    {"kind": "hexstrike", "tool": "rm", "target": "https://ok.example/x", "extra_args": ""},
    {"kind": "hexstrike", "tool": "sqlmap", "target": "https://ok.example/x",
     "extra_args": "--batch; id"},
    {"kind": "hexstrike", "tool": "dalfox", "target": "https://evil.example/x", "extra_args": ""},
]}, in_scope_stub, ALLOWED)
check("planner: a valid sweep action is accepted", len(acc) == 1 and acc[0]["tool"] == "dalfox", acc)
check("planner: a tool outside the allowlist is refused", any("allowlist" in x["reason"] for x in rej), rej)
check("planner: shell characters in extra_args are refused", any("shell" in x["reason"] for x in rej), rej)
check("planner: an out-of-scope sweep target is refused", any("out of scope" in x["reason"] for x in rej), rej)

many = [dict(good_probe, url="https://ok.example/p%d" % i) for i in range(5)]
acc, rej = BS.validate_actions({"actions": many}, in_scope_stub, ALLOWED)
check("planner: at most %d actions per round" % BS.MAX_ACTIONS,
      len(acc) == BS.MAX_ACTIONS and any("limit" in x["reason"] for x in rej), (len(acc), rej))
acc, rej = BS.validate_actions({"actions": "nope"}, in_scope_stub, ALLOWED)
check("planner: a reply without an actions list accepts nothing", not acc and rej, (acc, rej))

# ------------------------------------------------ 3. planning and approval
def stub_ask(reply_obj, status="ok"):
    seen = {}

    def ask(prompt, purpose=None, **kw):
        seen["prompt"] = prompt
        seen["purpose"] = purpose
        return {"status": status, "text": json.dumps(reply_obj), "reason": "" if status == "ok" else "down"}
    return ask, seen


ask, seen = stub_ask({"actions": [good_probe]})
res = BS.plan("C", "pentagi_sweep", "https://ok.example/app", "GOAL-TEXT", "DATA-TEXT",
              in_scope_stub, ALLOWED, ask=ask)
check("plan: a valid plan is a proposal", res["status"] == "proposal" and len(res["actions"]) == 1, res)
check("plan: the prompt carries the rules, the goal and the data block",
      "DATA-TEXT" in seen["prompt"] and "GOAL-TEXT" in seen["prompt"] and "DATA>>>" in seen["prompt"])
saved = BS.load_plan("C", "https://ok.example/app")
aid = res["actions"][0]["id"]
check("plan: the plan is saved with status proposed", saved and saved["actions"][0]["status"] == "proposed")
check("plan: an action id from the plan is found", BS.find_action(saved, aid) is not None)
check("plan: an id not in the plan is not found", BS.find_action(saved, "a0000dead") is None)
BS.set_action_status("C", "https://ok.example/app", aid, "executed", "ok")
check("plan: an executed action cannot be replayed",
      BS.find_action(BS.load_plan("C", "https://ok.example/app"), aid) is None)

ask, _ = stub_ask({}, status="error")
res = BS.plan("C", "pentagi_sweep", "https://ok.example/down", "G", "D", in_scope_stub, ALLOWED, ask=ask)
check("plan: a brain that is down gives brain-unavailable, and nothing is saved",
      res["status"] == "brain-unavailable" and BS.load_plan("C", "https://ok.example/down") is None, res)

ask = lambda prompt, purpose=None, **kw: {"status": "ok", "text": "no json at all", "reason": ""}
res = BS.plan("C", "pentagi_sweep", "https://ok.example/junk", "G", "D", in_scope_stub, ALLOWED, ask=ask)
check("plan: a reply with no JSON proposes nothing", res["status"] == "no-valid-actions", res)

check("describe: a probe is shown as its exact request",
      BS.describe(BS.validate_probe(good_probe, in_scope_stub)[0]).startswith("GET https://ok.example"))

# -------------------------------------------------- 4. stage D source review
SRC = RUN / "src"
(SRC / "app").mkdir(parents=True, exist_ok=True)
(SRC / "app" / "sqli.php").write_text('$q = "SELECT * FROM t WHERE id=\'$_GET[id]\'";\n', encoding="utf-8")
(SRC / ".git").mkdir(exist_ok=True)
(SRC / ".git" / "hidden.php").write_text("<?php echo $_GET['x'];\n", encoding="utf-8")
(SRC / "node_modules").mkdir(exist_ok=True)
(SRC / "node_modules" / "dep.js").write_text("eval(x)\n", encoding="utf-8")
try:
    os.symlink("/etc/hostname", SRC / "app" / "link.php")
except OSError:
    pass
files = BS.collect_source(SRC)
names = {n for n, _ in files}
check("source: only reviewable files are collected", names == {"app/sqli.php"}, names)

reply = {"candidates": [
    {"file": "app/sqli.php", "line": 1, "class": "sqli-error", "why": "concatenated id"},
    {"file": "nope.php", "line": 2, "class": "xss-reflected", "why": "unknown file"},
    {"file": "app/sqli.php", "line": 1, "class": "weird-class", "why": "bad class"},
]}
ask, seen = stub_ask(reply)
res = BS.review_source("D", "shannon_whitebox", "https://ok.example/app", SRC, "GOAL-D", ask=ask)
check("source: the review keeps known files only", res["status"] == "candidates"
      and len(res["candidates"]) == 2 and res["dropped"] == 1, res)
check("source: an unknown class is normalised to other",
      any(c["class"] == "other" for c in res["candidates"]), res)
check("source: the D prompt lists the allowed classes (regression: 'other' everywhere)",
      "sqli-error" in seen["prompt"] and "upload-execution" in seen["prompt"])
check("source: candidates are unvalidated", all(c["poc_status"] == "unvalidated" for c in res["candidates"]))
res = BS.review_source("D", "shannon_whitebox", "https://ok.example/app", RUN / "missing", "G", ask=ask)
check("source: a missing source directory is refused", res["status"] == "refused", res)

# ------------------------------------------- 5. the server: gates and wiring
# Import the server only now, so its PIPELINE_DIR is the temp run dir.
import server as S  # noqa: E402

check("server: state comes from the temp run dir", str(S.PIPELINE_DIR) == str(RUN), S.PIPELINE_DIR)
for name in ("pentagi_sweep", "strix_validate", "shannon_whitebox"):
    check("server: %s is a registered MCP tool" % name, callable(getattr(S, name, None)))

ask_calls = []


def spy_ask(prompt, purpose=None, **kw):
    ask_calls.append(purpose)
    return {"status": "unavailable", "text": "", "reason": "stubbed"}


CB.ask = spy_ask
r = S._brain_shannon_impl("http://127.0.0.1:9/app")
check("D: no source_dir means N/A, and the brain is never called",
      r["status"] == "not-applicable" and not ask_calls, r)

# Stage order comes first: with stages pending, an approved call is refused by the gate.
r = S._brain_sweep_impl("http://127.0.0.1:9/app", approved=True)
check("C: an approved call is refused by the stage gate while A and B are pending",
      r["status"] == "refused" and r.get("missing_stages") == ["A", "B"], r)
# With the gate passed, an approved call without an action_id is still refused.
_orig_gate0 = S._check_stage_gate
S._check_stage_gate = lambda *a, **k: None
try:
    r = S._brain_sweep_impl("http://127.0.0.1:9/app", approved=True)
finally:
    S._check_stage_gate = _orig_gate0
check("C: approved without an action_id is refused (nothing runs)",
      r["status"] == "refused" and "action_id" in r.get("reason", ""), r)

r = S._brain_strix_impl("http://127.0.0.1:9/app", approved=True, action_id="a12345678")
check("E: an approved call with a made-up id is refused before any execution",
      r["status"] == "refused", r)

import context_planning as CP  # noqa: E402
CP.classify_domain(RUN, "http://127.0.0.1/app", "127.0.0.1", "target")
r = S._brain_sweep_impl("http://127.0.0.1:9/app", approved=False)
check("C: planning (not approved) reaches the brain only", r["status"] == "brain-unavailable"
      and ask_calls and "pentagi_sweep" in str(ask_calls[-1]), (r, ask_calls))

CB.ask = lambda prompt, purpose=None, **kw: {"status": "ok", "reason": "", "text": json.dumps(
    {"actions": [{"kind": "probe", "class": "sqli-error", "method": "GET",
                  "url": "http://127.0.0.1:9/app?id=1%27", "expect": "SQL syntax",
                  "why": "quote"}]})}
spy_calls = []
orig_probe = S.deterministic_probe


def probe_spy(**kw):
    spy_calls.append(kw)
    return {"status": "refused", "reason": "spy"}


S.deterministic_probe = probe_spy
plan_r = S._brain_sweep_impl("http://127.0.0.1:9/app", approved=False)
check("C: planning returns a proposal with an approve_with line",
      plan_r["status"] == "proposal" and plan_r["actions"]
      and "approved=True" in plan_r["actions"][0]["approve_with"], plan_r)
check("C: planning never calls the probe (nothing is sent)", not spy_calls, spy_calls)

# Stage order: with C and D pending, an approved E action is refused by the gate.
r = S._brain_strix_impl("http://127.0.0.1:9/app", approved=True,
                     action_id=plan_r["actions"][0]["action_id"])
check("E: an approved action is refused while earlier stages are pending",
      r["status"] == "refused" and "C" in (r.get("missing_stages") or []), r)
check("E: the refused action never reached the probe", not spy_calls, spy_calls)
S.deterministic_probe = orig_probe

# ------------------------- 6. one real approved probe against a local fixture
class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        q = self.path
        if q.startswith("/vuln"):
            # the probe sends the quote percent-encoded (%27); decode before testing it
            decoded = urllib.parse.unquote(q)
            body = "SQL syntax error near" if "'" in decoded else "First name: admin"
        else:
            body = "nothing"
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % port

CB.ask = lambda prompt, purpose=None, **kw: {"status": "ok", "reason": "", "text": json.dumps(
    {"actions": [{"kind": "probe", "class": "sqli-error", "method": "GET",
                  "url": base + "/vuln?id=1%27", "expect": "SQL syntax error",
                  "why": "a quote breaks the query"}]})}
plan_r = S._brain_sweep_impl(base + "/vuln", approved=False)
check("E2E: the fixture plan is a proposal", plan_r["status"] == "proposal", plan_r)
orig_gate = S._check_stage_gate
S._check_stage_gate = lambda *a, **k: None          # stage order is tested above
try:
    res = S._brain_sweep_impl(base + "/vuln", approved=True,
                          action_id=plan_r["actions"][0]["action_id"])
finally:
    S._check_stage_gate = orig_gate
    httpd.shutdown()
check("E2E: the approved action runs and reports a result",
      res.get("status") == "executed", json.dumps(res)[:400])
inner = res.get("result") or {}
check("E2E: the probe judged the marker from the live fixture",
      str(inner.get("judgement", "")).startswith("confirmed"), json.dumps(inner)[:300])
stored = BS.load_plan("C", base + "/vuln")
check("E2E: the saved action is marked executed",
      stored and stored["actions"][0]["status"] == "executed", stored)

print("")
print("brain wiring checks: %d failed" % len(FAILS))
if __name__ == "__main__":
    sys.exit(1 if FAILS else 0)
