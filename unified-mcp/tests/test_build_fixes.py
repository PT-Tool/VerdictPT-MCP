#!/usr/bin/env python3
"""Regression checks for the 2026-11-30 build fixes:

  1. deterministic_probe judges its response against an `expect` marker
     (confirmed / not-confirmed / unjudged) instead of returning a bare 'ok'.
  2. A completed recon does not mark Stage A done while its failure is
     uncleared or it recorded zero endpoints (_recon_done_gate).
  3. nuclei coverage-narrowing flags (-tags, -severity, -as, -t, ...) are
     refused before anything runs; the default -exclude-tags dos is not.
  4. generate_report(allow_partial=True) drops --require-terminal; the
     default still refuses non-terminal runs.
  5. A repeated identical prune_build_cache proposal is not logged twice
     inside the de-dupe window, and a changed disk verdict logs again.

Runs in a TEMP PIPELINE_DIR with a loopback fixture on an ephemeral port
(port 0). Offline, no fixed ports, no live state. Usage:
  <hexstrike venv python> -I tests/test_build_fixes.py
"""
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-buildfix-"))
atexit_dirs = [TMP]
(TMP / "runs").mkdir()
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


# Loopback fixture on an ephemeral port: /vuln echoes a marker,
# /safe does not. Nothing else listens here.
class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/vuln"):
            body = b"<pre>uid=0(root) VERDICTCMD9931</pre>"
        else:
            body = b"<pre>ping 127.0.0.1 ok</pre>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Fixture", "build-fixes")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


SRV = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
PORT = SRV.server_address[1]
threading.Thread(target=SRV.serve_forever, daemon=True).start()
TARGET = f"http://127.0.0.1:{PORT}/"
# Stage state is keyed to ONE scope target (load_stage_state resets to
# all-pending when the file's target differs from scope.txt), so the whole
# suite uses the single loopback target. Nothing outside 127.0.0.1 is contacted.
NONLOOP = TARGET

(TMP / "scope.txt").write_text("# scope\n" + TARGET + "\n")

import server as S  # noqa: E402


def set_stages(done=(), na=()):
    st = S._default_stage_state(TARGET)
    for s in done:
        st["stages"][s]["status"] = "done"
    for s in na:
        st["stages"][s]["status"] = "na"
    S.save_stage_state(st)


# ---------------------------------------------------------------- 1. probe judgement
j, _ = S._judge_probe("", "anything", [])
check("probe: no expect marker -> unjudged", j == "unjudged", j)
j, _ = S._judge_probe("VERDICTCMD9931", "uid=0 VERDICTCMD9931", [])
check("probe: marker in body -> confirmed", j == "confirmed", j)
j, _ = S._judge_probe("VERDICTCMD9931", "ping ok", [])
check("probe: marker absent -> not-confirmed (not 'absent')", j == "not-confirmed", j)
j, _ = S._judge_probe("X-Fixture", "", [("X-Fixture", "build-fixes")])
check("probe: marker in a response header -> confirmed", j == "confirmed", j)

refused = S.deterministic_probe(target=TARGET, path="/", stage="C", expect="x" * 201)
check("probe: expect over 200 chars refused before any request",
      refused.get("status") == "refused" and "200" in refused.get("reason", ""), str(refused)[:200])
refused = S.deterministic_probe(target=TARGET, endpoints='[{"path": "/"}]', stage="A",
                                expect="x")
check("probe: expect refused with bulk endpoints",
      refused.get("status") == "refused" and "single probe" in refused.get("reason", ""), str(refused)[:200])

# End to end against the loopback fixture (stage C needs A and B done).
set_stages(done=["A", "B"], na=["D"])
prop = S.deterministic_probe(target=TARGET, path="/vuln?ip=127.0.0.1;echo+VERDICTCMD9931",
                             stage="C", approved=False, expect="VERDICTCMD9931")
check("probe: proposal states the expect marker",
      prop.get("status") == "proposal_only" and "VERDICTCMD9931" in prop.get("note", ""), str(prop)[:300])
hit = S.deterministic_probe(target=TARGET, path="/vuln?ip=127.0.0.1;echo+VERDICTCMD9931",
                            stage="C", approved=True, expect="VERDICTCMD9931")
check("probe: vulnerable response -> judgement confirmed",
      hit.get("status") == "ok" and hit.get("judgement") == "confirmed", str(hit)[:300])
miss = S.deterministic_probe(target=TARGET, path="/safe?ip=127.0.0.1", stage="C",
                             approved=True, expect="VERDICTCMD9931")
check("probe: non-vulnerable response -> judgement not-confirmed",
      miss.get("status") == "ok" and miss.get("judgement") == "not-confirmed", str(miss)[:300])
bare = S.deterministic_probe(target=TARGET, path="/vuln", stage="C", approved=True)
check("probe: no expect -> judgement unjudged (transport ok is not a finding)",
      bare.get("status") == "ok" and bare.get("judgement") == "unjudged", str(bare)[:300])
check("probe: run record carries the judgement",
      any("judgement=confirmed" in str(r.get("summary", ""))
          for r in S.load_findings().get("runs", [])),
      "no findings.json run record mentions judgement=confirmed")

# ---------------------------------------------------------------- 2. recon done-gate
st = S._default_stage_state(TARGET)
st["stages"]["A"]["failure_cause"] = "container-gone"
st["stages"]["A"]["cause_cleared"] = False
st["stages"]["A"]["failure_reason"] = "recon container is gone"
S.save_stage_state(st)
ok, run, why = S._recon_done_gate("A")
check("recon gate: uncleared container-gone failure keeps A open as failed",
      (not ok) and run == "failed" and "container-gone" in why, f"{ok} {run} {why}")

st = S._default_stage_state(TARGET)
st["stages"]["A"]["progressCounters"] = {"endpoints_found": 0}
S.save_stage_state(st)
ok, run, why = S._recon_done_gate("A")
check("recon gate: recorded zero endpoints keeps A open as complete-partial",
      (not ok) and run == "complete-partial" and "0 endpoints" in why, f"{ok} {run} {why}")

st = S._default_stage_state(TARGET)
st["stages"]["A"]["progressCounters"] = {"endpoints_found": 42}
S.save_stage_state(st)
ok, run, why = S._recon_done_gate("A")
check("recon gate: endpoints recorded and clean -> A may be done",
      ok and run == "complete", f"{ok} {run} {why}")

st = S._default_stage_state(TARGET)
S.save_stage_state(st)
ok, run, why = S._recon_done_gate("A")
check("recon gate: unrecorded endpoint count is not treated as zero",
      ok and run == "complete", f"{ok} {run} {why}")

check("recon: next-step hint names the katana fallback and the human options",
      "katana" in S._RECON_NEXT_HINT and "mark_stage_done" in S._RECON_NEXT_HINT)

# ---------------------------------------------------------------- 3. nuclei coverage
for args, want_refused in [
        ("-tags sqli,xss,lfi,rce", True),
        ("-severity low,medium,high,critical", True),
        ("-s high", True),
        ("-as", True),
        ("-t http/vulnerabilities/", True),
        ("-itags xss", True),
        ("-exclude-tags dos -silent", False),
        ("-stats-json -si 30", False)]:
    r = S.hexstrike_tool("nuclei", NONLOOP, extra_args=args, approved=False)
    refused = r.get("status") == "refused" and r.get("code") == "coverage-reduced"
    check(f"nuclei: '{args}' -> {'refused' if want_refused else 'not refused'}",
          refused == want_refused, str(r)[:240])

# ---------------------------------------------------------------- 4. report partial
gp = S.generate_report(target=NONLOOP, approved=False)
check("report: default proposal keeps --require-terminal",
      "--require-terminal" in str(gp.get("command", "")), str(gp)[:240])
gq = S.generate_report(target=NONLOOP, approved=False, allow_partial=True)
check("report: allow_partial proposal drops --require-terminal",
      "--require-terminal" not in str(gq.get("command", "")) and gq.get("status") == "proposal_only",
      str(gq)[:240])
check("report: allow_partial proposal states the PARTIAL banner rule",
      "PARTIAL" in str(gq.get("note", "")), str(gq)[:240])

# ---------------------------------------------------------------- 5. prune de-dupe
S._disk_info = lambda: {"disk": {"use_pct": 50, "free_gb": 100.0},
                        "docker": {"build_cache": "1GB"}, "verdict": "ok"}
p1 = S.prune_build_cache(approved=False)
p2 = S.prune_build_cache(approved=False)
p3 = S.prune_build_cache(approved=False)
def _prune_rows():
    p = Path(S.APPROVALS_LOG)
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip().startswith("{") and '"prune_build_cache"' in l]


rows = _prune_rows()
proposed = [r for r in rows if r.get("decision") == "PROPOSED"]
check("prune: first unapproved call is logged as a proposal",
      p1.get("status") == "proposal_only" and len(proposed) == 1, f"{p1.get('status')} {len(proposed)}")
check("prune: identical repeat inside the window is not logged again",
      p2.get("status") == "proposal_only" and "not logged again" in p2.get("note", "")
      and len([r for r in rows if r.get("decision") == "PROPOSED"]) == 1, str(p2)[:240])
S._disk_info = lambda: {"disk": {"use_pct": 96, "free_gb": 4.0},
                        "docker": {"build_cache": "50GB"}, "verdict": "critical"}
S.prune_build_cache(approved=False)
rows = _prune_rows()
check("prune: a changed disk verdict is logged again",
      len([r for r in rows if r.get("decision") == "PROPOSED"]) == 2)

# ---------------------------------------------------------------- 6. recon status path
# The network calls are stubbed; the gate, the stage writes and the return
# values run for real.
S._redamon_api_login_with_heal = lambda: (object(), 200, False)
_recon_stub = {"state": "completed"}
S._redamon_recon_state = lambda opener, pid: (200, {"status": _recon_stub["state"]})
_triage_stub = {"ret": (0, 0)}
S._redamon_import_triage = lambda opener, pid, target: _triage_stub["ret"]
# The Neo4j endpoint export needs the RedAmon stack, which is down after the
# auto-stop. The gate is what is under test, so the export is stubbed: no
# rows (0 endpoints) or 42 endpoint records, independent of any container.
_export_stub = {"n": 0}
S._export_redamon_endpoints = lambda pid: (True, "", "")
S._sc.parse_export_rows = lambda text: ([], 0)
S._sc.build_records = lambda rows: ([{"url": "https://t.example/p/%d" % i,
                                     "path": "/p/%d" % i, "method": "GET",
                                     "source": "stub", "params": []}
                                    for i in range(_export_stub["n"])], 0)


def _stage_a(**fields):
    st = S._default_stage_state(TARGET)
    st["stages"]["A"].update(fields)
    S.save_stage_state(st)


_stage_a(failure_cause="container-gone", cause_cleared=False,
         failure_reason="recon container is gone")
out = S.redamon_recon_status(project_id="p-1", target=TARGET, approved=True)
a = S.load_stage_state()["stages"]["A"]
check("recon status: uncleared failure -> A not done (status pending, run failed)",
      out.get("stage_a_done") is False and a["status"] != "done" and a["run_status"] == "failed",
      f"{out.get('stage_a_done')} {a['status']} {a['run_status']}")
check("recon status: the refusal carries the next-step hint",
      "katana" in str(out.get("next", "")), str(out)[:200])

_stage_a(progressCounters={"endpoints_found": 0})
out = S.redamon_recon_status(project_id="p-1", target=TARGET, approved=True)
a = S.load_stage_state()["stages"]["A"]
check("recon status: 0 recorded endpoints -> A not done (complete-partial)",
      out.get("stage_a_done") is False and a["status"] != "done" and a["run_status"] == "complete-partial",
      f"{out.get('stage_a_done')} {a['status']} {a['run_status']}")

_export_stub["n"] = 42
_stage_a(progressCounters={"endpoints_found": 42})
_triage_stub["ret"] = (3, 3)
out = S.redamon_recon_status(project_id="p-1", target=TARGET, approved=True)
a = S.load_stage_state()["stages"]["A"]
check("recon status: clean recon with endpoints -> A done",
      out.get("stage_a_done") is True and a["status"] == "done", f"{out.get('stage_a_done')} {a['status']}")

# ---------------------------------------------------------------- 7. report execution
class _Res(dict):
    pass


def _fake_run(payload):
    def _run(cmd, timeout=300, cwd=None):
        return {"ok": True, "output": "REPORT_JSON:" + json.dumps(payload) + "\n"}
    return _run


_real_run_cmd = S.run_cmd
# allow_partial: a non-terminal run writes a banner-marked report, R is
# complete-partial (not done) and the stage gate does not block it.
set_stages(done=[])
S.run_cmd = _fake_run({"status": "ok", "terminal": False, "run_state": "partial",
                       "report_path": str(TMP / "partial.html"), "validated": 0,
                       "unvalidated": 0})
rp = S.generate_report(target=TARGET, approved=True, allow_partial=True)
r_state = S.load_stage_state()["stages"]["R"]
check("report: allow_partial run writes a partial report and returns ok-partial",
      rp.get("status") == "ok-partial" and rp.get("terminal") is False, str(rp)[:240])
check("report: allow_partial leaves R complete-partial and not done",
      r_state["run_status"] == "complete-partial" and r_state["status"] != "done",
      f"{r_state['status']} {r_state['run_status']}")

# default: the generator refuses a non-terminal run -> R is failed with a reason,
# not left stalled behind an open proposal.
set_stages(done=["A", "B", "C", "D", "E", "F", "G"])
S.run_cmd = _fake_run({"status": "refused", "run_state": "partial",
                       "reason": "non-terminal run"})
rf = S.generate_report(target=TARGET, approved=True)
r_state = S.load_stage_state()["stages"]["R"]
check("report: generator refusal -> refused, and R is not-established (not stalled, still retryable)",
      rf.get("status") == "refused" and r_state["run_status"] == "not-established"
      and r_state["status"] != "done",
      f"{rf.get('status')} {r_state['run_status']} {r_state['status']}")
S.run_cmd = _real_run_cmd

SRV.shutdown()
print()
print(f"build-fix checks: {PASS} passed, {FAIL} failed")
shutil.rmtree(TMP, ignore_errors=True)
if __name__ == "__main__":
    sys.exit(1 if FAIL else 0)
