#!/usr/bin/env python3
"""Checks for the lightweight plan (PLAN_LIGHTWEIGHT_2026-11-30.md), phases 1 to 3.

  1a. Approval lifecycle: an approved call logs STARTED and FINISHED; a proposal logs nothing.
  3a. Liveness: the slot-scheduled pool keeps the probe rate under the cap, runs
      requests concurrently, and reports the same live/dead split.
  1b. Nuclei template fingerprint: present and cached.
  3c. RedAmon auto-stop: runs after a finished recon, never while it may still run,
      and the env switch turns it off.
  3d. RAM guard: refuses below the floor, passes above it.
  3b. Lean path: gau and graphql-cop targets, gau ingestion, the step plan.
  Guard: a HexStrike auto-start is never attempted from a temp (fixture) pipeline dir.

Offline: a temp PIPELINE_DIR and a loopback fixture on an ephemeral port. run_cmd is
stubbed, so no container is stopped and no HexStrike is started. Usage:
  <hexstrike venv python> -I tests/test_lightweight.py
"""
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-lightweight-"))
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


# Loopback fixture: /p3 is a 404 (dead), every other /pN answers 200 after 0.2 s.
# Arrival times are recorded so the rate cap can be checked from the server side.
ARRIVALS = []


class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ARRIVALS.append(time.monotonic())
        time.sleep(0.2)
        code = 404 if self.path.startswith("/p3") else 200
        body = b"ok"
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


SRV = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
PORT = SRV.server_address[1]
threading.Thread(target=SRV.serve_forever, daemon=True).start()
TARGET = f"http://127.0.0.1:{PORT}/"
(TMP / "scope.txt").write_text("# scope\n" + TARGET + "\n")

import server as S  # noqa: E402
import discovery_spec as ds  # noqa: E402
import surface_catalog as sc  # noqa: E402


def set_stages(done=(), na=()):
    st = S._default_stage_state(TARGET)
    for s_ in done:
        st["stages"][s_]["status"] = "done"
    for s_ in na:
        st["stages"][s_]["status"] = "na"
    S.save_stage_state(st)


def approvals_for(tool):
    out = []
    try:
        for line in Path(S.APPROVALS_LOG).read_text(encoding="utf-8").splitlines():
            e = json.loads(line)
            if e.get("tool") == tool:
                out.append(e)
    except FileNotFoundError:
        pass
    return out


# ---------------------------------------------------------------- 1a. lifecycle
@S._lifecycle
def _lw_dummy_tool(target: str, stage: str = "C", approved: bool = False) -> dict:
    return {"status": "ok"}


_lw_dummy_tool(target=TARGET, stage="C", approved=False)
check("lifecycle: a proposal (approved=False) logs nothing",
      approvals_for("_lw_dummy_tool") == [], str(approvals_for("_lw_dummy_tool")))
_lw_dummy_tool(target=TARGET, stage="C", approved=True)
ev = approvals_for("_lw_dummy_tool")
decisions = [e["decision"] for e in ev]
check("lifecycle: an approved call logs STARTED then FINISHED",
      decisions == ["STARTED", "FINISHED"], str(decisions))
check("lifecycle: FINISHED carries the status and a duration",
      ev and "status=ok" in ev[-1]["note"] and "duration_s=" in ev[-1]["note"], str(ev[-1:]))
check("lifecycle: existing APPROVED readers are unaffected (no APPROVED added)",
      not any(e["decision"] == "APPROVED" for e in ev))

# The decorator keeps the MCP signature (FastMCP reads it).
import inspect  # noqa: E402
check("lifecycle: wrapper keeps the tool signature",
      list(inspect.signature(S.deterministic_probe).parameters)[:3] == ["target", "path", "method"])
check("lifecycle: 91 MCP tools still registered (current contract)",
      len(__import__("asyncio").run(S.mcp.list_tools())) == 91)

# ---------------------------------------------------------------- 3a. liveness
set_stages(done=["A", "B"], na=["D"])
ARRIVALS.clear()
EPS = [{"path": f"/p{i}", "method": "GET"} for i in range(12)]
t_start = time.monotonic()
res = S._liveness_probe(TARGET, EPS, rate_rps=10, timeout=5)
wall = time.monotonic() - t_start
check("liveness: live and dead split matches the rule (404 dead, others live)",
      res["live_count"] == 11 and res["dead_count"] == 1, str({k: res[k] for k in ("live_count", "dead_count")}))
check("liveness: no connection errors", res["breakdown"].get("error", 0) == 0 if "breakdown" in res else True,
      str(res.get("status_breakdown")))
check("liveness: status breakdown counted",
      (res.get("status_breakdown") or {}).get("200") == 11 and (res.get("status_breakdown") or {}).get("404") == 1,
      str(res.get("status_breakdown")))
check("liveness: concurrent, not one-at-a-time (12 x (0.1 gap + 0.2 latency) = 3.6 s serial)",
      res["duration_s"] < 2.5, "duration %.2f s" % res["duration_s"])
arr = sorted(ARRIVALS)
gaps = [b - a for a, b in zip(arr, arr[1:])]
min_gap = min(gaps) if gaps else 0.0
check("liveness: server-side arrivals never closer than the 0.1 s cap gap (minus jitter)",
      len(arr) == 12 and min_gap >= 0.08, "arrivals=%d min_gap=%.3f" % (len(arr), min_gap))
check("liveness: rate cap recorded in the result", res.get("rate_rps") == 10)

# ---------------------------------------------------------------- 1b. fingerprint
fp = S._nuclei_template_fingerprint()
check("fingerprint: template count and 16-char hash present",
      isinstance(fp.get("templates"), int) and fp["templates"] > 0 and len(fp.get("sha256_16") or "") == 16,
      str(fp)[:200])
check("fingerprint: second call is served from the cache", S._nuclei_template_fingerprint() is fp)

# ---------------------------------------------------------------- 3c. redamon autostop
calls = []
_real_run_cmd = S.run_cmd
S.run_cmd = lambda cmd, timeout, **kw: (calls.append(cmd) or {"ok": True, "output": ""})
_gtd = S.tempfile.gettempdir
S.tempfile.gettempdir = lambda: "/nonexistent-lw-root"   # this run is not a fixture
_real_evidence = S._redamon_evidence
S._redamon_evidence = lambda stage, step: "/stub/evidence.log"   # no docker calls in a test
os.environ.pop("VERDICT_REDAMON_AUTOSTOP", None)
r_ok = S._redamon_autostop("A", "redamon_recon", TARGET, "ok")
check("autostop: runs after a finished recon", r_ok.get("ran") and any("redamon.sh down" in c for c in calls), str(r_ok))
calls.clear()
r_pt = S._redamon_autostop("A", "redamon_recon", TARGET, "poll_timeout")
check("autostop: never while the recon may still be running (poll_timeout)",
      not r_pt.get("ran") and calls == [], str(r_pt))
r_ar = S._redamon_autostop("A", "redamon_recon", TARGET, "already_running")
check("autostop: never for an already_running recon (someone else's run)", not r_ar.get("ran") and calls == [])
calls.clear()
r_cg = S._redamon_autostop("A", "redamon_recon", TARGET, "container_gone")
check("autostop: a failed recon leaves the stack UP (no down call)", not r_cg.get("ran") and calls == [], str(r_cg))
check("autostop: a failed recon returns the evidence path", r_cg.get("evidence") == "/stub/evidence.log", str(r_cg))
S.tempfile.gettempdir = _gtd   # back to the real temp root: the fixture guard applies again
calls.clear()
r_fx = S._redamon_autostop("A", "redamon_recon", TARGET, "ok")
check("autostop: a fixture pipeline dir never stops the live stack", not r_fx.get("ran") and calls == [], str(r_fx))
os.environ["VERDICT_REDAMON_AUTOSTOP"] = "0"
r_off = S._redamon_autostop("A", "redamon_recon", TARGET, "ok")
check("autostop: VERDICT_REDAMON_AUTOSTOP=0 keeps the stack up", not r_off.get("ran") and calls == [])
os.environ.pop("VERDICT_REDAMON_AUTOSTOP", None)
S.run_cmd = _real_run_cmd

# ---------------------------------------------------------------- 3c'. container evidence
import subprocess as _sp
_real_sp_run = _sp.run
_dock_calls = []


def _fake_dock(args, **kw):
    _dock_calls.append(list(args))
    if "-q" in args:
        out = "abc123def456\n"
    elif "--format" in args:
        out = "redamon-recon-orchestrator\tExited (1)\timg\n"
    elif "inspect" in args:
        out = "/redamon-recon-orchestrator state=exited exit=1 oom=false error=\n"
    else:
        out = "orchestrator: recon container gone\n"
    return _sp.CompletedProcess(args, 0, out, "")


_sp.run = _fake_dock
ev = _real_evidence("A", "container_gone")
_sp.run = _real_sp_run
ev_text = Path(ev).read_text(encoding="utf-8") if ev and Path(ev).exists() else ""
check("evidence: file under runs/live holds the step and the container logs",
      "container_gone" in ev_text and "oom=false" in ev_text and "recon container gone" in ev_text, ev[:120])
check("evidence: read-only docker calls only (ps, inspect, logs)",
      bool(_dock_calls) and all(a[0] == "docker" and a[1] in ("ps", "inspect", "logs") for a in _dock_calls),
      str(_dock_calls)[:200])
S._redamon_evidence = _real_evidence

# ---------------------------------------------------------------- 3c''. recon container watch
_w = S._container_watch
s, m, v = _w(False, False, 0, 3.0)            # the 12:42 case: missing 3 s after start
check("watch: a missing container before any sighting is not a death (3 s in)", v is None and s is False, str((s, m, v)))
s, m, v = _w(True, False, 0, 10.0)
check("watch: a live sighting arms the watch", v is None and s is True, str((s, m, v)))
s, m, v = _w(False, True, 0, 40.0)
check("watch: one miss after a sighting is not yet a death", v is None and m == 1, str((s, m, v)))
s, m, v = _w(False, True, 1, 50.0)
s, m, v = _w(False, True, m, 60.0)
check("watch: three misses in a row after a sighting = container_gone", v == "gone", str((s, m, v)))
s, m, v = _w(True, True, 2, 70.0)
check("watch: a live poll resets the miss count", v is None and m == 0, str((s, m, v)))
s, m, v = _w(None, True, 2, 80.0)
check("watch: an unknown signal changes nothing", v is None and m == 2 and s is True, str((s, m, v)))
s, m, v = _w(False, False, 0, S.RECON_START_GRACE_S + 1)
check("watch: never seen alive past the grace = container_not_started", v == "not_started", str((s, m, v)))

# ---------------------------------------------------------------- 3d. RAM guard
os.environ["VERDICT_MIN_FREE_RAM_GB"] = "100000"
ref = S._memory_refusal("C", "hexstrike_tool", TARGET)
check("RAM guard: refuses below the floor with code low-memory",
      ref and ref.get("status") == "refused" and ref.get("code") == "low-memory", str(ref)[:200])
os.environ["VERDICT_MIN_FREE_RAM_GB"] = "0.001"
check("RAM guard: passes above the floor", S._memory_refusal("C", "hexstrike_tool", TARGET) is None)
os.environ.pop("VERDICT_MIN_FREE_RAM_GB", None)

# ---------------------------------------------------------------- fixture guard
# A HexStrike health failure from a temp pipeline dir must not start a server.
calls2 = []
_real_run_cmd = S.run_cmd
S.run_cmd = lambda cmd, timeout, **kw: (calls2.append(cmd) or {"ok": True, "output": ""})
_real_url = S.HEXSTRIKE_SERVER_URL
S.HEXSTRIKE_SERVER_URL = "http://127.0.0.1:9"   # nothing listens here: health fails
_cls = S.classify_scope_domain(target=TARGET, domain="127.0.0.1", classification="target", approved=True)
check("fixture guard: scope classified for the probe", _cls.get("status") == "ok", str(_cls)[:160])
try:
    _hs = S.hexstrike_tool(tool="nuclei", target=TARGET, stage="C", approved=True)
except Exception as exc:
    _hs = {"status": "raised", "reason": str(exc)}
finally:
    S.HEXSTRIKE_SERVER_URL = _real_url
    S.run_cmd = _real_run_cmd
check("fixture guard: the call reached the HexStrike server check (health failed)",
      "HexStrike server call failed" in str(_hs.get("reason", "")), str(_hs)[:240])
check("fixture guard: no HexStrike start attempted from a temp pipeline dir",
      not any("nohup" in c and "hexstrike_server.py" in c for c in calls2), str(calls2)[:300])

# ---------------------------------------------------------------- 3b. lean path
check("target arg: gau takes the bare host",
      S._tool_target_arg_raw("gau", "https://app.example.test/dvwa/") == "app.example.test",
      S._tool_target_arg_raw("gau", "https://app.example.test/dvwa/"))
ga = S._tool_target_arg_raw("graphql-cop", "http://127.0.0.1:1/graphql")
check("target arg: graphql-cop takes -t <url>", ga.startswith("-t ") and "/graphql" in ga, ga)
check("target arg: katana unchanged (-u <url>)",
      "-u" in S._tool_target_arg_raw("katana", "https://x.example/"))

out_text = "\n".join([TARGET + "a?x=1", TARGET + "b", "https://evil.example/outside"])
ing = S._ingest_crawl_output(TARGET, out_text, source="gau")
check("gau ingest: in-scope URLs kept, out-of-scope dropped and counted",
      ing.get("out_of_scope_dropped") == 1 and ing.get("added", 0) >= 2, str(ing))
doc = sc.read_catalog(str(TMP), TARGET) or {}
srcs = {s_ for e in doc.get("endpoints", []) for s_ in (e.get("sources") or [])}
check("gau ingest: records carry source gau", "gau" in srcs, str(srcs))

plan = ds.lean_recon_plan(TARGET)
tools = [p_["tool"] for p_ in plan]
check("lean plan: seven ordered steps, numbered 1..7",
      [p_["step"] for p_ in plan] == list(range(1, 8)), str([p_["step"] for p_ in plan]))
check("lean plan: gau and katana feed the catalog",
      {p_["tool"] for p_ in plan if p_["catalog"]} == {"katana", "gau"})
check("lean plan: every step is in the Verdict hexstrike allowlist",
      all(t_ in ("subfinder", "httpx", "katana", "gau", "ffuf", "arjun", "graphql-cop") for t_ in tools))
check("lean plan: known gaps are named and not in the plan",
      set(ds.LEAN_KNOWN_GAPS).isdisjoint(tools) and len(ds.LEAN_KNOWN_GAPS) == 3)
check("lean plan: every step needs its own approval",
      all("one approval per hexstrike_tool call" in p_["approval"] for p_ in plan))

SRV.shutdown()
print()
print(f"lightweight checks: {PASS} passed, {FAIL} failed")
shutil.rmtree(TMP, ignore_errors=True)
if __name__ == "__main__":
    sys.exit(1 if FAIL else 0)
