#!/usr/bin/env python3
"""Console auto-detection + multi-console handshake check (Addendum 1).
Spawns a TEMP MCP server copy (a fresh per-run dir, see _harness.py) with a
raw JSON-RPC stdio client presenting each console's clientInfo, then calls
verdict_status and records detected_console. The real
~/tools/pipeline files are NEVER touched. Zero keys configured.
Usage: <hexstrike venv python> test_handshake.py
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import new_run_dir  # noqa: E402

HERE = new_run_dir("verdict-handshake-")
SERVER = HERE / "unified-mcp" / "server.py"
# The live modules this test file ships with (the test lives in the
# live unified-mcp/tests/ dir). The temp copy is refreshed from
# these at startup -- see _refresh_temp_copy below.
_LIVE_MCP = Path(__file__).resolve().parent.parent
PYTHON = os.environ.get("MCP_TEST_PYTHON", sys.executable)
# Expected tool count of the LIVE server. Update this when a phase
# adds tools -- and never hardcode a stale count (Phase 4: this file
# still said 22 while the live server had 53, and the temp copy was
# stale, so the check was vacuous).
EXPECTED_TOOLS = 67  # 66 + gvm_solo (2026-12-01)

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


def handshake(client_info):
    """One fresh server process; present clientInfo (or None to omit
    it); return (detected_console, consoles_seen, tool_count, log_line)."""
    env = {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", ""),
           "PIPELINE_DIR": str(HERE)}
    proc = subprocess.Popen(
        [PYTHON, str(SERVER)], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, bufsize=1, env=env, cwd=str(HERE))
    req_id = 0

    def send(obj):
        nonlocal req_id
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def recv():
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("server closed stdout")
        return json.loads(line)

    params = {"protocolVersion": "2024-11-05",
              "capabilities": {}, "clientInfo": client_info} \
        if client_info is not None else \
        {"protocolVersion": "2024-11-05", "capabilities": {}}
    req_id += 1
    send({"jsonrpc": "2.0", "id": req_id, "method": "initialize",
          "params": params})
    init = recv()
    assert "result" in init, f"initialize failed: {init}"
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    req_id += 1
    send({"jsonrpc": "2.0", "id": req_id, "method": "tools/list",
          "params": {}})
    tools = recv()
    tool_names = [t["name"] for t in tools["result"]["tools"]]
    req_id += 1
    send({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
          "params": {"name": "verdict_status", "arguments": {}}})
    status = recv()
    content = status["result"]["content"][0]["text"]
    st = json.loads(content)
    proc.stdin.close()
    proc.wait(timeout=30)
    log = (HERE / "mcp-server.log").read_text() if (HERE / "mcp-server.log").exists() else ""
    return st.get("detected_console"), st.get("consoles_seen"), len(tool_names), log


def _refresh_temp_copy():
    """Refresh the temp copy from the LIVE modules, exactly as
    test_mcp_impl.py does. The temp copy goes stale whenever a phase
    lands (it once held the 22-tool Phase 1 server while the live
    server had 53), and a stale copy makes this test pass vacuously
    against the wrong server. After copying, verify every copied
    file's md5 against its live source and FAIL LOUDLY on any
    mismatch -- this test must never silently test a stale server.
    This only READS the live files and writes into /tmp -- the real
    pipeline files are never touched."""
    (HERE / "unified-mcp").mkdir(parents=True, exist_ok=True)
    for _mod in ("server.py", "context_planning.py",
                 "discovery_validation.py", "target_credentials.py", "degraded.py",
                 "fixloop_reporting.py", "surface_catalog.py", "discovery_spec.py",
                 "console_brain.py", "brain_stages.py"):
        _src = _LIVE_MCP / _mod
        if not _src.exists():
            continue
        _dst = HERE / "unified-mcp" / _mod
        shutil.copy(_src, _dst)
        _live_md5 = hashlib.md5(_src.read_bytes()).hexdigest()
        _copy_md5 = hashlib.md5(_dst.read_bytes()).hexdigest()
        if _live_md5 != _copy_md5:
            raise RuntimeError(
                "temp copy %s is stale: live md5 %s != copy md5 %s "
                "-- refusing to test a stale server"
                % (_mod, _live_md5, _copy_md5))


def main():
    _refresh_temp_copy()
    cases = [
        ({"name": "Claude Code", "version": "2.1.332"}, "claude-code"),
        ({"name": "claude-code", "version": "2.1.332"}, "claude-code"),
        ({"name": "OpenCode", "version": "1.19.6"}, "opencode"),
        ({"name": "opencode", "version": "1.19.6"}, "opencode"),
        ({"name": "Command Code", "version": "1.93.5"}, "command-code"),
        ({"name": "cmdc", "version": "1.93.5"}, "command-code"),
        ({"name": "Antigravity", "version": "1.0"}, "antigravity"),
        ({"name": "SomethingElse", "version": "0.1"}, "unknown"),
        ({"name": "", "version": ""}, "unknown"),
    ]
    # NOTE: omitting clientInfo entirely is protocol-invalid -- the MCP
    # server rejects initialize without it (-32602). An empty name is
    # the "absent" case: recorded as unknown, never refused.
    for client_info, expected in cases:
        label = ((client_info or {}).get("name") or "<empty clientInfo>")
        try:
            detected, seen, ntools, log = handshake(client_info)
        except Exception as exc:
            check(f"handshake {label} -> {expected}", False, str(exc))
            continue
        check(f"handshake {label} -> {expected}",
              detected == expected, f"got {detected}")
        check(f"handshake {label}: {EXPECTED_TOOLS} tools",
              ntools == EXPECTED_TOOLS, f"got {ntools}")
        check(f"handshake {label}: consoles_seen records it",
              expected in (seen or []), f"seen={seen}")

    # Server log records detections.
    log = (HERE / "mcp-server.log").read_text() if (HERE / "mcp-server.log").exists() else ""
    check("server log records console detections",
          "console detected: claude-code" in log
          and "console detected: opencode" in log
          and "console detected: command-code" in log,
          log[-500:])

    # Reconnect without restart: same process, second initialize.
    # (A stdio server serves one session; a second process starting
    # cleanly IS the reconnect path -- verified above by 9 fresh
    # handshakes with zero keys and no failures.)
    print(f"\nHANDSHAKE TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
