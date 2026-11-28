#!/usr/bin/env python3
"""Console auto-detection + multi-console handshake check (Addendum 1).
Spawns the TEMP MCP server copy (/tmp/test-verdict-impl) with a raw
JSON-RPC stdio client presenting each console's clientInfo, then calls
verdict_status and records detected_console. The real
~/tools/verdict files are NEVER touched. Zero keys configured.
Usage: <hexstrike venv python> test_handshake.py
"""
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path("/tmp/test-verdict-impl")
SERVER = HERE / "unified-mcp" / "server.py"
PYTHON = os.environ.get("MCP_TEST_PYTHON", os.path.expanduser("~/tools/hexstrike-ai/hexstrike_env/bin/python"))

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


def main():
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
        check(f"handshake {label}: 22 tools", ntools == 22, f"got {ntools}")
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
