#!/usr/bin/env python3
"""Smoke-test the unified MCP server over stdio.

Starts the server as a subprocess, lists its tools, calls ONLY the
read-only tools (verdict_status, get_findings), then stops it.
No target scan, no approval, no tool execution.
Usage: <hexstrike venv python> test_unified_mcp.py
"""
import asyncio
import os
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent
SERVER = HERE / "server.py"
PYTHON = os.path.expanduser("~/tools/hexstrike-ai/hexstrike_env/bin/python")


async def main():
    params = StdioServerParameters(command=PYTHON, args=[str(SERVER)],
                                   env=None)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = [t.name for t in tools.tools]
            print("TOOLS:", json.dumps(names, indent=2))
            expected = {"verdict_status", "get_findings",
                        "add_scope_target", "remove_scope_target",
                        "redamon_recon", "redamon_recon_status",
                        "deepeye_scan", "pentagi_sweep", "shannon_whitebox",
                        "strix_validate", "import_validated_findings",
                        "redamon_triage", "redamon_fixpr",
                        "triage_findings", "draft_fixpr",
                        "hexstrike_tool", "deterministic_probe",
                        "generate_report", "mark_stage_done",
                        "mark_stage_na", "disk_status",
                        "prune_build_cache"}
            missing = expected - set(names)
            print("MISSING:", sorted(missing) if missing else "none")
            print("TOOL_COUNT:", len(names))
            status = await session.call_tool("verdict_status", {})
            print("PIPELINE_STATUS:", json.dumps(status.content[0].text
                  if hasattr(status.content[0], "text")
                  else str(status.content[0]), indent=2)[:2000])
            findings = await session.call_tool("get_findings", {})
            print("GET_FINDINGS:", str(findings.content[0].text)[:500])
            # Proposal path: deepeye_scan without approved must NOT execute.
            prop = await session.call_tool(
                "deepeye_scan",
                {"target": "https://example.com", "approved": False})
            print("DEEPEYE_PROPOSAL:", str(prop.content[0].text)[:800])
            # Disk guard: disk_status is read-only; prune_build_cache
            # without approved must propose only and delete nothing.
            disk = await session.call_tool("disk_status", {})
            print("DISK_STATUS:", str(disk.content[0].text)[:800])
            prune_prop = await session.call_tool(
                "prune_build_cache", {"approved": False})
            print("PRUNE_PROPOSAL:", str(prune_prop.content[0].text)[:800])
    print("SMOKE TEST DONE")


if __name__ == "__main__":
    asyncio.run(main())
