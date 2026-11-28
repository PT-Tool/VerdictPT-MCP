# Tests — run against an isolated harness, never the live pipeline

These four suites produced the numbers in `docs/VERIFICATION-20261128.md`
(impl 40/40, handshake 28/28, staleness 12/12, envelope CLI 18/18).

1. Copy the repo to a temp dir (a bare checkout is enough):
   `rm -rf /tmp/test-verdict-impl && mkdir -p /tmp/test-verdict-impl && cp -r . /tmp/test-verdict-impl/`
2. Run each suite with a Python that has `mcp<2` installed
   (`mcp` 2.x renamed FastMCP to MCPServer, so v1 is required):
   `MCP_TEST_PYTHON=python /tmp/test-verdict-impl/unified-mcp/tests/test_mcp_impl.py`
   (same for `test_handshake.py`, `test_staleness.py`, `test_envelope_cli.py`).
   On the box, the HexStrike venv python works:
   `~/tools/hexstrike-ai/hexstrike_env/bin/python`.
3. Every suite self-seeds its fixture (scope TEST-NET-1, stage state
   A/B done, two unvalidated candidates), sets
   `PIPELINE_DIR=/tmp/test-verdict-impl`, and spawns a temp server
   copy. No box files, no credentials, and no API keys are needed.
   The real `~/tools/verdict` files are never touched.
