# Tests — isolated harness, never the live pipeline

Every suite runs against its own temp directory (`tempfile.mkdtemp`, see
`_harness.py`). Nothing is written to a fixed `/tmp` path, and suites do not
depend on each other's leftovers. The real `~/tools/pipeline` /
`~/tools/verdict` state files (`findings.json`, `stages_state.json`,
`scope.txt`, `approvals.log`, `reports/`, `runs/`, credential files) are never
touched. Test targets are fixtures and TEST-NET addresses only.

## Run

Use a Python with `mcp<2` installed (the HexStrike venv has it):

    PY=<repo>/.venv/bin/python   # created by install/setup.sh
    cd unified-mcp/tests
    for t in test_*.py; do
      D=$(mktemp -d)
      PIPELINE_DIR="$D" MCP_TEST_PYTHON=$PY $PY -I "$t" || echo "FAILED: $t"
      rm -rf "$D"
    done

`PIPELINE_DIR` is the single state root every module already honours. Without it a
suite that imports `server` reads the LIVE pipeline (`runs/current-session.json`,
`findings.json`, `stages_state.json`) and fails only because a real run is active.
Each suite now gets a fresh empty state dir; suites that seed their own fixtures
still do so.

`test_dryrun_ladder.py` runs five child rungs, each with its own 1800 s budget
(rung 5 is a full A→G plus a report). Do not wrap it in a short per-test timeout;
run it on its own or give it ≥2400 s.

`-I` is safe: each suite puts its own directory on `sys.path`.

## Environment knobs

- `VERDICT_TEST_BASE` — parent dir for per-run temp dirs (default: system temp).
- `VERDICT_TEST_KEEP=1` — keep run dirs after a suite, for debugging.
- `VERDICT_GENERATOR` — explicit path to `report/generate_report.py`. Without
  it, the generator is found relative to the repo (`report/` or next to the
  modules). If none exists, the generator-dependent check in
  `test_dryrun_fixes.py` (A6) prints `SKIP` and does not fail.
- `MCP_TEST_PYTHON` — Python used to spawn the temp server copy.

## Suites

Server-level: `test_mcp_impl.py` (tool list, stage gates, import rules),
`test_handshake.py` (console detection; asserts 66 tools),
`test_envelope_cli.py` (`--validate-envelope` contract), `test_end_of_run.py`,
`test_staleness.py`, `test_basic_auth.py`, `test_auth_gate.py`,
`test_student_login_csrf.py`, `test_tls_probe.py`, `test_scopesmart.py`,
`test_reproduction.py`, `test_dryrun_fixes.py`, `test_p2_p3.py`, `test_p4_p5.py`,
`test_phase1.py` … `test_phase5.py`.

Each suite self-seeds its own fixture (scope TEST-NET-1 `192.0.2.1`, stage
state, two unvalidated candidates) inside its own run dir, so the order of
suites does not change the result. `test_envelope_cli.py` seeds `scope.txt`
itself; before that it relied on an earlier suite having written it, which
caused an order-dependent failure.

## Local fixture servers

`test_scopesmart.py` and `test_dryrun_fixes.py` start a loopback HTTP fixture
on a fixed port (8767 and 18767). Run them one at a time, or change the port
constants if something else already listens there.
