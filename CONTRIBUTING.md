# Contributing to VerdictPT-MCP

Thanks for wanting to make this better. This project is built by people who
run pentests, and the best contributions come from real runs. Here's how to
contribute.

## The short version

1. **Fork** the repo, create a branch from `main` (`feat/...`, `fix/...`,
   `docs/...`).
2. Make your change. Keep it focused — one thing per PR.
3. **Run the tests** (below). They must pass.
4. Open a **pull request** against `main` and fill in the template.
5. A maintainer reviews it. Be ready for questions — especially about the
   human gate and the evidence rules. Those are the heart of the project.

## Ground rules (non-negotiable)

These exist because this tool runs real exploits against real systems. A PR
that breaks one will not be merged, however good the rest of it is.

- **The human gate stays.** Nothing may run a pipeline stage, a scan, or a
  state-changing write without a human reading the proposal and approving it
  first. No auto-approve, no batch-approve, no "approve once, run forever".
- **No per-tool API keys, no per-tool models, no Ollama.** The connected
  console is the only brain. Tools run deterministic CLI/API modes. If a tool
  can't run its own AI, it returns honest `unavailable_no_model` and the
  console does that stage itself.
- **The envelope pattern stays.** Findings are printed by the console and
  written by the backend validator. Never write `findings.json` by hand, and
  never let a tool write the report directly.
- **Validated means proven.** A finding is `validated` only with a recorded
  deterministic PoC (exact commands + output). No evidence, no validated
  status. Unvalidated findings are never deleted and never presented as
  confirmed.
- **Stages run A → G in order**, never skipped silently. A stage is N/A only
  with an explicit reason.
- **Never commit secrets, targets, or findings.** No `findings.json`,
  `scope.txt`, `*.env`, credentials, real target IPs/domains, or report
  output. `.gitignore` covers these — if your diff shows one, stop and clean
  it up before opening the PR.

## Running the tests

The suites run against an **isolated copy** of the pipeline — they never touch
a live one.

```bash
git clone https://github.com/PT-Tool/VerdictPT-MCP.git
cd VerdictPT-MCP
python3 -m venv .venv && source .venv/bin/activate
pip install "mcp<2"

rm -rf /tmp/test-verdict-impl && cp -r . /tmp/test-verdict-impl
export MCP_TEST_PYTHON=$PWD/.venv/bin/python
.venv/bin/python unified-mcp/tests/test_mcp_impl.py      # 40 checks
.venv/bin/python unified-mcp/tests/test_handshake.py     # 28 checks
.venv/bin/python unified-mcp/tests/test_staleness.py     # 12 checks
.venv/bin/python unified-mcp/tests/test_envelope_cli.py  # 18 checks
```

Also run the syntax checks before pushing:

```bash
python3 -m py_compile unified-mcp/*.py unified-mcp/tests/*.py report/*.py
node --check verdict-run.mjs && node --check claude-run.mjs
bash -n verify_setup.sh install_scanners.sh
```

Run all of these before you open a PR. (A CI workflow that runs them automatically is a welcome contribution.)

## What makes a good contribution

- **New tools and stages**: the README's [Build on Verdict](README.md#build-on-verdict)
  section has the gate pattern every target-touching tool follows and the
  checklist for registering it.
- **New deterministic probes** (`deterministic_probe` / `hexstrike_tool`
  additions) — the console's PoC toolbox is where validation lives.
- **Report improvements** — the generator is in `report/`; keep the format
  stable and the safety net intact (validated §3, unvalidated §4.0).
- **Stage runbook fixes** — `stages/*.md` should match what actually works.
  If a command is stale, fix it and say how you verified the new one.
- **Test coverage** — a new behavior without a test is a claim, not a fix.
- **Docs** — the README is the front door; `AGENTS.md` is the operator's
  manual. Keep both honest: if something is a known limitation, say so.

## What we're not looking for

- Autonomous / auto-approve modes, or anything that weakens the human gate.
- Per-tool model wiring, API-key plumbing, or local-model endpoints.
- Web-UI-driven flows — the pipeline is CLI-only by design.
- Changes that only work on one person's box. Paths must be configurable;
  ports go in `ports.json`.

## Reporting issues

- **Bug?** Use the bug-report template. Include the console, OS, and the
  exact command — and scrub any secrets, credentials, or target details
  from logs before pasting them.
- **Feature?** Use the feature-request template. Explain the problem first,
  then the proposal.
- **Security issue in this project?** Do **not** open a public issue. See
  [SECURITY.md](SECURITY.md).

## Code of Conduct

Be decent. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Maintainers enforce
it.
