## What does this PR do?

<!-- One or two sentences. Link related issues with "Fixes #NN" if any. -->

## Type of change

- [ ] Bug fix
- [ ] New feature / capability
- [ ] Test coverage
- [ ] Documentation
- [ ] Refactor / chore

## How was it tested?

<!-- Which suites did you run, and what were the results? -->

- [ ] `test_mcp_impl.py`
- [ ] `test_handshake.py`
- [ ] `test_staleness.py`
- [ ] `test_envelope_cli.py`
- [ ] Syntax checks (`py_compile`, `node --check`, `bash -n`)
- [ ] Other (describe):

## Checklist

- [ ] The human approval gate is intact — nothing new runs a stage or a
      state-changing write without a human approving the proposal first.
- [ ] No per-tool API keys, per-tool models, or local model endpoints added.
- [ ] Validated vs. unvalidated handling is preserved (evidence + PoC
      required for validated; unvalidated never deleted or presented as
      confirmed).
- [ ] No secrets, credentials, real targets, or findings in this diff
      (`findings.json`, `scope.txt`, `*.env`, report output).
- [ ] Docs updated if behavior changed (README, `AGENTS.md`, stage runbook).
