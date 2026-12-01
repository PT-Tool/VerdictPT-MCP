# Headless Claude Code — upgraded tool implementations

Single-user, own-system-only, localhost use. Every tool below is driven by
the official `claude` binary, launched headless (`claude -p`, stream-json),
signed in with the operator's own Claude subscription login. The binary
authenticates itself; no tool in this tree reads, copies, or forwards the
login, and no tool asks for an API key — not one, for any tool.

## What is here

- `tools/strix/strix/claude_code/` — headless-Claude backend for Strix
  (v1.8.0, `usestrix/strix` at `e458d8a`), plus
  `tools/strix/tests/test_claude_code.py` (53 unit tests, all passing) and
  the wiring patch `tools/patches/strix-core-runner.patch` (applies to
  `strix/core/runner.py` and `pyproject.toml` at that Strix commit).
  Claude's `Bash` executes inside the Docker sandbox only, via a shim that
  forwards to a broker — never on the host. Resume, interactive runs,
  per-agent models, MCP envelopes, and `run.json` cost from
  `total_cost_usd` are all implemented. See the package `README.md`.
- `tools/shannon/apps/worker/src/ai/claude/claude-executor.ts` — drop-in
  replacement for Shannon's Pi executor (`runPiPrompt` signature,
  `PiPromptResult` return). Prompt via stdin, strict `--tools` allow-list
  per agent, one `<<shannon-result>>` envelope per run, validated against
  the submit tool's schema. Shannon itself is not modified: no tracked
  file in the Shannon checkout changes. `tsc` passes with 0 errors.
- `tools/pentagi/backend/pkg/providers/claude-code/` — a `provider.Provider`
  implementation for PentAGI (VXControl, `cffed94`). All four refused roles
  (`primary_agent`, `coder`, `installer`, `pentester`) are served by Claude
  through `pentagi-terminal` / `pentagi-file` envelopes, executed by the
  backend inside the Docker container — Claude's own `Bash`/`Write`/`Edit`
  are in no allow-list. Cost flows `total_cost_usd` into PentAGI's usage
  reporting. Wiring patches in `tools/patches/pentagi-*.patch` (config,
  registry, catalog, provider). `go vet` clean, `go test` 29/29. The
  backend container uses the operator's active session via a scoped
  Claude-only credentials file (`tools/pentagi/claude-session-sync.sh`,
  run on the host) — never the whole `~/.claude/.credentials.json`,
  never a second token.

## How to use

1. Check out each upstream repo at the commit recorded in
   `tools/patches/` (Strix `e458d8a`, PentAGI `cffed94`) or copy the new
   files to the matching paths shown above.
2. Apply the patches: `git apply tools/patches/<name>.patch` from the
   repo root. Every patch was test-applied to a pristine checkout of its
   upstream HEAD and reproduces the verified tree byte-for-byte.
3. Install Claude Code on the same machine and sign in with your own
   subscription (`claude`, then `/login`). There is no other auth path:
   if the binary is missing or not logged in, preflight fails cleanly
   and says to log in. For the PentAGI backend container, mount only the
   scoped file the sync script creates
   (`-v ~/.claude/pentagi-credentials.json:/root/.claude/.credentials.json`);
   the provider refuses a whole multi-service credentials file and
   refuses `CLAUDE_CODE_OAUTH_TOKEN`.
4. Run the live dry-runs before any real scan: `pong` preflight,
   `--tools` allow-list write-attempt probe per phase, envelope fail
   cases, timeout/cancellation with no orphan `claude`, stdin prompt
   over 30,000 chars, loopback checks. Repeat after any Claude Code
   version change.

## Safety rules (do not weaken these)

- Own system only, single user, loopback only. Never expose this behind
  an API, a LAN service, or a multi-user setup.
- Never `--dangerously-skip-permissions` on untrusted input.
- Never scan a target you are not authorised to test.
- A finding whose proof-of-concept was never executed is at best
  confidence medium until executed in the sandbox.
