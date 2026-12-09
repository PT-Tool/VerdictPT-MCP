# No per-tool model — the console is the only brain (decided 2026-11-27)

> **Amended 2026-12-01:** Strix, Shannon and PentAGI now have headless Claude
> Code backends installed. The tables below still show the 2026-11-27 state for
> those three until runtime wiring lands. Deep Eye and RedAmon are unchanged.

## The design (one brain, deterministic tools)

- **Console brain:** the AI console — OpenCode (model
  `opencode/deepseek-v4.1-flash-free`, OpenCode Zen, free), Claude Code
  (premium login), or Command Code. The console is the ONLY brain. It
  does all reasoning, triage, and PoC validation, through the unified
  MCP + the headless runners (`verdict-run.mjs`, `claude-run.mjs`).
- **NO per-tool model, NO shared model endpoint.** There is no Ollama
  endpoint wiring for any tool, no dummy/local key in any tool config,
  no `setup.env`. The old shared-endpoint design (local Ollama at
  `http://127.0.0.1:11434`, model `deepseek-r1:7b`, dummy key `ollama`)
  was removed outright on 2026-11-27 by the trainer's decision:
  "strip it all out". Tools run deterministic CLI/API modes only.
- **Ollama is FULLY REMOVED (2026-11-27) -- it is NOT a fallback.**
  Process stopped, FALLBACK_MODEL removed, setup.env deleted. The
  `~/ollama/bin/ollama` binary still exists on disk but is not running
  and nothing points at it. The console brain is the console's own
  login/session (Claude Code login, OpenCode Zen, or Command Code open
  models), auto-detected by the MCP on connect. There is NO local
  fallback model: if the console's session is unavailable, the
  pipeline waits. Ollama is not in `ports.json` -- it is not a
  pipeline port.
- **Groq is NOT used.** No Groq key is required for anything.

## Why there is no "forward Zen to the tools" gateway

Two reasons, both verified:

1. **It cannot work.** The Zen model is OpenCode-only: it 403s via
   API. There is no Zen API key to forward. OpenCode Zen is served
   from the console's own auth, not from a key the tools can call.
2. **It would be the prohibited pattern.** Taking the console's login
   and serving it to other tools behind your own endpoint is exactly
   the credential-intermediation pattern the career-ops research
   documents as prohibited (Anthropic terms; same principle applies
   here). Do not build it. The career-ops pattern instead: the console
   binary is spawned headless, authenticates itself from its own
   saved login (the runner never reads, copies, or forwards that
   credential), runs with a strict `--tools` allowlist (never a
   deny-list, never `--dangerously-skip-permissions`), and prints
   findings inside the `<<findings-json>>` envelope while the backend
   writes `findings.json` itself. Loopback-only UIs.

## What each tool can actually do with NO model (verified 2026-11-27)

| Tool | Model-free? | Evidence |
|---|---|---|
| Deep Eye | YES — deterministic CLI | `payload_generation.use_ai: false` in `config.yaml`; AI provider disabled entirely (`ai_provider: none`, all provider blocks off). There are SEVEN `ai_manager.generate` call sites, all inert with `use_ai: false` — ai_payload_generator.py:423, ai_planner/planner.py:67, ai_triage/triage.py:69, ai_triage/bounty_writer.py:57, evidence_summary/summarizer.py:42, mobile_ai_chain/planner.py:40, frida_mobile/tester.py:242. The CONSOLE does those jobs itself (plan / probe / triage / enrich, see the runners' CONSOLE_DRIVEN block) via `deterministic_probe` + `hexstrike_tool` + `import_validated_findings`. Stage B ran 2026-11-27 and produced 26 unvalidated candidates. |
| RedAmon (recon/Nuclei/GVM) | YES — deterministic | Recon / Nuclei / GVM need no LLM. The agent/CypherFix LLM features are not wired; F/G are console-driven now (`triage_findings`, `draft_fixpr`) and the RedAmon-native paths return `manual`. |
| HexStrike | YES — raw tool server | No LLM of its own; the calling console is its brain. Server on :8888. (angr binary analysis is BROKEN — TypeError 'CLexer' object is not callable; the server/MCP path is fine.) |
| Strix | YES — wired 2026-12-01 | `STRIX_LLM=claude-code/` + the console shim first on PATH (`_console_child_env()`); Strix spawns `claude`, the shim runs the connected console (Claude Code / Command Code / OpenCode) on that console's own login. Binary at `~/.strix/bin/strix` (1.7.1); sandbox image `ghcr.io/usestrix/strix-sandbox:1.4.1` present. Requires `approved=true` + stage E gate. |
| Shannon | YES — wired 2026-12-01 | Shannon Temporal worker (`~/tools/shannon/apps/worker/dist/temporal/worker.js`) runs under Node 22 (`~/.local/node22/bin/node`); Temporal service `shannon-temporal` up and healthy on 127.0.0.1:7233; the worker gets the console shim first on PATH (`CONSOLE_BACKEND`). Requires `source_dir` + `approved=true` + stage D gate. |
| PentAGI | YES — wired 2026-12-01 | `createFlow(modelProvider="claude-code")` via GraphQL API on 127.0.0.1:8443 (self-signed cert, skipped); the provider spawns `/opt/pentagi/bin/claude` (the shim), and the MCP recreates the container with the connected console's backend + credential mount (`install/render-console-compose.sh`). Token from `.pentagi-token.env` (0600). Requires `approved=true` + stage C gate. |

## Console-driven alternatives (what replaces C / D / E)

The console does what those three tools used to do, with deterministic
tools and its own reasoning:

- **Instead of Strix validation (E):** the console validates each
  candidate with `deterministic_probe` (scoped HTTP requests — the
  headless curl replacement) + nuclei templates, sqlmap, dalfox, and
  Chrome headless, recording the exact commands and observed output. A
  candidate with a working, reproducible PoC is recorded with the MCP
  tool `import_validated_findings` (proposal first, `approved=true`
  to write) — it flips the finding to `poc_status=validated` with
  the PoC evidence attached. Entries without PoC evidence are
  rejected, never marked validated.
- **Instead of Shannon white-box (D):** the console reads the source
  directly, traces data flows for the 5 Shannon classes (broken auth,
  broken authz, injection, XSS, SSRF), and proves candidates with
  `deterministic_probe` + `hexstrike_tool` (sqlmap, dalfox, gobuster,
  ffuf; Chrome headless is interactive-console-only) against the
  staging URL. Do NOT send console-proven findings back to Strix.
  When no source + staging URL exist, D is N/A with that reason
  stated, not "blocked".
- **Instead of PentAGI sweep (C):** the console does the generalist
  sweep itself via `hexstrike_tool` (nuclei, sqlmap, dalfox, gobuster,
  ffuf, Chrome) + `deterministic_probe` (scoped HTTP requests)
  against the in-scope target, supervised by the human approval gate
  at every step.
- **Instead of RedAmon triage/fix-PR (F/G):** the console triages
  with `triage_findings` (dedupe groups, ranking, thin-entry flags,
  verdicts recorded on the entries) and drafts fix-PRs with
  `draft_fixpr` (reviewable draft in runs/; the human opens the
  actual PR). The RedAmon CypherFix/CodeFix graph paths remain the
  manual alternatives (`redamon_triage`, `redamon_fixpr`).

Unproven candidates stay `unvalidated` in report Section 4.0 — never
deleted, never presented as confirmed. One failed PoC is inconclusive,
not false-positive (human-only FP marking).

## Per-tool wiring (all verified on the box)

| Tool | Model wiring | Key in config |
|---|---|---|
| Deep Eye | NONE — deterministic CLI, `use_ai: false`, no AI provider enabled | NONE |
| Strix | console shim (`console-cli.mjs`) first on PATH as `claude`; `STRIX_LLM=claude-code/` | `_console_child_env()` sets PATH + `CONSOLE_BACKEND`; the shim runs the connected console on its own login |
| Shannon | console shim first on PATH; `TEMPORAL_ADDRESS=127.0.0.1:7233` | `_console_child_env()` sets PATH + `CONSOLE_BACKEND`; the worker spawns the shim |
| PentAGI | `modelProvider=claude-code`; `CLAUDE_CODE_BINARY=/opt/pentagi/bin/claude` (the shim) | Bearer token from `.pentagi-token.env`; `render-console-compose.sh` sets `CONSOLE_BACKEND` and mounts that console's login only |
| RedAmon | NONE — deterministic recon/Nuclei/GVM; agent LLM features not wired | NONE |
| HexStrike | NONE — no LLM of its own; brain is the calling console | NONE |

Removed 2026-11-27: `setup.env` (deleted), `strix-env.sh` (deleted),
`shannon-env.sh` (deleted), `shannon-models.json` (deleted),
`apply-shared-endpoint.py` and `cli_fix_patch.py` (deleted — they
re-applied the Ollama wiring), `OLLAMA_SERVER_*` vars in
`~/tools/pentagi/.env` (removed), Ollama provider block in Deep Eye
`config.yaml` (disabled, `ai_provider: none`).

Admin credentials (not model keys) live in restricted files, values
never printed: PentAGI admin in `.pentagi-admin.env` (0600), PentAGI
API token in `.pentagi-token.env` (0600), RedAmon admin in
`.redamon-admin.env` (0600).

## Ollama — fully removed, no fallback (2026-11-27)

Ollama was FULLY REMOVED 2026-11-27: process stopped, FALLBACK_MODEL
removed, setup.env deleted. The `~/ollama/bin/ollama` binary still
exists on disk but is not running and nothing points at it. The
console brain is the console's own login/session (Claude Code login,
OpenCode Zen, or Command Code open models), auto-detected by the MCP
on connect. There is NO local fallback model: if the console's
session is unavailable, the pipeline waits.

(An earlier version of this file claimed Ollama "stays installed as
the console's local fallback" — that was stale, forensics F-17c,
corrected 2026-11-28.)

## Setup-time activation (2026-11-27) -- CLI-only, no UI

Setup-time activation rule: every integration is completed ONCE, at
install/setup time, never lazily when a target arrives.

- Ports live in `~/tools/verdict/ports.json` (single registry, one
  distinct port per tool, no sharing). The MCP reads ports from it;
  no tool hardcodes a port that could clash. 8888 = HexStrike MCP
  only; RedAmon capture-proxy moved to 8889
  (`CAPTURE_PROXY_PORT=8889` in `~/tools/redamon/.env`); 5432 =
  RedAmon postgres only; PentAGI postgres moved to 5433
  (`PGVECTOR_LISTEN_PORT=5433` in `~/tools/pentagi/.env`). Only the
  host publish changed; containers still listen on 8888 / 5432
  internally.
- `verify_setup.sh` proves every integration is active WITHOUT touching
  a target (Deep Eye deterministic config + CLI, Strix/Shannon/PentAGI
  honest `unavailable_no_model` states, HexStrike server, ports.json
  with no duplicate ports, server.py with no model wiring, PentAGI +
  RedAmon admin credentials present, Chrome, CLI tools, MCP compile
  checks).
- CLI-ONLY: no tool is driven through a web UI. RedAmon recon goes
  through its own CLI/API (or returns honest `manual` with the exact
  API steps). F/G are console-driven now via `triage_findings` /
  `draft_fixpr`; the RedAmon-native paths return honest `manual`
  with the exact API steps. The console is the only brain; tools run
  deterministically.
- Known setup-time gaps (recorded, not left to fail at scan time):
  * PentAGI API token: DONE 2026-11-27 -- minted via the API
    (pentagi_token_setup.sh), stored in `.pentagi-token.env` (0600).
    Stage C still returns `unavailable_no_model` (no model), but the
    token is kept for console-driven API use via `pentagi_json.py`.
  * PentAGI default admin password: DONE 2026-11-27 -- changed via the
    API (pentagi_admin_setup.sh), new password stored in
    `.pentagi-admin.env` (0600). Default `admin` no longer works.
  * RedAmon admin account: DONE 2026-11-27 -- created at setup
    (redamon_admin_setup.sh), credentials in `.redamon-admin.env`
    (0600). Admin check returns 1 (account present).
  * GVM first feed sync (~30 min): the solo run needs the
    `.gvm-enabled` flag file in ~/tools/redamon/ -- `./redamon.sh up
    --gvm` IGNORES the --gvm flag unless the flag file exists
    (cmd_up reads is_gvm_enabled only; `install --gvm` is what
    creates the file). 2026-11-28: flag file created, `up --gvm`
    started the GVM stack with the feed loaders; sync outcome is
    recorded in ~/tools/verdict/runs/gvm-sync-20261128/.
  * rustscan: INSTALLED -- `~/.local/bin/rustscan --version` gives
    `rustscan 2.4.1` (verified 2026-11-28). The "not installed"
    report was a PATH issue in non-interactive shells (it is not on
    the default PATH there). It is also in `hexstrike_tool`'s
    allowlist.
