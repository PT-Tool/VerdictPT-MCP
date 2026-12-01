# claude-code provider — headless Claude Code for PentAGI

A Go port of career-ops' `claude-run.mjs`: PentAGI runs the official,
unmodified `claude` binary headlessly (`claude -p`, stream-json) as a
selectable LLM provider, alongside PentAGI's existing providers.

## Scope — read this first

**Own system only. Single user, localhost.** This provider is for running
PentAGI on your own machine/box, signed in with your own Claude
subscription. It is not for distribution, not multi-user, not as a service,
and never exposed to anyone else. That is the allowed end of Anthropic's
Claude Code terms ("nor does it prevent an end user from signing in to the
unmodified Claude Code binary with their own Claude subscription");
exposing the subscription to other projects or apps is the prohibited end
and is not built here.

## Auth — your ACTIVE session only (resolved by the `claude` binary, not by PentAGI)

One login, the one you are already signed in with. There is no second
session: no `claude setup-token`, no `CLAUDE_CODE_OAUTH_TOKEN` — the
provider refuses to construct if that variable is set.

- **On the host:** the saved login in `~/.claude/.credentials.json` —
  your own subscription, as-is. The file is yours, in your own home, in
  the same trust domain as the backend.
- **In the backend container:** the same active session, scoped. The
  container cannot see your host login, and the whole
  `~/.claude/.credentials.json` must never be mounted into it — that file
  also holds OAuth tokens for other services (asana, atlassian, figma,
  intercom, linear, notion, slack), and the container runs as root.
  Instead, on the host, extract only the Claude login into a separate
  file and mount only that file:

  ```sh
  sh tools/pentagi/claude-session-sync.sh
  # mounts: -v ~/.claude/pentagi-credentials.json:/root/.claude/.credentials.json
  ```

  The script reads your own credentials file, copies only the Claude
  login (`claudeAiOauth` — the active session's own token, no new
  session, no new token), and writes it mode 0600. Token values are never
  printed or logged. The provider enforces the boundary in code
  (`auth.go`): in a container it validates the credentials file's shape
  (key names only — token values are never read) and refuses a file
  carrying other services' logins, at construction and before every
  spawn. Set `PENTAGI_CONTAINER=1` in the backend container's
  environment to declare the container explicitly (otherwise `/.dockerenv`
  and `/proc/self/cgroup` are checked).

That is the only auth. If there is no subscription login, the run fails
with `ErrClaudeNotLoggedIn`: on the host, run `claude` and sign in with
your own subscription, then try again; in a container, mount the scoped
file above. `Preflight()` runs the pong probe for exactly this check —
call it from the settings test path before saving a claude-code provider.

PentAGI never reads, copies, or forwards a token value. The child gets an
explicit allow-list environment (`childEnv` in `auth.go`: PATH, HOME,
TERM, LANG, locale, user, proxy vars) — never the whole backend
environment — so no credential variable can leak into the child.
`Configured()` only checks the binary exists on PATH (or
`CLAUDE_CODE_BINARY`); it never opens the login file.

One honest caveat: the scoped file is a copy of the active session's
login, and the container's binary refreshes its copy in place. If the
console session ever reports an auth failure after container runs,
re-run the sync script to re-sync the file.

## What it is

- **Seam:** `flowProvider` embeds `provider.Provider`, and
  `performAgentChain` calls `fp.CallWithTools`. Implementing the
  `provider.Provider` interface in this package is the whole seam —
  `performer.go`, `tools/registry.go`, `tools/tools.go`, and the
  `performSubtasks*` / `performTaskResultReporter` flows are untouched.
- **One spawn per chain iteration.** A headless run is a fresh session;
  the chain is flattened to text (`renderChainPrompt`), and the run's
  envelope becomes the `llms.ToolCall` the chain executes through the
  existing executor barrier handlers (`report_result`, `subtask_list`,
  `subtask_patch`, …). The Go chain stays the orchestrator.
- **Strict allow-list.** `--tools <list>` per role (see `envelope.go`).
  Never `--allowedTools`/`--disallowedTools` (a deny-list misses new tools —
  `Monitor`/`DesignSync` stayed visible under an allow/deny list on Claude
  Code 2.1.173), never `--permission-mode acceptEdits`, never
  `--dangerously-skip-permissions`. No role gets Claude's own `Bash`,
  `Write`, or `Edit`: those run on the host, and everything the agent does
  to a system goes through an envelope instead (below).
- **Envelope output — one call per spawn.** The agent prints exactly one
  envelope per run: a call envelope (`pentagi-terminal`, `pentagi-file`,
  or a delegation like `pentagi-pentester`) or the finishing envelope
  (`pentagi-report`, `pentagi-subtasks`, `pentagi-subtask-patch`,
  `pentagi-result`, `pentagi-done`, `pentagi-ask`). The backend extracts
  it, validates it against the same `tools.*` struct the executor handler
  unmarshals, and converts it to a `llms.ToolCall`. The chain executes the
  call and feeds the result back to Claude as a tool result on the next
  iteration — so a pentester run is a loop of spawns, each doing one thing.
  The agent writes no files and runs no commands itself.
- **Prompt via stdin.** `claude -p` with no prompt argument reads the
  prompt from stdin, so long prompts are not limited by the Windows
  32,767-character command-line cap (`claude-run.mjs` rejects prompts over
  30,000 chars for the same reason). If the installed Claude Code version
  requires an explicit prompt argument, set
  `CLAUDE_CODE_PROMPT_ARG="-"` and the spawn becomes `claude -p - ...`
  (same stdin delivery, explicit marker) — a config flip, no code change.
  Any other value is rejected at provider construction: silently falling
  back to argv for a long prompt would truncate it at the OS cap.
- **Timeouts per role:** Searcher/Pentester 30m, Primary agent/Coder 15m,
  Reporter/Generator/Refiner/Installer 10m, others 5m. A terminal command
  runs in its own chain step, outside the spawn that asked for it, so the
  spawn timeout bounds reasoning, not the command (the container's own
  terminal timeout, up to 3h, bounds the command). Flow cancellation kills
  the child (context). A timeout is a retryable error for the chain.
- **Cost is an estimate — and it flows.** `total_cost_usd` from the
  result event is recorded as `CostOutput` in `GenerationInfo`
  (`generationInfo`), read by `GetUsage` (`pconfig.NewCallUsage`), and
  written by the chain: agent chains via `updateMsgChainUsage`, simple
  chains via `CreateMsgChain`. `UpdateCost` preserves a provider-set cost
  instead of recomputing it from the price table, so the chain sees the
  real spend, not a price-table estimate. On a subscription that cost is
  an estimate, never a bill. One exception: `Call` returns text only by
  interface design, so its cost cannot be returned to the caller — but
  `runOnce` still logs it (`cost_usd_est`, `session_id`) for every run,
  including `Call` runs.
- **Concurrency:** one `claude` spawn at a time by default
  (`CLAUDE_CODE_MAX_CONCURRENT`, default 1). Plan limits are sized for one
  person; PentAGI runs concurrent flows.

## Roles — all served

| Role (OptionsType) | `--tools` |
|---|---|
| simple (reporter, summarizer), generator, refiner, enricher, adviser, reflector, simple_json, primary_agent | `Read,Glob,Grep` |
| searcher | `Read,WebFetch,WebSearch,Glob,Grep` |
| assistant, coder, installer, pentester | `Read,Glob,Grep,WebFetch,WebSearch` |

### How a pentester / coder / installer call flows to the container and back

Claude's own `Bash`/`Write`/`Edit` are never granted — they execute on
the host, outside PentAGI's Docker sandbox, bypassing pgvector logging,
the anonymizer, and tool-call limits. Instead the agent asks the backend
to act, and the backend acts inside the flow's primary container:

1. **Claude prints a call envelope.** For a command:
   `<<pentagi-terminal version="1">{"input": "nmap -sV 10.0.0.5", "cwd": "/work", "detach": false, "timeout": 120, "message": "Scanning the service."}</pentagi-terminal>`.
   For a file: `<<pentagi-file version="1">{"action": "read_file", "path": "/work/exploit.py", "message": "Reading the exploit."}</pentagi-file>`.
   `cwd` defaults to `/work` in the container when omitted; `timeout`
   is normalised/clamped by the terminal handler (0/negative → server
   default, above 3h → server default); `detach: true` is for
   interactive/long-running commands (shells, listeners, servers).
2. **The backend validates it** against `tools.TerminalAction` /
   `tools.FileAction` — the same structs the handler unmarshals. Empty
   command, unknown file action, write without content, edit without a
   diff, missing path/message: rejected before anything executes.
3. **The backend converts it to a `llms.ToolCall`** (`terminal` or
   `file`) and `performAgentChain` executes it through the existing
   executor — `executor.Execute` → the terminal handler
   (`tools/terminal.go: Handle`). The command runs via Docker exec in the
   flow's primary container (`docker.SandboxCommand` / `FlowCommand`,
   `requireRunningContainer`); file reads/writes/edits go through the
   same container. The call is logged (`PutLog`), the message is logged
   (`PutMsg`), the anonymizer runs, and a Langfuse observation is created
   — exactly as for any other provider's function call. Nothing executes
   on the host: the envelope JSON is data, not a shell, and the only
   process the provider spawns is the `claude` binary itself.
4. **The result returns as a tool result.** The next chain iteration
   flattens it into the prompt (`Tool result` section), and Claude
   continues — next command, next file, a delegation, or the finishing
   envelope (`pentagi-result` with `success`, for the pentester the
   `hack_result`). The chain's iteration cap (100 general / 20 limited),
   the repeating-tool-call detector, and the execution monitor all apply
   unchanged, because this is the normal chain loop, not a new one.
5. **Delegation works the same way.** The primary agent has no
   terminal/file tools — its executor offers only delegations plus
   `done`. It prints e.g. `<<pentagi-pentester version="1">{"question":
   "...", "message": "..."}</pentagi-pentester>`; the backend runs the
   pentester sub-chain in Go (which itself may use Claude for the
   pentester role, with its own terminal/file envelopes) and returns the
   sub-chain's result as a tool result. Coder/installer/pentester can
   likewise delegate to adviser, memorist, searcher, and each other
   through `pentagi-advice`, `pentagi-memorist`, `pentagi-search`,
   `pentagi-coder`, `pentagi-maintenance`, `pentagi-pentester`.

Claude's own `Read`/`Glob`/`Grep`/`WebFetch`/`WebSearch` read the
backend's working directory (where the `claude` binary runs), not the
sandbox container: everything inside the container goes through the
envelopes above. Tools with no envelope spec — `browser`, `web_search`,
the vector-store tools (`search_in_memory`, `search_guide`,
`search_answer`, `search_code`, `store_*`, `graphiti_search`), and the
flow-management tools — are not offered to Claude: the browser needs the
scraper service and screenshots, the vector-store tools need the store,
and flow management belongs to the assistant only. Claude covers web
research with its own `WebFetch`/`WebSearch`, and raw HTTP with terminal
`curl`. Adding a tool later is one entry in `envelopeSpecs()` plus its
validator.

## Wiring

- `provider.ProviderClaudeCode = "claude-code"` (`provider/provider.go`),
  added to `AllProviderTypes` and the provider registry
  (`providers/registry.go`); the models catalogue reuses the Anthropic
  catalogue (`providers/catalog.go`).
- Config: `config.yml` in this package (per-role models, mirroring the
  Anthropic config); env: `CLAUDE_CODE_BINARY` (explicit binary path),
  `CLAUDE_CODE_WORKDIR`, `CLAUDE_CODE_MAX_CONCURRENT`,
  `CLAUDE_CODE_PROMPT_ARG` (`""`/`"stdin"` default, or `"-"`).
- Container auth: `tools/pentagi/claude-session-sync.sh` (run on the
  host; see Auth above) and `PENTAGI_CONTAINER=1` in the backend
  container's environment to declare the container explicitly.
- The `claude` binary must be installed where the backend runs — inside
  the backend container for a Docker deployment (add it to the backend
  image; no Node dependency: this is pure Go `exec`), or on the host for a
  local run. Windows `.cmd` shim resolution is implemented
  (`launchTarget`/`resolveCmdShim`) for local Windows runs.
- `GetToolCallIDTemplate` returns the constant `toolu_{r:24:b}` with no
  live probe (a probe would spawn a run).
- The failover provider (`LLM_FALLBACK_PROVIDER`) still works unchanged
  for provider failures — it wraps `Call`/`CallEx`/`CallWithTools` — but
  it is no longer the mechanism that serves any role: there are no refused
  roles anymore.

## Known limitations (do not "fix" by analogy)

- No temperature / sampling control via Claude Code; the binary controls
  sampling. Config temperature values are not forwarded. This is inherent
  to the binary's interface, not a gap: there is no flag to forward them
  through.
- One model per spawn (`--model`); per-role models need separate spawns.
  That is already how the provider works — one spawn per chain iteration,
  model from `config.yml` per role.
- Prior tool calls arrive as flattened text, not structured history. That
  is inherent to one spawn per iteration — but the tool results do arrive
  as structured `ToolCallResponse` entries in the chain and are flattened
  into the next prompt verbatim, so nothing is lost in translation.
- MCP servers are not disabled (`--strict-mcp-config` is not passed);
  `--tools` is the control, and it applies to every tool the agent may
  invoke, including MCP-provided ones — an MCP tool outside the allow-list
  cannot be called, and the dry-run write-attempt probe asserts on the
  observed tool list, which would catch one appearing. No flag change was
  needed.
- Stdin prompt delivery must be re-verified per Claude Code version (see
  dry-run 3 below). If the installed version requires an explicit prompt
  argument, set `CLAUDE_CODE_PROMPT_ARG="-"` — config flip, no code change.
- The child gets an explicit allow-list environment (`childEnv` in
  `auth.go`), never the whole backend environment. That is the deliberate
  break from career-ops' `env: process.env`: in a container, inheriting
  the whole backend environment is how a credential in that environment
  would leak into the child. The login itself is found by the binary —
  the saved login on the host, the scoped active-session file in a
  container — and is never passed as an environment variable. The
  provider does reference one credential variable name in code:
  `CLAUDE_CODE_OAUTH_TOKEN`, only to refuse it (a second session is not
  used here).

## Dry-runs (on your own machine, where Claude Code is installed and logged in)

From `DRY-RUN-PLAN.md` in `~/workspace/research/pentagi-shannon-strix/`:

1. **Pong probe:** `claude -p "Reply with exactly the word: pong"` via
   this provider (`--tools Read,Glob,Grep`) → `pong`, exit 0, usage/cost/
   session id recorded.
2. **Write-attempt probe:** read-only prompt asking to create a file →
   tool list is exactly `Glob, Grep, Read`, write fails with no tool to
   use, no file created. Repeat after every Claude Code version change.
3. **Envelope + stdin:** a >30,000-char prompt via stdin succeeds;
   a synthetic `report_result` envelope validates and the backend writes
   the report; malformed / double / evidence-less envelopes are rejected.
   With `CLAUDE_CODE_PROMPT_ARG="-"`, the same prompt succeeds with `-`
   as the prompt argument — verify both modes on the installed version.
3b. **Terminal/file envelope execution (pentester role):** a synthetic
   `pentagi-terminal` envelope (`{"input": "echo probe > /work/probe.txt",
   ...}`) executes in the flow's primary container — the file appears at
   `/work/probe.txt` inside the container and nowhere on the host — and
   the result returns to the next chain iteration as a tool result. A
   `pentagi-file` write envelope writes inside the container only.
   Malformed terminal/file envelopes (empty command, unknown file action,
   write without content) are rejected before anything executes. A
   `pentagi-pentester` delegation envelope from the primary agent runs
   the pentester sub-chain and returns its result.
4. **Controlled scan only after 1–3b pass**, against a vulnerable app you
   own, in a sandbox, with written scope — separate approval, not part of
   this change.
