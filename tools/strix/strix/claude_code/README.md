# Headless Claude Code backend for Strix

Runs Strix agents through the official `claude` binary (`claude -p`,
`--output-format stream-json`), one spawn per agent turn, with the Python
`AgentCoordinator` kept as the orchestrator. A port of the career-ops
`claude-run.mjs` technique, re-implemented in Python so `pip install
strix-agent` gains no Node dependency.

## Scope — own system only

Single user, own machine, localhost. Auth is the subscription login
only: the official `claude` binary signs itself in with the user's own
saved Claude Code login, and nothing else. Strix never reads, copies,
stores, or forwards any Claude credential, and never puts an API in front
of the subscription for other apps or users. Strix never asks for an
API key — not for Claude Code, not for anything. There is no other auth
path in this implementation. If there is no subscription login, preflight
fails cleanly with a message saying to log in. Anything multi-user,
multi-tenant, LAN/internet-exposed, or serving other apps is out of
scope for this project.

## Use

```bash
export STRIX_LLM="claude-code/sonnet"   # or opus, haiku, or a full model id
strix -n -t ./ --scan-mode quick --max-budget 10
```

The SDK path is unchanged and remains the fallback: any other
`STRIX_LLM` value runs exactly as before.

Preflight (runs before the sandbox is brought up, fails fast):
`claude` answers `pong` under `--tools Read,Glob,Grep` within 60s.

## How it works

- **Seam:** `build_strix_agent(..., select_tools=claude_select_tools(...))`
  in `strix/agents/factory.py`. The Claude hook applies the caller's
  selection; nothing is dropped from the agent object anymore — every
  Strix tool the Claude run cannot call natively becomes an envelope
  the backend executes. The loop maps the built agent's Strix tools to
  the `--tools` allow-list. `AgentCoordinator`, the graph, mailboxes,
  the sandbox model, `strix_runs/` layout, SARIF/JSON/CSV outputs, and
  the evidence gate are unchanged.
- **Runner** (`runner.py`): finds the official binary (PATH, then
  `~/.local/bin`, `~/.npm-global/bin`, `~/.bun/bin`), resolves a Windows
  npm `.cmd` shim to the real `.exe`/`.js`, spawns with stdin closed
  (prompt delivered via stdin — no Windows 32,767-char cap),
  `--output-format stream-json --verbose --include-partial-messages`,
  `--tools <allow-list>`. Sessions persist by default so `--resume`
  works (preflight opts out with `--no-session-persistence`). Timeout
  kills the whole process group; cancellation terminates the child.
  Never `--dangerously-skip-permissions`.
- **Loop** (`loop.py`): one spawn per agent turn. The agent's text is
  parsed for envelopes; the backend applies them and feeds the outcomes
  + mailbox messages into the next prompt. Plain text never ends a run —
  only a successful `strix-agent-finish` / `strix-finish-scan` envelope
  does. A "turn" here is one `claude` spawn (not an SDK turn);
  `claude_max_spawns` (default 50 per agent) bounds spawns, and
  `max_budget_usd` is enforced from Claude's own `result.total_cost_usd`
  (on a subscription that is Claude Code's cost estimate, not a bill).
- **Envelope** (`envelope.py`): the agent prints, the backend writes.
  Every envelope maps to an existing backend operation — `_do_create` /
  `_do_create_dependency` / `_do_update` / `_do_delete` (validation,
  CVSS, dedupe), `_do_finish`, the coordinator calls the SDK graph
  tools make, the run's MCP tools, and `wait_for_user`.
  `http_exchange_ids` are verified against Caido through the same
  verifier the reporting tool uses.

## `--tools` per phase

| Phase | `--tools` |
|---|---|
| recon | `Read,Glob,Grep,WebFetch,WebSearch` |
| analysis | `Read,Glob,Grep,WebFetch,WebSearch` |
| exploit | `Read,Glob,Grep,WebFetch,WebSearch` |
| validation | `Read,Glob,Grep` |
| reporting | `Read,Glob,Grep` |

Plus `Bash` in every phase **only while the sandbox Bash broker is up**
(see below). `Task` (Claude sub-agents), `Monitor`, `DesignSync`,
`Write`, `Edit` are never in any list. Strix tools with no Claude
equivalent (`think`, todos/notes, coverage, threat-model, reporting,
proxy, agent-graph, lifecycle, MCP, `wait_for_user`) become backend /
envelope steps — see `tools.py` for the full mapping.

## Sandbox Bash — how it works

Claude Code's Bash tool runs the shell named by `CLAUDE_CODE_SHELL`
(then `$SHELL`, then a bash/zsh fallback) on the host. Strix's sandbox
is a Docker container, so a bare `Bash` would execute on the host. The
broker (`sandbox_bash.py`) closes that gap:

1. After the sandbox is up, the broker writes a copy of the shim
   (`sandbox_bash_shim.py`, stdlib-only Python) named
   `strix-sandbox-bash` into a run-private `0700` directory and points
   `CLAUDE_CODE_SHELL` (and `SHELL`, and the spawn's `PATH`, shim dir
   first) at it. The shim is the only shell Claude can reach.
2. The shim never executes anything. It forwards the invocation (argv,
   cwd, a best-effort stdin snapshot, an env allow-list) to the broker
   over a local socket and returns the broker's stdout/stderr/exit code.
3. The broker — the only process that runs commands — executes them via
   the sandbox session (`session.exec`), inside the container, never on
   the host. It translates the host workdir and host paths into
   container paths (`/workspace/...`), runs the same action-approval
   check the SDK's `exec_command` goes through, and enforces a
   per-command timeout (default 120s), a concurrency bound (4), and a
   256 KiB output cap per stream.

The broker starts only after the sandbox is up, and `Bash` is only
added to `--tools` when the broker's probe (`echo` in the container)
passes. If the sandbox is down, or the probe fails, the scan continues
read-only and the agent is told so in its prompt contract.

Limits: no interactive shell (no TTY; `bash -i` is rejected), no
background daemons, stdin is best-effort only (Claude Code's Bash tool
does not provide stdin — use heredocs or files), the container bash is
non-login (profiles are not read), and only `TERM` / `LANG` / `LC_*`
are forwarded into the container (the container's own `PATH`/`HOME`
are used, never the host's). On Windows the broker uses a loopback TCP
socket with a per-run token and a `.cmd` shim wrapper, and is
probe-gated — if the probe fails there, Bash stays off.

## MCP

The run's MCP servers are wired through envelopes, not through a
Claude MCP config. The agent prints:

- `strix-list-mcps` — connections available this run
- `strix-search-mcp-tools` — search one connection's tools
- `strix-get-mcp-tool-schema` — one tool's exact input schema
- `strix-describe-mcp` — a whole catalog (fallback only)
- `strix-call-mcp` — call one tool with arguments matching its schema

The backend invokes the very same `FunctionTool` objects the SDK agents
call, against the same registry, catalogs, timeouts, and the approval
guard on `call_mcp`. Deliberately not `--strict-mcp-config`: that would
write bearer tokens to a config file on disk and open a second
connection per server, while the registry already holds the
authenticated session. MCP results are capped at 4000 characters in the
next prompt; the full result is in the run log.

## Resume

`strix --resume <scan-id>` resumes a Claude scan. Each agent keeps one
Claude session for its whole life: every spawn passes
`--resume <session_id>`, and the session id, spawn count, spend, and
findings are persisted after every spawn in the run state's
`claude_resume.json` (see `resume.py`). A resumed agent continues its
own transcript — tool calls, reasoning, and all — and its spawn/budget
counters carry over, so resuming cannot evade the caps. Restored child
agents restart under their restored ids with their task/skills from the
coordinator snapshot.

If `--resume` fails (the session is gone, or the installed Claude Code
version cannot resume a `-p` run), the spawn is retried once without it
and the agent continues from the loop's re-fed context (task, envelope
outcomes, mailbox). Sessions persist under `~/.claude/projects/` like
any Claude Code session; that is what makes resume possible.

## Interactive runs

Interactive runs are supported. The agent may print
`strix-wait-for-user` (after writing its question as plain text); the
backend parks it (`wait_kind="user"`) until the user replies through
the coordinator — the same channel the TUI uses — and then resumes it
exactly where it left off. In non-interactive runs the envelope is
refused, exactly like the SDK `wait_for_user` tool. Budget extension
and action approvals behave as on the SDK path.

## Per-agent models

One model per scan is the default, but agents can differ. Resolution
order (see `models.py`): an explicit `claude_model_overrides` mapping
passed to `run_strix_scan` (keys `"root"`, `"child"`,
`"skill:<skill>"`), then `STRIX_CLAUDE_MODELS` (the same mapping as a
JSON object in the environment), then single-value env vars
(`STRIX_CLAUDE_MODEL_ROOT`, `STRIX_CLAUDE_MODEL_CHILD`,
`STRIX_CLAUDE_MODEL_SKILL_<SKILL>`), then the scan default from
`STRIX_LLM`. Values are `claude-code/<model>` strings, short names
(`sonnet` / `opus` / `haiku`), or full model ids. For skills, the first
matching skill in the agent's list wins.

```bash
export STRIX_CLAUDE_MODELS='{"root": "claude-code/opus", "skill:xss": "claude-code/sonnet"}'
```

## Run record cost (`run.json`)

Every spawn's `total_cost_usd`, token usage, and model are fed into the
same `LLMUsageLedger` the SDK path uses (see `usage.py`), so
`run.json`'s `llm_usage.cost` — and the budget math that reads it, e.g.
on resume — reflects the real spend. On a subscription the Claude
figure is Claude Code's cost estimate, not a bill, and it is recorded
as observed cost, which the ledger prefers over the LiteLLM estimate.

## Tests

Pure unit tests in `tests/test_claude_code.py` — no binary, no
subprocess, no network, no sandbox. Run them with the dev dependencies
(`pytest-asyncio` is declared in the `dev` dependency group):

```bash
uv run pytest tests/test_claude_code.py
```

`uv run` syncs the dev dependencies; a hand-built `pip install -e .`
venv does not include them, so use `uv run pytest` (or install the dev
group) rather than plain `pip install pytest`.

## Dry-runs (on the user's own machine, where Claude Code is installed and logged in)

1. Binary present + logged in: `STRIX_LLM="claude-code/sonnet" strix -n -t ./ --scan-mode quick --max-budget 1` — preflight `pong` must pass first.
2. Write-attempt probe: a read-only agent asked to create a file must
   list exactly `Glob, Grep, Read` and fail with no tool to use.
3. Envelope probe: a synthetic finding (no target) must be filed by
   the backend only after validation; a malformed envelope must be
   rejected, not partially written.
4. Timeout / cancel: a hung spawn is killed, no orphan `claude`
   process remains; stopping the scan stops the child.
5. Sandbox Bash probe: in an exploit-phase run, the agent runs a Bash
   command (e.g. `pwd`, `id`, `curl` to the target) — it must execute
   inside the container (container paths, container tools), never on
   the host. Verify by checking that a host-only file is *not* visible
   to Bash while a workspace file is. If the broker probe fails, Bash
   must be absent from `--tools` and the scan must continue read-only.
6. MCP probe: with an MCP server configured, the agent lists it, reads
   one tool's schema, and calls it — the call must go through the
   registry (same connection, same approval guard) and the result must
   arrive in the next prompt.
7. Resume probe: interrupt a scan mid-run, then `strix --resume
   <scan-id>` — agents must continue their own sessions (same session
   ids), with spawn counts and spend carried over, not restarted.
8. Interactive probe: in an interactive run, the agent asks the user a
   question via `strix-wait-for-user`, parks, and resumes with the
   reply. In a non-interactive run the same envelope must be refused.
9. Per-agent model probe: set `STRIX_CLAUDE_MODELS` with different
   root/child models and confirm each agent's spawns use its own model
   (run log shows the model per spawn).
10. Cost probe: after a scan, `run.json` `llm_usage.cost` must equal the
    sum of the spawns' `total_cost_usd` (within rounding), and
    `llm_usage.agents[]` must carry per-agent tokens and cost.
11. Repeat 1–10 after every Claude Code version change — new tools
    appear over time, which is why `--tools` (allow-list) is mandatory,
    and `--resume` / `CLAUDE_CODE_SHELL` behavior is version-dependent.

No controlled scan until 1–5 pass, and only against a deliberately
vulnerable app the user owns, in a sandbox, with written scope.
