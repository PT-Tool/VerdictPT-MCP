![Verdict banner](assets/banner.png)

# Verdict

> **The AI console is the pentester. You are the approver. Nothing runs without your yes.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](unified-mcp/server.py)
[![Node 18+](https://img.shields.io/badge/Node-18%2B-brightgreen.svg)](claude-run.mjs)
[![MCP](https://img.shields.io/badge/MCP-22%20tools-purple.svg)](unified-mcp/server.py)
[![Verified](https://img.shields.io/badge/Verified-production%20ready-success.svg)](docs/VERIFICATION-20261128.md)

A human-in-the-loop AI pentesting pipeline. One AI console drives six security
tools through seven stages — recon to report — and **every action is proposed
to a human first, then runs only on their explicit approval**.

No autonomous agent running wild on a target. No per-tool API keys. No local
model to babysit. The console you already trust is the only brain.

---

## No API keys. No LLM setup. Just connect.

This is the part other AI pentest tools don't have. **Verdict never asks for an API key — not one, for any tool.**

- **Connect the MCP, that's the setup.** Verdict auto-detects your console and its AI session the moment it connects — Claude Code, OpenCode, or Command Code. Nothing to configure per tool, no key to paste, no endpoint to point at.
- **Your console is the only brain.** It does all the reasoning and triage for all six tools. The tools run deterministic CLI scanning and PoC work, and the console does the LLM work their AI features would have done. They never get their own model, key, or local endpoint.
- **No Ollama, no local model.** Ollama was removed entirely. There is no local LLM to install, run, or babysit, and no shared local endpoint for tools to point at.
- **Proven, not promised.** The handshake test connects 9 different consoles (Claude Code, OpenCode, Command Code, Antigravity, unknown/empty) and all 22 tools are offered to each, with zero keys configured (28/28). A deep sweep of the codebase found zero real API keys and zero Ollama wiring, Deep Eye's own AI off, PentAGI's keys empty. A live Claude Code session called the MCP and got a real answer with no API key — its own login was the brain.

Other AI pentest tools make you set up an LLM for each tool, or run a local model server, or paste keys into every integration. Verdict is the one where you connect the MCP and start testing.

## Why this exists

Most AI pentest tooling falls into two traps: fully autonomous agents you can't
really control, or a pile of scanners you have to glue together by hand.

`verdict-mcp` is the middle path that actually works in practice:

- **You stay in command.** Before any stage, the console shows you the exact
  target, scope, tool, and command — and waits. `y` runs it. Anything else
  doesn't. The approval gate is enforced in code, not just in the prompt.
- **One brain, six tools.** Your console (Claude Code, OpenCode, or Command
  Code) does all the reasoning and triage. The tools do deterministic CLI
  scanning and proof-of-concept work. They never get their own model or key.
- **Proof, not claims.** A finding is *unvalidated* until the console proves
  it with a reproducible PoC and the backend records the evidence. Validated
  findings go in the report. Unvalidated ones stay visible too — clearly
  labeled, never deleted, never presented as confirmed.
- **Zero key juggling.** The MCP auto-detects your console and session on
  connect. It never asks any tool for an API key, because there are none.

## How it works

```mermaid
flowchart LR
    H[Human approver] -->|sees proposal,\nsays yes| C[AI console\nClaude Code / OpenCode\nCommand Code]
    C -->|MCP · 22 tools| M[Unified MCP server\nstdio · 127.0.0.1:8899]
    M --> T[Deep Eye · Strix · Shannon\nPentAGI · HexStrike · RedAmon · GVM]
    T -->|envelope +\nbackend validation| F[findings.json\nvalidated + unvalidated]
    F --> R[HTML report\n§3 validated · §4 unvalidated]
```

1. **You name a target** in the console chat. The MCP proposes adding it —
   and removing the old one — and writes it to `scope.txt` only after you
   approve. `scope.txt` is the authorization record: stages refuse any target
   not in it.
2. **The console proposes each stage** with the exact command. You approve,
   it runs. One tool stack at a time, stages in order.
3. **Findings flow through the envelope.** The console prints findings, the
   backend validator checks them (evidence required, PoC required for
   validated entries, dedupe) and writes `findings.json`. The console never
   writes the report file itself.
4. **You get a report** in a fixed format: validated findings with
   1-click reproducible PoCs, and unvalidated candidates in their own
   section, labeled **UNVALIDATED — NOT CONFIRMED**.

## The pipeline

| Stage | What happens | Tool |
|-------|--------------|------|
| **A — Recon** | Target mapping, open ports, services | RedAmon |
| **B — Vuln discovery** | Vulnerability candidates (unvalidated) | Deep Eye |
| **C — Generalist sweep** | Broad sweep: nuclei, gobuster, ffuf, dalfox, sqlmap | PentAGI / HexStrike (console-driven) |
| **D — White-box** | Source-code review (needs source + staging URL) | Shannon (console-driven) |
| **E — Validation** | Deterministic PoC for every candidate | Strix stage (console-driven) |
| **F — Triage** | Dedupe, ranking, thin-entry flags | RedAmon / console-driven |
| **G — Report & fix** | HTML report + fix-PR draft for human review | console-driven |

Stages run **A → B → C → D → E → F → G**, never skipped silently. A stage is
marked N/A only with an explicit reason (e.g. D without source code). The
stage gate is enforced by the MCP server itself — out-of-order execution is
refused, not just discouraged.

GVM (Greenbone / OpenVAS, 195,312 checks) runs as a **separate solo step** —
its own stage, everything else stopped — as the network/service scan backup.

## The arsenal — every tool, one MCP

Six AI pentesting tools plus GVM, unified behind one MCP — and a full
CLI arsenal underneath, callable through a single MCP tool
(`hexstrike_tool`). No per-tool setup, no per-tool keys: the console
is the only brain, and every tool below runs through it.

### Core tools (one per stage)

| Tool | What it does | Stage |
|------|--------------|-------|
| **RedAmon** | Recon, attack-surface mapping, triage & fix-PR (API/CLI) | A, F, G |
| **Deep Eye** | Vulnerability discovery — unvalidated candidates | B |
| **PentAGI** | Generalist sweep (console-driven — no model of its own) | C |
| **Shannon** | White-box source review (console-driven) | D |
| **Strix** | PoC validation (console-driven) | E |
| **HexStrike AI** | MCP tool-server wrapping the CLI arsenal below | C, E |
| **GVM** (Greenbone / OpenVAS) | 195,312 NVT network/service checks — solo step | solo |

### CLI arsenal (via `hexstrike_tool` — 19 tools, zero extra setup)

| Group | Tools |
|-------|-------|
| Port & service discovery | `nmap`, `masscan`, `rustscan` |
| Vulnerability scanning | `nuclei` (14k+ templates), `nikto` |
| Injection & XSS | `sqlmap`, `dalfox` |
| Content & parameter discovery | `gobuster`, `ffuf`, `katana`, `arjun` |
| Enumeration | `subfinder`, `amass`, `httpx`, `whatweb` |
| WAF & CMS | `wafw00f`, `wpscan` |
| TLS | `testssl.sh`, `openssl` |

Chrome headless is there too, for browser-based PoC work, and a
TryHackMe VPN config lives on the box for lab targets. The console
reaches every tool on this list through the MCP — the same approval
gate, the same scope check, the same evidence trail. Nothing here
needs its own API key, model, or login.

## The 22 MCP tools

| Group | Tools |
|-------|-------|
| Scope | `add_scope_target`, `remove_scope_target` |
| Recon | `redamon_recon`, `redamon_recon_status` |
| Scanning | `deepeye_scan`, `pentagi_sweep`, `shannon_whitebox`, `hexstrike_tool` |
| Validation | `strix_validate`, `deterministic_probe`, `import_validated_findings` |
| Triage & reporting | `triage_findings`, `draft_fixpr`, `redamon_triage`, `redamon_fixpr`, `generate_report` |
| State & safety | `verdict_status`, `get_findings`, `mark_stage_done`, `mark_stage_na` |
| Disk guard | `disk_status`, `prune_build_cache` |

Two headless runners drive the same flow without an interactive session —
[`verdict-run.mjs`](verdict-run.mjs) (OpenCode) and
[`claude-run.mjs`](claude-run.mjs) (Claude Code) — with a strict tool
allowlist, the approval gate, and the envelope pattern built in.

## Design decisions that matter

- **Human gate, in code.** Every executing tool returns a proposal when
  `approved` is false and runs only on `approved=true` after a human read it.
  The runners ask once more before the console is even spawned.
- **Console is the only brain.** No Ollama, no per-tool model, no dummy keys.
  Tools that can't run their own AI return honest `unavailable_no_model` and
  the console does that stage itself with deterministic tools.
- **Envelope pattern.** Findings are printed by the console and written by
  the backend validator. Malformed entries, missing evidence, and flat PoCs
  are rejected — never written.
- **Credential staleness protection.** Target credentials are served only for
  the current scope target. On a scope change they're quarantined to the old
  target; stale creds are refused, never sent to the wrong system.
- **CLI-only, setup-once.** Every integration is fully activated at install
  (logins, ports, wiring) and verified by `verify_setup.sh` without touching
  a target. Nothing is set up lazily when a target arrives.
- **One port per tool.** All ports live in [`ports.json`](ports.json), the
  single source of truth — no sharing, no clashes.
- **Disk guard.** The GVM feed sync once ate the disk to 95%. Now a cron and
  two MCP tools watch it and auto-prune only Docker build cache at 95% —
  never images, containers, or volumes.

## Verified, not vibes

This pipeline earned its production-ready verdict the hard way — a deep sweep
plus a full dry run, on 2026-11-28. Full record:
[`docs/VERIFICATION-20261128.md`](docs/VERIFICATION-20261128.md).

| Check | Result |
|-------|--------|
| Deep sweep (keys, Ollama, ports, credentials) | every hit dispositioned, zero real keys |
| MCP implementation tests | **40/40** |
| Console handshake (Claude Code, OpenCode, Command Code, Antigravity) | **28/28** |
| Credential staleness | **12/12** |
| Envelope validation | **18/18** |
| Live Claude Code session, end to end | exit 0, real session |
| Full A→G dry run, both runners (isolated harness) | exit 0 in scope, **refused exit 2** out of scope |
| `verify_setup.sh` | **0 FAIL, 0 GAP** (79 checks) |
| GVM feed | 195,312 NVTs loaded, SCAP intact |

The two honest caveats: OpenCode headless is currently blocked by its free-tier
quota (a console limitation, not a pipeline one — scan via Claude Code), and
the NVT count rests on one live measurement, corroborated by pins, volumes,
and SCAP. No live GVM scan has run yet — that happens at scan time, with
approval.

## Quick start

```bash
git clone https://github.com/PT-Tool/verdict-mcp.git
cd verdict-mcp

# MCP server: only dependency is the `mcp` package (plus the stdlib)
python3 -m venv .venv && source .venv/bin/activate
pip install "mcp<2"

# Run the test suites against an isolated copy — never touches a live pipeline
cp -r . /tmp/test-verdict-impl
MCP_TEST_PYTHON=$PWD/.venv/bin/python .venv/bin/python unified-mcp/tests/test_mcp_impl.py
```

**Wire a console:**

- **Claude Code** — copy `.mcp.json.example` to `.mcp.json`, adjust the paths,
  then `claude mcp list` should show `verdict`.
- **OpenCode** — [`opencode.json`](opencode.json) already has the `verdict`
  MCP entry; adjust the paths.

**Run a scan** (interactive, in your console):

1. Name your target in chat. The MCP proposes it; you approve; it lands in
   `scope.txt`.
2. Approve each stage as the console proposes it, A → G.
3. Read the report. Validated findings in §3, unvalidated candidates in §4.

Headless, same gates:

```bash
node claude-run.mjs --target <url> "run stages A-G"
node claude-run.mjs --target <url> --dry-run "show the proposal only"
```

Full setup — installing Deep Eye, RedAmon, PentAGI, GVM, and the rest on your
own box — is documented in [`stages/`](stages/) and
[`AGENTS.md`](AGENTS.md). `verify_setup.sh` proves every integration is active
without touching a target.

## Repository layout

```
verdict-mcp/
├── unified-mcp/          # the MCP server (server.py, 22 tools) + test suites
│   └── tests/            # impl / handshake / staleness / envelope suites
├── stages/               # per-stage runbooks (A–G + GVM solo)
├── report/               # HTML report generator + safety net
├── docs/                 # verification records + forensics audit
├── assets/               # graphics
├── verdict-run.mjs      # headless runner — OpenCode
├── claude-run.mjs        # headless runner — Claude Code
├── verify_setup.sh       # setup verification, no target needed
├── ports.json            # one distinct port per tool
├── opencode.json         # OpenCode project config + MCP entry
├── .mcp.json.example     # Claude Code MCP wiring (copy + adjust paths)
└── AGENTS.md             # console instructions: the approval rules
```

## Contributing

This project gets better when people who actually run pentests shape it. See
[**CONTRIBUTING.md**](CONTRIBUTING.md) — fork, branch, test, PR. Good first
contributions: new deterministic probes, report improvements, stage runbook
fixes, and test coverage. Please read
[**SECURITY.md**](SECURITY.md) before reporting a vulnerability, and the
[Code of Conduct](CODE_OF_CONDUCT.md) before your first interaction.

## Safety & legal

**Only test systems you own or have written permission to test.** This tool
orchestrates real scanners and real proof-of-concept exploits against live
targets. Unauthorized testing is illegal in most jurisdictions and can cause
real harm. `scope.txt` exists for exactly this reason — nothing runs against a
target that isn't in it.

If you find a security issue in this project itself, report it privately per
[SECURITY.md](SECURITY.md) — not via a public issue.

## License

[MIT](LICENSE) — use it, fork it, build on it. Attribution appreciated.
