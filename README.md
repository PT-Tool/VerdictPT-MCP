<p align="center">
  <img src="assets/banner.svg" width="100%" alt="Verdict: you approve every action; your AI console drives the Verdict MCP server, which runs 25+ security tools through seven gated stages from recon to report; the report separates findings proven with a PoC from unvalidated candidates.">
</p>

<p align="center">
  <a href="unified-mcp/server.py"><img src="https://img.shields.io/badge/MCP-22_tools-22D3EE?style=for-the-badge&labelColor=0B1830" alt="MCP: 22 tools"></a>
  <a href="#how-it-works"><img src="https://img.shields.io/badge/human_gate-enforced_in_code-4ADE80?style=for-the-badge&labelColor=0B1830" alt="Human gate enforced in code"></a>
  <a href="#why-verdict"><img src="https://img.shields.io/badge/API_keys-0-4ADE80?style=for-the-badge&labelColor=0B1830" alt="API keys: 0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-A78BFA?style=for-the-badge&labelColor=0B1830" alt="MIT license"></a>
  <br>
  <img src="https://img.shields.io/badge/python-3.11+-22D3EE?style=for-the-badge&labelColor=0B1830&logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/node-18+-22D3EE?style=for-the-badge&labelColor=0B1830&logo=nodedotjs&logoColor=white" alt="Node 18+">
  <a href="#build-on-verdict"><img src="https://img.shields.io/badge/PRs-welcome-FBBF24?style=for-the-badge&labelColor=0B1830" alt="PRs welcome"></a>
  <a href="https://github.com/PT-Tool/VerdictPT-MCP/stargazers"><img src="https://img.shields.io/github/stars/PT-Tool/VerdictPT-MCP?style=for-the-badge&labelColor=0B1830&color=22D3EE" alt="GitHub stars"></a>
  <a href="https://buymeacoffee.com/potato20"><img src="https://img.shields.io/badge/buy_me_a_coffee-support-FFDD00?style=for-the-badge&labelColor=0B1830&logo=buymeacoffee&logoColor=FFDD00" alt="Buy me a coffee"></a>
</p>

<h3 align="center">Human-gated AI pentesting over MCP.</h3>

<p align="center">
  Your AI console runs the pentest across 25+ security tools.<br>
  <b>You approve every move.</b> The report shows what was <b>proven</b>, and labels what wasn't.
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#how-it-works"><b>How it works</b></a> ·
  <a href="#the-seven-stages"><b>Stages</b></a> ·
  <a href="#the-arsenal"><b>Arsenal</b></a> ·
  <a href="#build-on-verdict"><b>Add your tool</b></a> ·
  <a href="#safety--legal"><b>Safety</b></a>
</p>

> [!TIP]
> **Verdict is open for upgrades.** Every tool you plug in inherits the approval gate, the scope check and the evidence trail automatically. Bring your scanner, your probe or your stage, and help build the strongest human-gated pentest toolkit, in the open. **[Add your tool →](#build-on-verdict)**

<br>

## See it in action

<p align="center">
  <img src="assets/terminal-demo.svg" width="100%" alt="Illustrative Verdict session: the console proposes adding staging.example.com to scope and the human approves with y; each stage is proposed and approved; stages A to G run, D is marked N/A with a reason; 6 findings are proven with a PoC and 17 stay labeled unvalidated.">
</p>

## Why Verdict

AI pentest tooling usually falls into one of two traps: autonomous agents you can't really control, or a pile of scanners you glue together by hand. Verdict is the middle path.

<table>
<tr>
<td width="50%" valign="top">

### 🛡️ You stay in command
Every scan, every write, every stage is **proposed first**, with the exact target, tool and command. `y` runs it. Anything else doesn't. The gate is enforced **in the server code**, not just in a prompt.

</td>
<td width="50%" valign="top">

### 🧠 One brain, zero API keys
Your console (**Claude Code**, **OpenCode** or **Command Code**) does all the reasoning. The tools run deterministic CLI modes. Nothing gets its own model, its own key or a local LLM to babysit.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🔬 Proof, not claims
A finding is **validated** only when a reproducible PoC is recorded by the backend. Unvalidated candidates are never deleted and never dressed up. They get their own clearly labeled section.

</td>
<td width="50%" valign="top">

### 🎯 Scope you can audit
`scope.txt` is the authorization record: off-scope targets are **refused**. Every proposal and approval is logged. Credentials stored for an old target are quarantined, never sent to a new one.

</td>
</tr>
</table>

## How it works

Every tool that touches a target follows the same two-call contract. The first call can only **propose**. Only a second call carrying `approved=true`, made after you have read the proposal, can **run**.

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant C as AI console
    participant M as Verdict MCP
    participant T as Security tool
    C->>M: deepeye_scan(target, approved=false)
    M->>M: scope gate (off-scope? refused)
    M-->>C: proposal: stage · tool · target · exact command
    Note over M: logged to approvals.log, nothing has run
    C->>You: shows you the proposal
    You->>C: y
    C->>M: deepeye_scan(target, approved=true)
    M->>M: scope gate · stage-order gate · one-run lock
    M->>T: runs the approved command
    T-->>M: raw output
    M->>M: backend writes findings.json (the console never does)
    M-->>C: candidates, UNVALIDATED until Stage E
```

1. **Name a target** in chat. Verdict proposes adding it to `scope.txt`, and writes it only after you approve.
2. **Approve each stage** as the console proposes it. Stages run in order; out-of-order calls are refused by the server.
3. **Findings go through an envelope.** The console prints them; the backend validator checks evidence, PoCs and duplicates, then writes `findings.json`.
4. **Read the report.** §3 holds validated findings with 1-click reproducible PoCs. §4 holds candidates, labeled **UNVALIDATED, NOT CONFIRMED**.

## The seven stages

| | Stage | What happens | Powered by |
|:-:|---|---|---|
| **A** | Recon | Attack-surface mapping: hosts, ports, services | RedAmon |
| **B** | Discovery | Vulnerability candidates, unvalidated by design | Deep Eye |
| **C** | Sweep | Broad sweep with nuclei, gobuster, ffuf, dalfox, sqlmap | PentAGI · HexStrike |
| **D** | White-box | Source review (needs source and a staging URL) | Shannon |
| **E** | Validation | A deterministic PoC for every candidate | Strix · console |
| **F** | Triage | Dedupe, ranking, thin-entry flags | RedAmon · console |
| **G** | Report & fix | HTML report and a fix-PR draft for human review | console |

Stages run **A → G** and are never skipped silently: a stage can only be marked N/A with a recorded reason. **GVM** (Greenbone/OpenVAS, 195k+ checks) runs as a separate solo step, with everything else stopped.

## The arsenal

**7 core tools and 19 CLI tools behind one MCP.** All of them share the same approval gate, scope check and evidence trail, and none needs its own key, model or login.

<details>
<summary><b>Core tools</b>: RedAmon · Deep Eye · PentAGI · Shannon · Strix · HexStrike AI · GVM</summary>

<br>

| Tool | Role | Stage |
|---|---|:-:|
| **RedAmon** | Recon, attack-surface mapping, triage and fix-PR (API/CLI) | A · F · G |
| **Deep Eye** | Vulnerability discovery, unvalidated candidates | B |
| **PentAGI** | Generalist sweep, console-driven (no model of its own) | C |
| **Shannon** | White-box source review, console-driven | D |
| **Strix** | PoC validation, console-driven | E |
| **HexStrike AI** | MCP tool server wrapping the CLI arsenal | C · E |
| **GVM** (Greenbone/OpenVAS) | Network and service checks, run as a solo step | solo |

</details>

<details>
<summary><b>CLI arsenal</b>: 19 tools through <code>hexstrike_tool</code>, from nmap and nuclei to sqlmap and testssl.sh</summary>

<br>

| Group | Tools |
|---|---|
| Port & service discovery | `nmap` · `masscan` · `rustscan` |
| Vulnerability scanning | `nuclei` (14k+ templates) · `nikto` |
| Injection & XSS | `sqlmap` · `dalfox` |
| Content & parameter discovery | `gobuster` · `ffuf` · `katana` · `arjun` |
| Enumeration | `subfinder` · `amass` · `httpx` · `whatweb` |
| WAF & CMS | `wafw00f` · `wpscan` |
| TLS | `testssl.sh` · `openssl` |

Chrome headless is available for browser-based PoC work.

</details>

<details>
<summary><b>The 22 MCP tools</b></summary>

<br>

| Group | Tools |
|---|---|
| Scope | `add_scope_target` · `remove_scope_target` |
| Recon | `redamon_recon` · `redamon_recon_status` |
| Scanning | `deepeye_scan` · `pentagi_sweep` · `shannon_whitebox` · `hexstrike_tool` |
| Validation | `strix_validate` · `deterministic_probe` · `import_validated_findings` |
| Triage & reporting | `triage_findings` · `draft_fixpr` · `redamon_triage` · `redamon_fixpr` · `generate_report` |
| State & safety | `verdict_status` · `get_findings` · `mark_stage_done` · `mark_stage_na` |
| Disk guard | `disk_status` · `prune_build_cache` |

The server registers **67 MCP tools** in total. The 22 above are the stage tools; the rest cover planning, findings, reporting, runs and maintenance.

Three headless runners drive the same flow with a strict tool allowlist: [`claude-run.mjs`](claude-run.mjs) (Claude Code), [`verdict-run.mjs`](verdict-run.mjs) (OpenCode) and [`commandcode-run.mjs`](commandcode-run.mjs) (Command Code).

</details>

## Quick start

**1 · Get the MCP server.** Its only dependency is the `mcp` package.

```bash
git clone https://github.com/PT-Tool/VerdictPT-MCP.git
cd VerdictPT-MCP
python3 -m venv .venv && source .venv/bin/activate
pip install "mcp<2"
```

**2 · Connect your console.**

- **Claude Code:** copy [`.mcp.json.example`](.mcp.json.example) to `.mcp.json` and set your paths. `claude mcp list` should then show `verdict`.
- **OpenCode:** run `bash install/setup.sh --install`. It writes `opencode.json` for your machine from [`install/templates/opencode.json.in`](install/templates/opencode.json.in).
- **Command Code:** log in once with `cmd login`, then run headless with [`commandcode-run.mjs`](commandcode-run.mjs). It uses the same gates.

**3 · Run a pentest.** In your console, name a target you're authorized to test, then approve each proposal as it arrives. Or run it headless, with the same gates:

```bash
node claude-run.mjs --target https://staging.example.com "run stages A-G"
node claude-run.mjs --target https://staging.example.com --dry-run "show the proposal only"
```

> [!NOTE]
> Installing the full arsenal (RedAmon, Deep Eye, PentAGI, GVM and the rest) on your own box is covered in [`stages/`](stages/) and [`AGENTS.md`](AGENTS.md). Run [`verify_setup.sh`](verify_setup.sh) afterwards: it proves every integration is active without touching a target.

<details>
<summary><b>Run the test suites</b> (isolated copy, never touches a live pipeline)</summary>

<br>

```bash
rm -rf /tmp/test-verdict-impl && cp -r . /tmp/test-verdict-impl
export MCP_TEST_PYTHON=$PWD/.venv/bin/python
.venv/bin/python unified-mcp/tests/test_mcp_impl.py      # 40 checks
.venv/bin/python unified-mcp/tests/test_handshake.py     # 28 checks
.venv/bin/python unified-mcp/tests/test_staleness.py     # 12 checks
.venv/bin/python unified-mcp/tests/test_envelope_cli.py  # 18 checks
```

</details>

## Build on Verdict

**Verdict is designed to grow.** The hard parts (the human gate, the scope gate, stage ordering, the evidence rules, the report) already exist. A new tool only has to describe what it runs. Everything else comes with it.

| | You bring | Where it plugs in |
|:-:|---|---|
| 🔧 | **A CLI scanner** | Add it to the `hexstrike_tool` allowlist in [`server.py`](unified-mcp/server.py), the installer and `verify_setup.sh` |
| 🧩 | **A new MCP tool or stage** | One `@mcp.tool()` function using the gate pattern below |
| 🔬 | **A PoC probe** | `deterministic_probe`, the console's validation toolbox |
| 📄 | **Report or export** | The generator in [`report/`](report/) |
| 💻 | **Another console** | Any MCP client: wire it, then extend the handshake test |

<details>
<summary><b>The gate pattern</b>: the skeleton every target-touching tool follows</summary>

<br>

```python
@mcp.tool()
def mytool_scan(target: str, approved: bool = False) -> dict:
    """Stage C -- what it does, in one line. Output is UNVALIDATED."""
    _record_client()
    stage, tool = "C", "mytool_scan"
    cmd = f"mytool --target {target} --json"

    ok, why = target_in_scope(target)                     # 1. scope gate
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if not approved:                                      # 2. human gate: propose, run nothing
        return proposal(stage, tool, target, cmd, "What runs and what it produces.")
    gate = _check_stage_gate(stage, tool, target, cmd)    # 3. stages stay in order
    if gate is not None:
        return gate
    ok_lock, msg = acquire_lock(stage, tool)              # 4. one tool stack at a time
    if not ok_lock:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": msg}
    try:
        log_approval(stage, tool, target, cmd, "APPROVED", "human approved")
        res = run_cmd(cmd, timeout=1800)
        append_run(stage, tool, target, cmd,
                   "ok" if res["ok"] else "failed", "one-line summary")
        return {"status": "ok" if res["ok"] else "failed", "stage": stage,
                "tool": tool, "output_tail": res["output"][-2000:],
                "warning": "All findings are UNVALIDATED until Stage E."}
    finally:
        release_lock()
```

Then register it so the runners and tests know about it:

- [ ] Add the name to `PIPELINE_TOOLS` in [`claude-run.mjs`](claude-run.mjs) and to the `tools` map in [`install/templates/opencode.json.in`](install/templates/opencode.json.in)
- [ ] Update the tool count in `unified-mcp/tests/test_handshake.py` and `test_mcp_impl.py`, and add a test for the new tool
- [ ] Add install and verify steps (`install_scanners.sh`, `verify_setup.sh`) and a runbook line in [`stages/`](stages/)
- [ ] Any new port goes in [`ports.json`](ports.json)

</details>

**Ideas we'd love help with:**

- 🔬 More deterministic probes: SSRF, IDOR, JWT misconfiguration, open redirect
- 🔧 New arsenal tools, such as directory brute-forcers, DNS toolkits or secret scanners
- 📄 Report exports (SARIF, JSON, Markdown) for CI pipelines and ticketing
- 📦 A one-command install, and CI that runs the test suites on every PR
- 💻 Support for more MCP consoles

Every contribution keeps three things intact: **the human gate, the scope gate and the evidence rules.** Read [**CONTRIBUTING.md**](CONTRIBUTING.md), then fork, branch, test and open a PR. For anything big, open an issue first so we can shape it together.

## Under the hood

<details>
<summary><b>Design decisions that matter</b></summary>

<br>

- **Human gate, in code.** Every executing tool returns a proposal when `approved` is false. The headless runners ask once more before the console is even spawned.
- **The console is the only brain.** No Ollama, no per-tool model, no dummy keys. Tools that can't run their own AI say so honestly (`unavailable_no_model`) and the console does that work with deterministic tools.
- **Envelope pattern.** The console prints findings and the backend validator writes them. Malformed entries, missing evidence and flat PoCs are rejected, never written.
- **Credential staleness protection.** Target credentials are served only for the current scope target. On a scope change they are quarantined to the old target.
- **CLI-only, set up once.** Every integration is activated at install and verified by `verify_setup.sh`. Nothing is wired up lazily when a target arrives.
- **One port per tool.** [`ports.json`](ports.json) is the single source of truth: no sharing, no clashes.
- **Disk guard.** A cron job and two MCP tools watch disk usage, and at 95% prune only the Docker build cache, never images, containers or volumes.

</details>

<details>
<summary><b>Verified, not vibes</b>: the test results</summary>

<br>

| Check | Result |
|---|---|
| MCP implementation tests | **40 / 40** |
| Console handshake (Claude Code, OpenCode, Command Code, Antigravity) | **28 / 28** |
| Credential staleness | **12 / 12** |
| Envelope validation | **18 / 18** |
| Full A → G dry run, both runners | exit 0 in scope, **refused (exit 2)** out of scope |
| `verify_setup.sh` | **0 FAIL, 0 GAP** across 79 checks |
| Codebase sweep for keys and model wiring | zero real keys, zero Ollama wiring |

Known limits, stated plainly: OpenCode headless runs depend on its free-tier quota (Claude Code is unaffected), and no live GVM scan is part of the test record yet. Details are in [`docs/`](docs/).

</details>

<details>
<summary><b>Repository layout</b></summary>

<br>

```
VerdictPT-MCP/
├── unified-mcp/          # the MCP server (server.py, 22 tools) + test suites
├── stages/               # per-stage runbooks (A–G + GVM solo)
├── report/               # HTML report generator + safety net
├── docs/                 # verification records
├── assets/               # graphics
├── claude-run.mjs        # headless runner, Claude Code
├── verdict-run.mjs       # headless runner, OpenCode
├── verify_setup.sh       # setup verification, no target needed
├── ports.json            # one distinct port per tool
├── opencode.json         # OpenCode config + MCP entry
├── .mcp.json.example     # Claude Code MCP wiring (copy, then set paths)
└── AGENTS.md             # console instructions: the approval rules
```

</details>

## Why this exists — and what to expect if you try it

Most red-team tooling either ties you to a specific LLM API (and its billing), or runs a fixed scan sequence with no reasoning layer at all. Verdict is built around a different idea: **the console you are already logged into becomes the pentester, and you stay the approver.** No separate AI key to provision. No vendor-decided attack phases. The human and the console figure out the target together, one approved step at a time, using whichever open-source scanners make sense for that surface.

That means you can swap consoles mid-engagement, run it free on OpenCode Zen's no-key model, or plug in Claude Code on a paid account for deeper reasoning — the pipeline doesn't care. The exploit chains, the triage logic, and the PoC validation all come from the connected console's own intelligence, not from a hard-coded playbook.

### Honest state of the project

This was built and tested by one person on a home lab. There are real bugs, half-wired integrations, and gaps documented throughout the codebase. Some things that should be automated still return a `manual` instruction. The install is not a one-liner. If you clone and run `verify_setup.sh` you will likely see a few GAP warnings that reflect your machine's state.

That said — it works. Here are the actual numbers from three lab runs, all on intentionally vulnerable apps (DVWA, crAPI, WebGoat) with no prior knowledge:

| Lab | Candidates surfaced | Validated | Crits + Highs | API spend |
|-----|-------------------|-----------|--------------|-----------|
| DVWA | 10 | **8 (80%)** | 7 | $0 |
| crAPI | 14 | **4 (29%)** | 2 | $0 |
| WebGoat | 20 | **6 (30%)** | 4 | $0 |
| **Total** | **44** | **18 (55%)** | **13** | **$0** |

**What those numbers mean:**
- **"Validated"** = a reproducible PoC was recorded with commands and output — not just a scanner alert. The pipeline only counts what it can prove.
- **"Candidates surfaced"** includes everything the scanners flagged before validation. The 59% that didn't validate were false positives, inconclusive on the first attempt, or waiting for manual review.
- **"$0 API spend"** is not a rounding — the console model is the brain and it runs on your existing login. The scanners are open source.
- These were purpose-built vulnerable apps, not real targets. Performance on hardened production systems will be lower.

The 80% validation rate on DVWA is the pipeline at its best — a classic PHP app with well-known vuln classes. The 29–30% on crAPI and WebGoat reflects harder targets (REST APIs, JWT flows, business-logic issues) where scanner coverage is thinner and PoC proof is harder to automate.

### What makes it different

```
Most tools:   scanner → alert list → your problem
This tool:    scanner → AI-chained candidates → human-approved PoC →
              proven finding → draft fix → HTML report with evidence
```

The human gate is not UI friction. It is the design. Every scope change, every scan, every fix-PR requires a typed yes. That means you stay in control of what runs and against what — no tool calls home, no autonomous pivoting, no scope creep without your explicit approval.

## Safety & legal

> [!CAUTION]
> **Only test systems you own or have written permission to test.** Verdict orchestrates real scanners and real proof-of-concept exploits against live targets. Unauthorized testing is illegal in most jurisdictions and can cause real harm. `scope.txt` exists for exactly this reason: nothing runs against a target that isn't in it.

Found a security issue in Verdict itself? Report it privately through [**Security → Report a vulnerability**](https://github.com/PT-Tool/VerdictPT-MCP/security/advisories/new), as described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

[MIT](LICENSE): use it, fork it, build on it.

<p align="center">
  <br>
  <b>If Verdict saves you time on an engagement, a ⭐ helps other testers find it.</b>
  <br>
  <sub>Want to fuel more of it? <a href="https://buymeacoffee.com/potato20"><b>Buy me a coffee ☕</b></a></sub>
</p>
