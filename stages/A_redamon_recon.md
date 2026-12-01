# Stage A — Recon: RedAmon

**Tool:** RedAmon · **Status: LIVE** — RedAmon 7.10.1 installed,
marker `~/tools/verdict/redamon-ready.txt` present (verified
2026-11-27; recon runs work via the MCP `redamon_recon` tool).

## Inputs
- Target: URL / domain / IP authorized by the trainer (the human using this console)
- Scope note: which subdomains / paths are in scope

## Approval prompt (human reads this first)
> Stage A, RedAmon recon, target `<target>`, scope `<scope>`.
> Command: `cd ~/tools/redamon && ./redamon.sh up`
> Then the API run: RedAmon login, project create with the discovery profile,
> full_recon, poll, import triage findings as unvalidated candidates.
> No GVM in this step. No web UI.

## Exact commands
```bash
# Start (after approval)
cd ~/tools/redamon && ./redamon.sh up
# Recon is started by redamon_recon with approved=true (API only, no web UI).
# Its triage findings are imported as unvalidated candidates by the tool.
```

## Stop before next stage
```bash
cd ~/tools/redamon && ./redamon.sh down
```

## Why RedAmon
Strongest deterministic recon in the set: 40+ tools, parallel fan-out/fan-in,
Nuclei 12k templates, results merged into a Neo4j attack-surface graph that
later stages consume. HexStrike exposes similar tools but with no graph,
no dedupe, no state — it is only the MCP fallback for individual calls.

## Envelope + no per-tool model (applies to every stage)
- After this stage, PRINT findings in the <<findings-json>> envelope
  (see AGENTS.md). Never write findings.json yourself.
- NO per-tool model (decided 2026-11-27): the console is the only
  brain. No tool points at Ollama or any model; there is no shared
  model endpoint and no setup.env. Strix / Shannon / PentAGI return
  `unavailable_no_model` -- the console validates candidates with
  deterministic tools and records proof via import_validated_findings.

## Discovery subsystems (CRAWLER_PIPELINE_TOOLS.md, added 2026-11-30)
Stage A creates the RedAmon project for the run with
`discovery_spec.REDAMON_DISCOVERY_FLAGS` (unified-mcp/discovery_spec.py),
so RedAmon's own modules cover the spec's subsystems A-E:
- A (client runtime, scripts): katanaEnabled, katanaJsCrawl, jsReconEnabled,
  jsReconSourceMaps (SourceMap), jsluiceEnabled (JSFinder equivalent)
- B (passive archives, no target traffic): gauEnabled (OTX, Wayback, CommonCrawl)
- C (crawling, content): hakrawlerEnabled, ffufEnabled
- D (structured API): openapiEnabled, openapiAutoDiscover, kiterunnerEnabled,
  graphqlSecurityEnabled, graphqlCopEnabled
- E (parameters): arjunEnabled
- DELIBERATELY OFF: vhostSniEnabled. VHost sends Host-header variations to
  the target IP; on a shared IP (CDN, quick tunnel) that reaches other tenants.
  Enable it only with an explicit human decision for a dedicated IP.
RedAmon's default scanModules (including resource_enum) stay on; the flags
above gate the modules inside it. The flags are written at project creation,
so they apply to the next recon run after the human approves it.
Known gaps (see discovery_spec.COVERAGE): Arjun output is not yet ingested
into the Verdict parameter index; feroxbuster, x8, Playwright, waybackurls,
graphw00f and InQL are not installed (alternates listed in COVERAGE).

## Lightweight changes (2026-11-30, PLAN_LIGHTWEIGHT_2026-11-30.md)
- Graph mode (default): the RedAmon stack is stopped automatically after Stage A
  ends (completed, failed or stalled). It is not stopped while the recon may still
  be running (already_running, poll_timeout). Switch off with
  VERDICT_REDAMON_AUTOSTOP=0.
- Lean mode (option, D1): discovery_spec.lean_recon_plan lists the steps: subfinder,
  httpx, katana, gau, ffuf, arjun, graphql-cop. Each is one hexstrike_tool call with
  its own approval. katana and gau output goes into the surface catalog. Not in the
  lean path yet: kiterunner, hakrawler, jsluice (reasons in discovery_spec.LEAN_KNOWN_GAPS).
- RAM guard: a run is refused when MemAvailable is below VERDICT_MIN_FREE_RAM_GB
  (default 2.0 GiB), like the disk guard.
- Liveness probe: requests run in a pool of 8, each in its own slot, so the 10 rps
  cap still holds.
- Approval log: STARTED and FINISHED lines are written for every approved call.
- Nuclei results record a template fingerprint (count and hash of the template tree).
