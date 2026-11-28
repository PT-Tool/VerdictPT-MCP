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
> Then recon from the web UI. No GVM in this step.

## Exact commands
```bash
# Start (after approval)
cd ~/tools/redamon && ./redamon.sh up
# Web UI via SSH tunnel from your own machine:
#   ssh -L 3000:localhost:3000 <user>@<your-box-ip>
#   open http://127.0.0.1:3000
# Run recon for the approved target/scope, export findings (JSON).
# Import the export into ~/tools/verdict/findings.json (poc_status=unvalidated).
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
