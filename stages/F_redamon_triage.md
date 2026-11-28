# Stage F — CVE triage / dedupe: RedAmon CypherFix

**Tool:** RedAmon CypherFix · **Status: CONSOLE-DRIVEN** — the
primary path is the MCP `triage_findings` tool (the console triages
via get_findings + import and records verdicts on the entries). The
RedAmon CypherFix graph path (`redamon_triage`) is the manual
alternative (graph import of findings.json is not wired).

## Inputs
- `~/tools/verdict/findings.json` (validated findings from Stage E
  + validated Shannon findings from Stage D)

## Approval prompt (human reads this first)
> Stage F, console-driven triage, target `<target>`.
> Command: MCP `triage_findings` (proposal + human approval).
> Alternative (manual): RedAmon CypherFix via the API — see
> `redamon_triage`.

## Exact commands
```bash
# Primary (console-driven): MCP triage_findings, approved=true.
# It computes dedupe groups / ranking / thin entries over
# findings.json and records the console's verdicts on the entries
# (decisions: canonical / duplicate_of / keep / needs_validation +
# rationale). Nothing is deleted, ever.
# Alternative (manual): cd ~/tools/redamon && ./redamon.sh up
# CypherFix via the RedAmon API (webapp /api/cypherfix, admin session,
# .redamon-admin.env 0600). No web UI is used.
```

## Stop before next stage
```bash
cd ~/tools/redamon && ./redamon.sh down
```

## Notes
- CypherFix is the only cross-scanner dedupe in the set. Backup is
  Deep Eye dedupe + AI triage (weaker, no fix-grouping).
- RedAmon is a single point of failure for the RedAmon-native F/G
  paths only; the console-driven paths (`triage_findings` /
  `draft_fixpr`) need no stack at all.
- CVE enrichment needs NVD / Vulners API keys for full function
  (optional; add to RedAmon `.env` if available).

## Envelope + no per-tool model (applies to every stage)
- After this stage, PRINT findings in the <<findings-json>> envelope
  (see AGENTS.md). Never write findings.json yourself.
- NO per-tool model (decided 2026-11-27): the console is the only
  brain. No tool points at Ollama or any model; there is no shared
  model endpoint and no setup.env. Strix / Shannon / PentAGI return
  `unavailable_no_model` -- the console validates candidates with
  deterministic tools and records proof via import_validated_findings.
