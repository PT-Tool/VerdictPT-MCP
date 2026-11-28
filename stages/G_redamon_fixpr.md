# Stage G — Reporting / fix-PR: RedAmon CodeFix

**Tool:** RedAmon CodeFix · **Status: CONSOLE-DRIVEN** — the
primary path is the MCP `draft_fixpr` tool (the console reasons about
the fix; the backend writes a reviewable PR draft to
runs/fixpr-<vuln_id>.md; the human opens the actual PR). The RedAmon
CodeFix path (`redamon_fixpr`) is the manual alternative (CodeFix
wiring is not built).

## Inputs
- Ranked, validated findings from Stage F
- Target repo (for the fix-PR)

## Approval prompt (human reads this first)
> Stage G, console-driven fix-PR draft, repo `<repo>`, finding `<finding>`.
> Command: MCP `draft_fixpr` (proposal + human approval).
> The draft is written to runs/fixpr-<vuln_id>.md for human review;
> NO PR is opened by the tool. The human opens the actual PR.
> Alternative (manual): RedAmon CodeFix via the API — see
> `redamon_fixpr`.
> This is destructive: opening a real PR needs human review first.

## Exact commands
```bash
# Primary (console-driven): MCP draft_fixpr, approved=true.
# It assembles a reviewable PR draft (title, body, evidence, PoC,
# proposed fix) and writes it to runs/fixpr-<vuln_id>.md. It never
# opens a PR and never touches a repo.
# Alternative (manual): cd ~/tools/redamon && ./redamon.sh up
# CodeFix via the RedAmon API (webapp CodeFix endpoints, admin session,
# .redamon-admin.env 0600). No web UI is used.
# Reporting backup: Deep Eye re-renders the compliance report
# (HTML/PDF/JSON/SARIF/JUnit/CSV/XLSX + PCI-DSS/SOC 2/ISO 27001).
```

## Stop after the run
```bash
cd ~/tools/redamon && ./redamon.sh down
```

## Notes
- RedAmon is the ONLY tool in the set that opens a fix-PR in its
  open-source edition. Strix autofix is Cloud-only; Shannon fix-PR is
  Pro/Enterprise-only. There is NO open-source backup for the fix-PR
  itself — if CodeFix fails, the pipeline degrades to report-only
  and fixes become manual.

## Envelope + no per-tool model (applies to every stage)
- After this stage, PRINT findings in the <<findings-json>> envelope
  (see AGENTS.md). Never write findings.json yourself.
- NO per-tool model (decided 2026-11-27): the console is the only
  brain. No tool points at Ollama or any model; there is no shared
  model endpoint and no setup.env. Strix / Shannon / PentAGI return
  `unavailable_no_model` -- the console validates candidates with
  deterministic tools and records proof via import_validated_findings.
