# Stage D — White-box: UNAVAILABLE (no model) — console reads code directly

**Tool:** Shannon · **Status: UNAVAILABLE_NO_MODEL until runtime wiring (headless-Claude executor installed 2026-12-01; the 2026-11-27 no-model decision is amended for Shannon)**

Shannon needs model credentials and none are configured. Per the
trainer's decision there is NO per-tool model / Ollama wiring:
`npx @keygraph/shannon start` with no `--models-config` and no
`SHANNON_AI_*` env exits 1 with "No credentials configured"
(verified 2026-11-27). The MCP tool `shannon_whitebox` returns
`unavailable_no_model` — it does NOT start a scan. Never fake an
"ok" for this stage.

## Inputs
- Target URL (staging app) authorized by the trainer (the human using this console)
- Source repo: URL or local path (REQUIRED — no source, skip this stage)

## Approval prompt (human reads this first)
> Stage D, Shannon white-box, target `<url>`, repo `<repo>`.
> UNAVAILABLE: Shannon needs model credentials and none are configured.
> The console does the white-box review itself instead (below).

## Console-driven alternative (what replaces the scan)
```bash
# The console reads the source directly (it is the brain) and traces
# data flows for the 5 Shannon classes: broken auth, broken authz,
# injection, XSS, SSRF.
# Prove each candidate with a deterministic PoC via deterministic_probe
# (scoped HTTP requests -- the headless curl replacement) and
# hexstrike_tool (sqlmap, dalfox, gobuster, ffuf; Chrome headless is
# interactive-console-only) against the staging URL.
# Record candidates as UNVALIDATED, then validate proven ones with
# the import_validated_findings MCP tool (approved=true).
# Do NOT send console-proven findings back to Strix for re-validation.
```

## Limits
- The console-driven review covers the same 5 vuln classes Shannon
  did. If no source is provided, SKIP this stage — do not substitute
  a black-box tool.
- Do NOT send console-proven findings back to Strix (Stage E)
  for re-validation.

## Keys needed
- NONE. No model credentials are configured for Shannon, by decision.
  Do not run `npx @keygraph/shannon setup` to add a key without the
  trainer saying so.

## Envelope + no per-tool model (applies to every stage)
- After this stage, PRINT findings in the <<findings-json>> envelope
  (see AGENTS.md). Never write findings.json yourself.
- NO per-tool model (decided 2026-11-27): the console is the only
  brain. No tool points at Ollama or any model; there is no shared
  model endpoint and no setup.env. Strix / Shannon / PentAGI return
  `unavailable_no_model` -- the console validates candidates with
  deterministic tools and records proof via import_validated_findings.
