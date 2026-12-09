# Stage E — PoC validation: UNAVAILABLE (no model) — console validates instead

**Tool:** Strix · **Status: UNAVAILABLE_NO_MODEL until runtime wiring (headless-Claude backend installed 2026-12-01; the 2026-11-27 no-model decision is amended for Strix)**

Strix is LLM-native and cannot run without a model. Per the
trainer's decision there is NO per-tool model / Ollama wiring:
Strix 1.7.1 with `STRIX_LLM` unset exits 1 with "MISSING REQUIRED
ENVIRONMENT VARIABLES — STRIX_LLM is not set" (verified 2026-11-27,
probe with env stripped — no scan ran). The sandbox image
`ghcr.io/usestrix/strix-sandbox:1.4.1` IS present, so the model —
not the image — is the blocker. The MCP tool `strix_validate`
returns `unavailable_no_model`. Never fake an "ok" for this stage.

Recorded second bug: the previous run command passed `-r <run-name>`,
but in Strix 1.7.1 `-r` is `--resume`, not a run-name flag — fresh
runs with `-r` fail at argparse before any model check.

## Amendment (2026-12-02): ARTEX as an additional stage-E engine

ARTEX is an additional stage-E engine alongside Strix and the console-driven
alternative below — not a replacement for either. The MCP tool
`artex_retest_finding` re-checks a console-flagged finding with
ARTEX's own retest agent (proposal first, human approval, then the
stage gate); `artex_deepen_finding` investigates one finding further
with follow-up intents. A retest verdict (reproduced / fixed /
inconclusive) is recorded as a revalidation attempt and NEVER flips a
finding to validated by itself — the only paths to validated stay
`validate_finding` and `import_validated_findings`. The sidecar is
Verdict's keyless-local build (see the stage-C amendment), and its
model is the console's own model via the local console-model endpoint
— no API key, no Ollama.

## Inputs
- Target: URL / domain / API spec authorized by the trainer (the human using this console)
- Candidate list: Stage B + C findings to validate (text)

## Approval prompt (human reads this first)
> Stage E, PoC validation, target `<target>`.
> UNAVAILABLE: Strix needs STRIX_LLM and none is set.
> The console validates candidates itself instead (below).

## Console-driven alternative (what replaces Strix validation)
```bash
# For each candidate, the console proves it with a deterministic PoC:
#   nuclei -t <template> -u <target>     (template hit = proof)
#   sqlmap --url <target> ...            (dumped data = proof)
#   dalfox url <target>                  (reflected XSS = proof)
#   deterministic_probe <target> <path>   (scoped HTTP request/response
#                                          -- the headless curl replacement;
#                                          headless runs have no raw curl)
#   google-chrome --headless --dump-dom  (browser reproduction --
#                                          interactive console only)
# Record the EXACT commands and observed output. Then call the
# import_validated_findings MCP tool (proposal first, approved=true)
# with {"title": <candidate>, "poc": {"commands": [...], "output": ...}}.
# Entries without PoC evidence are rejected, never marked validated.
```

## Notes
- PoC gate is enforced by import_validated_findings: no evidence, no
  validated status. A candidate the console cannot prove stays
  unvalidated in report Section 4.0 — never deleted, never presented
  as confirmed. One failed PoC is inconclusive, not false-positive
  (human-only FP marking).
- Do NOT re-validate console-proven findings with Strix.

## Keys needed
- NONE. No model is configured for Strix, by decision. Do not set
  STRIX_LLM (or any provider key) without the trainer saying so.

## Envelope + no per-tool model (applies to every stage)
- After this stage, PRINT findings in the <<findings-json>> envelope
  (see AGENTS.md). Never write findings.json yourself.
- NO per-tool model (decided 2026-11-27): the console is the only
  brain. No tool points at Ollama or any model; there is no shared
  model endpoint and no setup.env. Strix / Shannon / PentAGI return
  `unavailable_no_model` -- the console validates candidates with
  deterministic tools and records proof via import_validated_findings.
