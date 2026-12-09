# Stage C — Generalist sweep: UNAVAILABLE (no model) — console-driven instead

**Tool:** PentAGI · **Status: UNAVAILABLE_NO_MODEL until runtime wiring (headless-Claude backend installed 2026-12-01; the 2026-11-27 no-model decision is amended for PentAGI)**

PentAGI is LLM-native and cannot run without a model. Per the
trainer's decision there is NO per-tool model / Ollama wiring: every
provider in `~/tools/pentagi/.env` is empty, and `createFlow`
requires a configured `modelProvider`. The MCP tool `pentagi_sweep`
returns `unavailable_no_model` — it does NOT start the stack and
does NOT create a flow. Never fake an "ok" for this stage.

## Amendment (2026-12-02): ARTEX as an additional stage-C engine

ARTEX is an additional generalist sweep engine for this stage, alongside PentAGI
and the console-driven alternative below — not a replacement for
either. Verdict drives the ARTEX sidecar over REST on loopback only;
the sidecar is Verdict's keyless-local build (BaaRai/ARTEX at the
pinned commit, plus Verdict's patch set in tools/artex-fork/ — the
API-key field is removed entirely, so no profile can ever be blocked
for lack of a key). The MCP tool `artex_sweep` runs one ARTEX task for the target
(proposal first, human approval, then the stage gate); the sidecar's
target gate is on and scope comes from scope.txt. Its findings enter
findings.json as UNVALIDATED candidates (import with
`artex_import_findings`) and are validated in stage E like any other
candidate. The sidecar's model is the console's own model, served by
the local console-model endpoint (console-model-endpoint.mjs on
127.0.0.1:8790) — no API key, no Ollama, no separate model config;
the endpoint auto-detects whichever console is active (Claude Code,
Command Code, OpenCode).

## Inputs
- Target: ONE target authorized by the trainer (the human using this console) (single target only)
- Scope note: exact scope, in writing

## Approval prompt (human reads this first)
> Stage C, PentAGI supervised sweep, target `<target>`, scope `<scope>`.
> UNAVAILABLE: PentAGI needs an LLM provider and none is configured.
> The console does the generalist sweep itself instead (below).

## Console-driven alternative (what replaces the sweep)
```bash
# The console drives deterministic tools via the hexstrike_tool MCP
# tool (proposal + human approval per call) and deterministic_probe
# (scoped HTTP requests -- the headless curl replacement; headless
# runs have no raw curl/shell), one at a time:
#   nuclei -t <templates> -u <target>
#   sqlmap, dalfox, gobuster, ffuf, Chrome headless
#   (Chrome headless is interactive-console-only)
# Read the terminal evidence for each candidate. Record candidates as
# UNVALIDATED in findings.json via the <<findings-json>> envelope.
# Prove a candidate with a reproducible PoC, then record it with the
# import_validated_findings MCP tool (approved=true).
```

## Safety (why PentAGI was supervised only, and why it is off now)
PentAGI has no PoC gate and no in-code scope enforcement (SafetyCard
3.0/10): no approval gate for tool calls, scope lives only in prompts,
unrestricted egress, model picks the sandbox image by default. In the
only independent real-perimeter test it reported 296 findings with all
92 top-tier fabricated and kept scanning a third-party subnet it had
itself flagged out of scope. The console-driven sweep keeps the human
approval gate on EVERY tool call instead — that is the guardrail now.

## Keys needed
- NONE. No model is configured for PentAGI, by decision. Do not
  re-add Ollama wiring (or any provider key) without the trainer
  saying so.

## Envelope + no per-tool model (applies to every stage)
- After this stage, PRINT findings in the <<findings-json>> envelope
  (see AGENTS.md). Never write findings.json yourself.
- NO per-tool model (decided 2026-11-27): the console is the only
  brain. No tool points at Ollama or any model; there is no shared
  model endpoint and no setup.env. Strix / Shannon / PentAGI return
  `unavailable_no_model` -- the console validates candidates with
  deterministic tools and records proof via import_validated_findings.

## Discovery subsystems in Stage C (CRAWLER_PIPELINE_TOOLS.md, 2026-11-30)
- deterministic_probe parses each approved response it already read (no extra
  request): /robots.txt (disallow, allow, sitemap lines), /sitemap.xml (<loc>
  URLs; DOCTYPE/ENTITY refused), /.well-known/openid-configuration (endpoints),
  and every HTML 200 page's forms (action resolved to the probed page, method,
  fields, types, defaults).
- Console-planned sweeps, each batch through the same approval gate:
  * discovery_spec.WELL_KNOWN_PATHS and api_version_candidates(...): bulk
    liveness probe (endpoints=[{url, method: GET}]).
  * verb_matrix_plan(urls): bulk liveness with {url, method} per verb, then
    verb_matrix_diff(status_by_method) to rank auth-boundary and write verbs.
  * json_key_plan(keys): one probe per key with a benign value, compared with
    diff_responses against the baseline. Keys come only from observed
    parameter names and form fields; the planner never adds privileged keys.
- Catalog: runs/surface-<target>.json keeps every record and lists
  trap_clusters (calendars and ID ranges). Only the probe set is capped.
