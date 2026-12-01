# Stage B — Vuln scanning: Deep Eye

**Tool:** Deep Eye · **Status at build time: LIVE** (install DONE, exit 0)

## Inputs
- Target: web/API URL authorized by the trainer (the human using this console)

## Approval prompt (human reads this first)
> Stage B, Deep Eye scan, target `<target>`.
> Command: `~/tools/deep-eye/.deep-venv/bin/python ~/tools/deep-eye/deep_eye.py -u <target> -c ~/tools/deep-eye/config/config.yaml --formats json`
> Output: unvalidated candidates only.

## Exact commands
```bash
~/tools/deep-eye/.deep-venv/bin/python ~/tools/deep-eye/deep_eye.py \
  -u <target> \
  -c ~/tools/deep-eye/config/config.yaml \
  --formats json
# Reports land in ~/tools/deep-eye/reports/ (newest *.json).
# Import candidates into ~/tools/verdict/findings.json with
# poc_status=unvalidated.
```

## Stop before next stage
Deep Eye is a Python CLI, no Docker, nothing to stop.

## Keys needed — NONE. No Groq key, no per-tool key of any kind
(decided 2026-11-27). Deep Eye runs deterministic CLI only
(`ai_provider: none`, `use_ai: false`). An earlier version of this
file told the console to put a Groq key (`gsk_...`) in config.yaml
and set `ai_provider: groq` — that was stale and dangerous
(forensics F-17f) and is removed. Groq is not used anywhere in this
pipeline.

## Warning
Deep Eye has NO PoC gate and NO independent benchmark was found — every
claim is README-only. All Stage B output is **unvalidated candidates** and
must pass Stage E (Strix) before any report or fix.

## Envelope + no per-tool model (applies to every stage)
- After this stage, PRINT findings in the <<findings-json>> envelope
  (see AGENTS.md). Never write findings.json yourself.
- NO per-tool model (decided 2026-11-27): the console is the only
  brain. No tool points at Ollama or any model; there is no shared
  model endpoint and no setup.env. Strix / Shannon / PentAGI return
  `unavailable_no_model` -- the console validates candidates with
  deterministic tools and records proof via import_validated_findings.
