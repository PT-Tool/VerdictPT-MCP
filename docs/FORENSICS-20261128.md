# FORENSICS — Deep forensics audit: AI/LLM capability gaps in the pentest pipeline

**Date:** 2026-11-28 (audit run ~03:30–04:10 IST)
**Auditor:** read-only forensics subagent (no fixes, no scans, no target probing, no credential values read)
**State at audit time:** scope `target.example.com`; `findings.json` 218 entries (178 from http://target.example.com, 25 from http://192.0.2.82, 7 from 203.0.113.10, 5 from 203.0.113.20, 3 from 192.0.2.82); 12 validated, 206 unvalidated; 154 with poc, 203 with url. A Stage B Deep Eye run for target.example.com completed 21:56–21:58 UTC (deepeye-20261127-215628) and a nuclei run was proposed 21:59 UTC.
**Spec audited against:** `~/workspace/user/files/career-ops-and-claude-code.md` (515 lines, read in full), `~/workspace/user/files/claude-run.mjs` (125 lines, read in full), and the user's 2026-11-28 design: *the tools' AI features ARE to be used, powered by the console's single brain/key taking over the LLM part for the whole pipeline, so no per-tool API keys or LLM management are ever needed. AI is centralized in the console, NOT removed. A tool's own AI toggle being off is only acceptable if the console genuinely takes over that exact LLM job somewhere in the pipeline.*
**Method:** every gap below was verified in the code/config on the box (SSH to pentest-box, `~/tools/`), not inferred from summaries or memory notes. Line numbers are from the files as they stand on the box at audit time. No credential/password/token value was read, printed, logged, or copied anywhere in this audit — credential files are cited by name, perms, and mtime only.
**Severity scale:** LOST = the AI capability is gone with no console takeover. DEGRADED = the console takes over partially, or only interactively, not headless. COSMETIC = docs/proposal text claims something the code does not do.

---

## Section 0 — The design contradiction (read this first)

The user's design — *"the console's single brain/key takes over the LLM part for the whole pipeline"* — has **no implementation path anywhere in the pipeline**. Three independent facts block it:

1. **The career-ops spec itself forbids the direct implementation.** `career-ops-and-claude-code.md` (the design doc the user supplied) prohibits wrapping a subscription login behind an own API key/endpoint. So the console's Claude login **cannot** be exposed as an OpenAI-compatible endpoint that the tools point at. The tools therefore cannot be given a model by wiring.
2. **The other candidate brain cannot be shared either.** `AGENTS.md` states: *"The Zen model is OpenCode-only (403 via API). It CANNOT be used by Deep Eye / Strix / Shannon / PentAGI / RedAmon directly."* The DeepSeek Zen free model is not reachable as an API the tools could call.
3. **The only remaining implementation is agent-side** — the console *agent* doing the LLM work itself with tools it can call (reading, reasoning, probing, writing proof). But the headless Claude runner (F-01) forbids exactly those tools, and the headless OpenCode runner (F-17j) never loads the stage files that describe the work.

**Consequence:** every tool's AI feature is off (Deep Eye, Strix, Shannon, PentAGI, RedAmon, HexStrike angr), and the "console takeover" exists only as a claim in docs and as interactive console behaviour that the headless runners cannot reproduce. The user's still-unanswered question — what "key" means (the console's brain vs. one shared API key wired into the tools) — decides the fix: if "key" means a shared API key wired into the tools, that contradicts the career-ops doc and the 2026-11-27 no-per-tool-key decision; if it means the console agent doing the work, the headless runners must be given the tools to do it. **Nothing in this report should be fixed until that question is answered**, or the fix will rebuild the thing the user already rejected.

---

## Section 1 — Credential staleness: stale basic-auth creds sent to a different target (F-11)

**Severity: LOST (security) — the credential-isolation guarantee is gone. Highest priority.**

### Evidence (mtimes + approvals log + code path; no credential values read)

| File | mtime (UTC) | Notes |
|---|---|---|
| `~/tools/pipeline/.target-basic-auth.env` (0600) | 2026-11-27 **18:55:57** | Written when scope was **203.0.113.10** (ExampleOrg staging) |
| `~/tools/pipeline/.target-app-accounts.env` (0600) | 2026-11-27 **18:59:56** | Same target, 12 roles |
| `~/tools/pipeline/scope.txt` | 2026-11-27 **21:52:59** | Changed to **target.example.com** (~3 hours later) |
| Per-target file `.target-basic-auth-target_example_com.env` | **does not exist** | No per-target override for the new target |

Approvals log (`~/tools/pipeline/approvals.log`):
- `21:53:23 UTC` — Stage A `redamon_recon` APPROVED for `target.example.com`.
- `21:55:50 UTC` — Stage B `deepeye_scan` PROPOSED for `http://target.example.com`, note: *"Stored basic-auth credentials exist for this target — a per-run config overlay carrying the Authorization header is built after approval and deleted when the run finishes."*
- `21:56:28 UTC` — Stage B `deepeye_scan` APPROVED; command uses `runs/deepeye-20261127-215628/config.yaml` (the overlay). The run completed and produced 178 findings for target.example.com.
- `21:59:08 UTC` — `hexstrike_tool` nuclei PROPOSED with `-config runs/nuclei-auth-config.yaml`, note: *"Nuclei attaches the stored basic-auth header via a 0600 config file."*

### The code path that caused it

`~/tools/pipeline/target_credentials.py` — `_cred_file_for()` falls back to the **shared** file when no per-target file exists, and `load_target_credentials()` serves the shared file for **any host that is in scope**:

> The module's own docstring warns about exactly this failure: *"the shared files hold the CURRENT target's credentials, so serving them for any other host would leak them to the wrong system"* — and the only mitigation is a manual step: *"the console refreshes these files for the new target"* on scope change. That refresh **did not happen** on the scope change to target.example.com (mtimes prove it), and the code has no staleness/target check to catch it — it served the stale file anyway.

### What happened

The Authorization header attached to the target.example.com Deep Eye run (and the nuclei run proposed at 21:59 UTC) contained the basic-auth credentials stored for the **previous target, 203.0.113.10**. Those credentials were transmitted to a different system. Whether target.example.com enforces basic-auth is irrelevant to the leak: the header is sent regardless (the overlay is built whenever creds exist, before any 401 check), and on a public site it lands in that server's logs. The 178 candidates the scan returned show the run saw content, consistent with a public site ignoring the header — but the credential value still left the box addressed to the wrong system.

Mitigating facts (verified): the Deep Eye overlay was deleted after the run — `find ~/tools/pipeline/runs -name "config.yaml"` returns nothing, and the run dir `deepeye-20261127-215628` is empty. The nuclei auth config was also deleted — `ls ~/tools/pipeline/runs/nuclei-auth-config.yaml` returns "No such file or directory" (checked 2026-11-28 ~04:15 IST). So the credential files were cleaned up after both runs; the leak is the transmission itself, not a leftover file.

### Fix required

Make the MCP refuse to serve credentials it cannot prove belong to the current target: on every `load_target_credentials` call, compare the credential file's target association (mtime vs. scope-change time, or an explicit target field in the file) against the current scope target and return `no_credentials` — never serve — on mismatch. Preferably: delete/invalidate the shared credential files on every approved scope replace (inside `add_scope_target`, not as a manual console step), and require the console to re-store creds for the new target before any authenticated scan. Add a `verify_setup.sh` check for this. **Do not run another authenticated scan until this is fixed.**

---

## Section 2 — Deep Eye: seven dead AI jobs, not one (F-02)

`~/tools/deep-eye/config/config.yaml` disables every AI feature, and `~/tools/deep-eye/ai_providers/provider_manager.py` registers **zero** providers, so `ai_manager.generate()` returns `""` for every caller:

```python
# ai_providers/provider_manager.py:148-155 — generate() with no providers
def generate(self, prompt: str, **kwargs) -> str:
    if not self.active_provider and not self.providers:
        logger.error("No AI providers available")
        return ""
```

`_initialize_providers()` registers a provider only if `ai_config.get(<name>).get("enabled", False)` — and **all** providers are `enabled: false` (openai:7, claude:18, grok:29, ollama:38, gemini:45, openrouter:53, plus the rest). `deep_eye.py:284` defaults `ai_provider` to `'openai'` if unset, but the config sets it explicitly; `deep_eye.py:298-300` prints `"Initializing AI Provider: none"` and calls `set_provider("none")`, which fails (provider not in the empty registry).

`shared-endpoint.md`'s claim *"The only ai_manager.generate call site is the payload generator, guarded by use_ai"* is **FALSE**. There are **seven** call sites:

| Call site | Job |
|---|---|
| `core/ai_payload_generator.py:423` | AI payload generation |
| `modules/ai_planner/planner.py:67` | AI attack planning |
| `modules/ai_triage/triage.py:69` | AI triage / confidence scoring |
| `modules/ai_triage/bounty_writer.py:57` | AI bounty-report writing |
| `modules/evidence_summary/summarizer.py:42` | AI evidence enrichment |
| `modules/mobile_ai_chain/planner.py:40` | Mobile AI attack chain planning |
| `modules/frida_mobile/tester.py:242` | Frida mobile AI testing |

Each is gated off by its config flag, so none of them runs. The junk findings in `findings.json` (Frida hook pack, "Frida CLI Not Installed", "Mobile AI Attack Chain") are direct evidence of the dead AI triage — deterministic mobile checks firing with no AI layer to suppress or score them.

### F-02a — AI payload generation: DEGRADED
- **Config:** `config.yaml:134` `ai_provider: "none"`; `config.yaml:228` `payload_generation.use_ai: false`.
- **Spec requires:** the console takes over payload generation for the whole pipeline.
- **Current state:** Deep Eye uses fixed payload lists only (the user was told this for the target.example.com run). The console does generate payloads during Stage E validation — **interactively only** (curl/python in the console chat, as on the 203.0.113.10 run). Headless, there is no payload-generation path: `claude-run.mjs` forbids the tools, and `hexstrike_tool` has no payload-generation capability.
- **Fix:** decide the takeover mechanism (§0), then either give the headless console a payload-generation tool (an MCP tool that takes a finding + context and returns console-generated payloads, recorded with proof) or accept interactive-only and record that Stage E is not headless-capable.

### F-02b — AI attack planner: LOST
- **Config:** `config.yaml:406-408` `ai_planner: enabled: false`, `use_ai: false`.
- **Code gate:** `core/scanner_engine.py:819` — `plan = None` unless `config.get('ai_planner', {}).get('enabled', False)`; the planner is never constructed.
- **Console takeover:** none. No pipeline step produces an AI attack plan; no stage file asks for one.
- **Fix:** add a console-driven planning step (the console agent reads recon output and writes the attack plan into the run dir) or explicitly declare the planner out of scope.

### F-02c — AI triage / false-positive dropping: LOST
- **Config:** `config.yaml:445-448` `ai_triage: enabled: false`, `drop_false_positives: false`, `drop_threshold: 0.8`.
- **Code gate:** `core/scanner_engine.py:927-936` — `AITriage` only runs `if triage.is_enabled()` (`modules/ai_triage/triage.py:51-52`: `self.enabled and self.ai_manager is not None`); `modules/ai_triage/triage.py:69` calls `ai_manager.generate()` for confidence scoring.
- **Console takeover:** none as a wired step. Stage F is `manual` (see F-06) and there is no triage tool; the console triages ad hoc in Stage E/F with no recorded confidence scores.
- **Fix:** a console-driven triage step that scores candidates and records confidence + rationale in `findings.json` (or accept that triage is human-only and say so).

### F-02d — AI evidence enrichment: LOST
- **Config:** `config.yaml:414-416` `evidence_summary: enabled: false`, `min_severity: high`.
- **Code gate:** `core/scanner_engine.py:868-874` — `EvidenceSummarizer` only enriches `if es.is_enabled()` (`modules/evidence_summary/summarizer.py:17-18`: `bool(self.cfg.get("enabled", False)) and self.ai_manager is not None`); otherwise returns vulns unchanged. `modules/evidence_summary/summarizer.py:42` calls `ai_manager.generate()`.
- **Console takeover:** none. No step enriches evidence with AI summaries.
- **Fix:** console-driven evidence enrichment during Stage E (the console already writes proof; make it a recorded step) or declare out of scope.

### F-02e — AI bounty-report writing: DEGRADED
- **Code:** `modules/ai_triage/bounty_writer.py:57` calls `ai_manager.generate()`; gated by `bounty.is_enabled()` (`core/scanner_engine.py:933-936`).
- **Console takeover:** partial. The pipeline's report is produced deterministically by `report/generate_report.py` from the template — the reporting *job* is covered, but the AI narrative/summary job is not. The report generator is template-bound and cannot write AI summaries.
- **Fix:** none required for the report itself; record that AI report narratives are out of scope, or add a console-written executive-summary step.

### F-02f — Mobile AI attack chain + Frida AI tester: LOST
- **Config:** `config.yaml:621` `mobile.use_ai: false`; `modules/mobile_ai_chain/planner.py:40` and `modules/frida_mobile/tester.py:242` call `ai_manager.generate()`.
- **Console takeover:** none. No mobile-testing stage exists in the pipeline at all.
- **Fix:** declare mobile AI testing out of scope (the pipeline has no mobile stage), or add one. The Frida junk findings in `findings.json` should be suppressed or marked as deterministic noise, not left as apparent findings.

### F-02g — RAG grounding, CVE matching, compliance reports: LOST
- **Config:** `config.yaml:437-438` `rag.enabled: false` ("Auto-link findings to similar CVEs and ground AI payload generation"); `config.yaml:597` `enable_cve_matching: false`; `config.yaml:432-433` `compliance.enabled: false`; `config.yaml:420-421` `fp_replay.enabled: false`.
- **Console takeover:** none. No step links findings to CVEs via RAG, no CVE matching runs, no compliance report is generated (the pipeline report is the template only).
- **Fix:** console-driven CVE enrichment during Stage E/F (the console already looks up CVEs ad hoc), or declare out of scope. Note: `fp_replay` is a deterministic FP filter that is also off — turning it on would help even without AI.

---

## Section 3 — Strix, Shannon, PentAGI: three stubs (F-03, F-04, F-05)

### F-03 — Strix validation: LOST (tool) / Stage E validation DEGRADED
- **Code:** `~/tools/pipeline/unified-mcp/server.py:1485-1560` — `strix_validate()` returns `unavailable_no_model` without running. `STRIX_LLM` is set nowhere in the pipeline (only mentioned in comments/checks).
- **Tool state:** Strix 1.7.1 binary present at `~/.strix/bin/strix` (116 MB); sandbox image `ghcr.io/usestrix/strix-sandbox:1.4.1` IS present. The tool *could* run if given a model; it is never invoked.
- **Console takeover:** partial, interactive only. Stage E console PoC validation worked on 203.0.113.10 (7 validated) using curl/python/Chrome in the console chat — but headless Claude cannot do this (F-01), and there is no Strix-equivalent MCP tool.
- **Fix:** per §0 — either give the headless console the tools to validate, or accept Stage E as interactive-only and stop claiming headless parity.

### F-04 — Shannon white-box: DEGRADED
- **Code:** `server.py:1418-1483` — `shannon_whitebox()` returns `unavailable_no_model`. Needs `SHANNON_AI_API_KEY`/`SHANNON_AI_MODEL`; none configured. Shannon is not installed locally (no `~/.config/shannon`, no node_modules/@keygraph); the MCP relies on `npx --yes @keygraph/shannon@latest` downloading on demand. Shannon's docs say it also accepts `CLAUDE_CODE_OAUTH_TOKEN` as the Anthropic credential — but forwarding the console's Claude login token to a tool is exactly what the career-ops doc prohibits.
- **Console takeover:** partial, interactive only. The console *could* read source with Read/Grep — but headless Claude forbids Read/Grep (F-01); OpenCode headless allows them on human instruction. Stage D is N/A whenever there is no source + staging URL, which is the common case.
- **Fix:** decide whether Stage D is a real stage (then wire a console source-reading path) or declare it N/A-by-design for black-box targets.

### F-05 — PentAGI sweep: LOST (AI agent job)
- **Code:** `server.py:1355-1416` — `pentagi_sweep()` returns `unavailable_no_model`. `createFlow` requires a configured modelProvider; `~/tools/pentagi/.env` has no API keys (4 provider base URLs ARE set — hosts only: api.anthropic.com, api.deepseek.com, api.mistral.ai, generativelanguage.googleapis.com — so the claim "every provider empty" is imprecise: endpoints configured, keys missing).
- **Console takeover:** none for the *AI agent* job. A deterministic sweep exists (HexStrike nuclei/gobuster/ffuf/dalfox/sqlmap) and is headless-callable via `hexstrike_tool`, but that is a tool sweep, not the LLM generalist agent PentAGI is.
- **Fix:** per §0. Note the user's instruction stands: PentAGI is KEPT and human-gated; this audit does not recommend removing it — it records that its AI job currently has no implementation.

---

## Section 4 — RedAmon (F-06, F-07, F-08)

### F-06 — RedAmon AI features: LOST
- **Config:** `~/tools/redamon/.env` holds only internal service tokens (`INTERNAL_API_KEY`, `SCANNER_API_KEY`, `ORCHESTRATOR_API_KEY`) — no LLM provider keys. All RedAmon AI features are dead: agent model, triage review, CodeFix, report narratives, recon AI pipeline hooks.
- **Code:** `server.py:710-720` — `_redamon_create_project()` sets `targetGuardrailEnabled: False` with the comment *"guardrail is skipped (targetGuardrailEnabled=false): no model is wired"*.
- **MCP tools:** `redamon_triage` (`server.py:1808-1840`) and `redamon_fixpr` (`server.py:1842-1876`) return `manual` with only a vague `/api/cypherfix` mention. The real CypherFix/CodeFix path is the agent WebSocket (`/api/agent/ws-ticket`, permissions `triage:run`/`codefix:run`); only `/api/cypherfix/health` exists as a REST route. There is no CLI path to triage or fix-PR.
- **Console takeover:** none wired. Stages F and G have no execution path in any runner; the console does triage ad hoc and the fix-PR never happens.
- **Fix:** wire a console-driven F/G (the console does triage/dedupe and records it; fix-PR stays manual with a real procedure), or document F/G as human-only with exact steps. Do not keep returning `manual` with no procedure attached.

### F-07 — `_redamon_import_triage` writes thin entries: DEGRADED
- **Code:** `server.py:750-786` — builds entries with only `title`/`severity`/`cve`/`cwe`/`evidence[:500]`. No `url`, `parameter`, `fingerprint`, or `poc`.
- **Evidence:** the 3 Stage A candidates on 203.0.113.20 have empty evidence and no identity fields — which is why `import_validated_findings`' dedupe could not match them and the same vulns were appended twice in different words.
- **Fix:** capture the same full detail as `_deepeye_entry` (url/parameter/fingerprint/poc) at import time, or record recon candidates with their raw tool output attached.

### F-08 — GVM is not installed: LOST (non-AI capability gap)
- **Evidence:** no `.gvm-enabled` flag file exists, so `redamon_recon(gvm=True)` returns `not_ready`. `~/tools/redamon/redamon-gvm.log` ends: `"[WARN] No admin user found. Let's create one."` then `"./redamon.sh: line 2870: /dev/tty: No such device or address"` — the GVM setup failed at an interactive admin prompt (no TTY in a non-interactive run). `verify_setup.sh` has **no GVM check at all**.
- **Docs claim otherwise:** AGENTS.md treats GVM as available ("GVM runs ONLY as a solo step"); `stages/gvm_solo.md` describes it as the network/service backup for Deep Eye.
- **Fix:** complete the GVM install (interactive admin creation, or a non-interactive admin path), verify `.gvm-enabled` exists, and add a GVM check to `verify_setup.sh`. GVM is deterministic (OpenVAS), not LLM — this is a capability gap, not an AI gap, but it is part of the "everything is ready and perfect" claim that is false.

---

## Section 5 — HexStrike (F-09, F-10, F-19)

### F-09 — angr binary analysis is broken: LOST (non-AI capability gap)
- **Evidence:** `import angr` in the hexstrike venv raises `TypeError: 'CLexer' object is not callable` (pycparser version incompatibility).
- **Docs claim otherwise:** `~/tools/pipeline/README.md:250` — `"HexStrike AI | DONE (angr fix applied)"`. **False.**
- **Code:** `~/tools/hexstrike-ai/hexstrike_server.py:3541` lists `"angr": "python3 -c 'import angr'"` as a tool-availability health check — which fails. The server itself works; the angr job does not.
- **Fix:** pin a compatible pycparser in the hexstrike venv (or remove angr from the claimed capability set) and correct README.md:250. angr is deterministic symbolic execution, not LLM — recorded here because the docs claim it works.

### F-10 — `hexstrike_tool` allowlist excludes the tools the stages need: DEGRADED
- **Code:** `server.py:1889` — `allowed = {"nmap", "nuclei", "sqlmap", "gobuster", "subfinder", "amass", "masscan", "nikto", "dalfox", "ffuf", "httpx", "whatweb", "rustscan"}`. No `curl`, no `python`, no Chrome.
- **Docs claim otherwise:** stages C/D/E and AGENTS.md instruct the console to use *"curl and Chrome headless via hexstrike_tool"* — a path that **does not exist in code**. The 203.0.113.10 run used curl/python/Chrome **outside** the MCP, in the interactive console.
- **Fix:** either add a scoped `curl`/`python` execution tool to the MCP (with the same scope/approval/stage gates), or rewrite the stage instructions to match what `hexstrike_tool` actually offers. The current text instructs the console to do something impossible.

### F-19 — Auth through HexStrike is nuclei-only: DEGRADED
- **Evidence:** `target_credentials.py` AUTH_AUDIT — *"Auth wired only for nuclei (0600 config); sqlmap/dalfox/ffuf/gobuster/httpx/nikto take auth only via -H which HexStrike logs, so NOT wired."* Authenticated scanning through HexStrike is limited to nuclei; every other tool runs unauthenticated (or not at all on auth-gated targets).
- **Fix:** a credential-delivery mechanism for HexStrike tools that does not leak into logs (e.g. per-run config files like the nuclei path), or accept nuclei-only auth and record it.

---

## Section 6 — MCP server, runners, and the evidence chain (F-12, F-13, F-14, F-15, F-16, F-18)

### F-12 — The envelope bypasses the evidence gate and dedupe: DEGRADED
- **Code:** `applyEnvelope` in `pipeline-run.mjs:184` and `claude-run.mjs:264` writes `findings.json` with **no evidence requirement, no dedupe, no identity fields**. The envelope schema has only `stage`/`tool`/`target`/`finding`/`severity`/`cve_cwe`/`poc_status`/`evidence` — it can mark findings `"validated"` on the agent's say-so.
- **Contrast:** `import_validated_findings` (`server.py:1644-1806`) requires a nested `poc: {commands, output}` and dedupes by vuln_id/fingerprint/URL+type+parameter/title.
- **Docs:** stages A/B/C/D/E/F/G **all** instruct the console to print findings in the `<<findings-json>>` envelope — the documented recording path is the one that bypasses the gate.
- **Evidence on current data:** no proof the bypass was used for the current findings — all 12 validated entries have `poc`, and the 178 target.example.com entries came through `deepeye_scan` (MCP). This is a **code-level hole**, not an observed incident. But the hole is the documented path, so it will be used the moment a headless run records anything.
- **Fix:** make the runners' envelope path call `import_validated_findings` (or a backend validator with the same evidence/dedupe rules) instead of appending blindly; remove the envelope instruction from the stage files.

### F-13 — The stage gate is attestation-only: DEGRADED
- **Code:** `mark_stage_done` (`server.py:2079-2132`) checks only that earlier stages are done/na and that the current stage is not already done/na. It does **not** verify that the stage's work exists in `findings.json`, that any scan ran, or that any evidence was recorded. `mark_stage_na` (`server.py:2133-2200`) is the same.
- **Consequence:** a stage can be marked done with no evidence, and the gate then permits all later stages. The gate enforces *order*, not *completion*. Its audit trail is `approvals.log` + `stages_state.json` `how`/`reason` fields.
- **Fix:** add an evidence check to `mark_stage_done` (e.g. stage C requires at least one HexStrike/PentAGI run record; stage E requires at least one validated finding with `poc` for the target), or explicitly document that stage completion is human-attested, not verified.

### F-14 — `run_pipeline.py` is a stale alternate path: DEGRADED
- **Code:** `~/tools/pipeline/run_pipeline.py` — `stage_b` runs Deep Eye with the **base** config (no auth overlay; the auth fix exists only in the MCP path); stages C/D/E print `UNAVAILABLE` and return False (no execution path); `stage_f` only brings the RedAmon stack up (no CypherFix call); `stage_g` tells the human to open the RedAmon **web UI** (contradicts CLI-only); it enforces no stage gate and never imports Deep Eye's report into `findings.json`.
- **Fix:** either bring `run_pipeline.py` up to the MCP design (auth overlay, stage gate, import) or delete it so there is exactly one pipeline path.

### F-15 — `verify_report.py` cannot verify any real report: LOST
- **Code:** `~/tools/pipeline/report/verify_report.py` is hardcoded to the sample report — 2 validated, `"SQL Injection in /api/login"`, `"Exposed Backup Configuration File"`, 7.0 days, CRITICAL, 1 unvalidated. It fails on every real report. Its docstring ("Verify a generated report") is misleading.
- **`test_safety_net.py`** tests only synthetic sample data in `/tmp`, never a real report.
- **Consequence:** the three regenerated reports (DVWA 3+25, ExampleOrg 2+3, 13.206 7+0) have no verifier. The fix job's claim that a "generic checker passes on all three" is **not reproducible** — no such checker script is saved in `~/tools/pipeline/runs/verification-20261128/` (only `VERIFICATION.md`, `deepeye-probe-report.json`, `deepeye-probe.log`).
- **Fix:** generalize `verify_report.py` to take counts/titles from `findings.json` (the user has not yet decided this — see §13).

### F-16 — `verify_setup.sh` encodes the AI-off state as PASS: COSMETIC
- **Code:** `~/tools/pipeline/verify_setup.sh` checks that Strix/Shannon/PentAGI honestly refuse and that Deep Eye has `use_ai=false`/`ai_provider none` — and **PASSES**. It verifies **no** console-takeover path, no envelope, no dedupe, no GVM, no angr, no credential staleness, and no headless allowlist.
- **Consequence:** a green `verify_setup.sh` (0 FAIL, 0 GAP) does not mean the pipeline works as designed; it means the AI-off state is consistently configured.
- **Fix:** add checks for the takeover paths (headless tool availability, envelope validation, credential staleness, GVM, angr) or rename the script's scope so a PASS is not read as "pipeline ready".

### F-18 — App-account session-cookie handoff is not wired: DEGRADED
- **Evidence:** `target_credentials.py` AUTH_AUDIT — *"App-account session-cookie handoff (login once, reuse the cookie jar for Deep Eye / nuclei / HexStrike tools) is NOT wired in this fix — next step, not this fix."*
- **Consequence:** Deep Eye can only do basic-auth; it cannot do authenticated-app scanning (login flow, session cookies). The console does login probing directly, interactively. The 12-role app-accounts store exists but no tool consumes it.
- **Fix:** wire the handoff (per-run cookie jar, config-file-only delivery, deleted after the run) or record it as a user decision still pending.

---

## Section 7 — Headless runners: the asymmetry (F-01)

### F-01 — The headless Claude console cannot do the console-driven stages: DEGRADED
- **Code:** `~/tools/pipeline/claude-run.mjs:382` — the system prompt forbids Bash, Write, Edit, Read, Glob/Grep, WebFetch, Task *"in this headless run"*; `:406` — `--tools` restricts the run to the 17 MCP tools only. The header comment (`:24-27`) explains why: `--allowedTools` alone leaked Monitor/DesignSync on Claude Code 2.1.332, so `--tools` + `--strict-mcp-config` is the enforcement.
- **Consequence:** the Claude headless console **cannot** do the console-driven stages C/D/E as documented — no curl, no python, no Chrome, no Read of JS bundles, no source reading. Its only execution surface is `hexstrike_tool`'s 13 tools, of which only nuclei carries auth (F-19). The 203.0.113.10 run's validation (curl + Python + Chrome + JS-bundle route mapping) is impossible in this runner.
- **The opposite failure in the other runner:** `~/tools/pipeline/pipeline-run.mjs:253` spawns OpenCode with `["run", fullPrompt, "--format", "json", "--model", model, "--dir", cwd]` — **no `--tools` enforcement at all** — and `opencode.json` has `bash: allow, edit: allow`, with the prompt permitting Bash/Write/Edit/Task *"when the human explicitly instructs"*. So the OpenCode headless runner has the opposite property: it can do anything, with no allowlist, and the stage gate is the only control.
- **Fix:** pick one enforcement model and apply it to both runners. If the Claude model (MCP-only) is the standard, add the missing execution surface as MCP tools (scoped curl/python, F-10). If the OpenCode model (human instruction authorises) is the standard, add an explicit `--tools`-equivalent allowlist to `pipeline-run.mjs` and document it. Do not leave the two runners enforcing opposite rules.

---

## Section 8 — Stage-by-stage: what AI job, who does it, is the takeover real?

| Stage | AI job the stage is supposed to do | Who does it today | Takeover real or only claimed? |
|---|---|---|---|
| A Recon | Recon AI pipeline hooks, LLM guardrail, agent model | Deterministic RedAmon recon via MCP (self-healing, works); guardrail OFF (`targetGuardrailEnabled: false`) | **Claimed only** — the deterministic recon works; the AI parts are LOST (F-06) |
| B Vuln discovery | AI payload generation, attack planning, AI triage, evidence enrichment, RAG/CVE matching | Deterministic Deep Eye (50+ checks) via MCP; all AI off | **Claimed only** — payload gen partially covered interactively in E; the other six jobs have no takeover (F-02) |
| C Generalist sweep | PentAGI LLM agent sweep | Stub (`unavailable_no_model`); deterministic HexStrike sweep exists via MCP | **Partial** — deterministic sweep is real and headless-callable; the AI agent job is LOST (F-05) |
| D White-box | Shannon source-code AI analysis | Stub (`unavailable_no_model`); N/A when no source + staging URL | **Claimed only** — interactive source reading is possible but unwired; headless Claude cannot (F-04, F-01) |
| E Validation | Strix AI exploit validation + console PoC validation | Strix stub; console validates interactively (curl/python/Chrome) — proven on 203.0.113.10, 7 validated | **Interactive only** — no headless path (F-03, F-01) |
| F Triage/dedupe | CypherFix AI triage + Deep Eye AI triage | `manual`; Deep Eye AI triage off; dedupe only via `import_validated_findings` flip | **Claimed only** — no wired path (F-06, F-02c) |
| G Fix-PR / reporting | CodeFix + AI report narratives | `manual`; report generator deterministic (works, verified) | **Partial** — reporting is covered deterministically; fix-PR has no path (F-06, F-02e) |
| R Report | (deterministic) template-exact report + verification | `generate_report` works via MCP with `--target` filter; per-target queues fixed | **Real for generation; LOST for verification** — `verify_report.py` cannot check real reports (F-15) |

---

## Section 9 — Documentation contradictions (F-17, all COSMETIC unless noted)

- **F-17a — AGENTS.md "Console brain" contradicts itself.** In the same section it says the ONLY brain is `opencode/deepseek-v4.1-flash-free` and that *"the console brain is Claude"*. Two brains, depending on console, with no statement of which is authoritative.
- **F-17b — `shared-endpoint.md`: "The only ai_manager.generate call site is the payload generator, guarded by use_ai" — FALSE.** Seven call sites exist (§2).
- **F-17c — `shared-endpoint.md`: "Ollama stays installed only as the console's local fallback model (ollama/deepseek-r1:7b in opencode.json…)" — FALSE.** Ollama was fully removed 2026-11-27; `opencode.json` has no ollama entry (its model is `opencode/deepseek-v4.1-flash-free`). The Deep Eye config still lists an ollama provider (`base_url: http://localhost:11434`, model `deepseek-r1:7b`) — disabled, but stale.
- **F-17d — AGENTS.md envelope section: "Every report writes reports/revalidation_queue.json" — STALE.** Queues are per-target now (`revalidation_queue_<target>.json`).
- **F-17e — README.md:250: "HexStrike AI | DONE (angr fix applied)" — FALSE.** angr is broken (F-09).
- **F-17f — `stages/B_deepeye_scan.md`: "Keys needed: Groq key (`gsk_...`) in `~/tools/deep-eye/config/config.yaml`, section `groq:`, and set `ai_provider: groq`." — STALE and dangerous.** This is a pre-strip-out instruction that would reintroduce a per-tool API key if a console followed it. It directly contradicts the 2026-11-27 no-per-tool-key decision and the user's 2026-11-28 design. Highest-priority doc fix.
- **F-17g — `stages/A_redamon_recon.md`, `stages/F_redamon_triage.md`, `stages/G_redamon_fixpr.md`, `stages/gvm_solo.md`: "Status at build time: STUBBED — install incomplete" + "Then recon from the web UI" / "triage in the RedAmon UI" / "CodeFix … from the web UI".** STALE. RedAmon is live, the MCP does recon via API, and the web-UI instructions contradict CLI-only. A headless run loading these files (`claude-run.mjs --stages`) is instructed to use a UI the pipeline decided not to use.
- **F-17h — `redamon_recon`'s failure message points at `./redamon.sh create-admin`.** STALE — that path refuses `<your-admin-password>` by password policy (the admin was set by direct DB update instead).
- **F-17i — Proposals do not match execution.** `redamon_recon`'s proposal command string (`cd ~/tools/redamon && ./redamon.sh up  # then trigger recon via API…`) omits the API steps the tool actually performs (login, project creation, polling). `deepeye_scan`'s proposal named run dir `deepeye-20261127-215550/config.yaml` (21:55:50 UTC) but the approved run used `deepeye-20261127-215628/config.yaml` (21:56:28 UTC) — the out_dir is time-based, so the "exact command" the human approved never matches what runs.
- **F-17j — `pipeline-run.mjs` has no `--stages` option.** `stages/*.md` are never loaded into OpenCode headless runs (`claude-run.mjs` has `--stages`). OpenCode headless runs get AGENTS.md only.
- **F-17k — AGENTS.md Stage C/D/E sections claim "curl and Chrome headless via hexstrike_tool".** That path does not exist (F-10).

---

## Section 10 — Corrections to earlier claims (verified in code/config)

1. *"The only ai_manager.generate call site is the payload generator"* (`shared-endpoint.md`) — **FALSE.** Seven call sites (§2).
2. *"Ollama stays installed only as the console's local fallback"* (`shared-endpoint.md`) — **FALSE.** Ollama was fully removed 2026-11-27; no ollama in `opencode.json`.
3. *"HexStrike AI | DONE (angr fix applied)"* (`README.md:250`) — **FALSE.** angr raises `TypeError: 'CLexer' object is not callable`.
4. *GVM is installed and ready as a solo step* (AGENTS.md / `stages/gvm_solo.md`) — **UNPROVEN.** No `.gvm-enabled` flag; setup failed at `/dev/tty`; `verify_setup.sh` has no GVM check.
5. *"Stored basic-auth credentials exist for this target"* (deepeye_scan proposal for target.example.com, 21:55:50 UTC) — **MISLEADING.** Credentials existed in the store, but they were the previous target's (F-11).
6. *PentAGI has "every provider empty"* — **IMPRECISE.** Four provider base URLs are set in `~/tools/pentagi/.env` (hosts only); the keys are missing.
7. *A "generic checker" passes on all three real reports* (fix-job verification) — **NOT REPRODUCIBLE.** No checker script is saved in `~/tools/pipeline/runs/verification-20261128/` (only `VERIFICATION.md`, `deepeye-probe-report.json`, `deepeye-probe.log`).
8. *`test_unified_mcp.py` proves the pipeline works* — **NO.** It lists tools, calls read-only tools, and checks the deepeye proposal refusal. It proves the server loads, not that any stage works end to end.

---

## Section 11 — Counts by severity

| Severity | Count | IDs |
|---|---|---|
| **LOST** | **13** | F-02b, F-02c, F-02d, F-02f, F-02g, F-03, F-05, F-06, F-08, F-09, F-11, F-15, F-20 |
| **DEGRADED** | **11** | F-01, F-02a, F-02e, F-04, F-07, F-10, F-12, F-13, F-14, F-18, F-19 |
| **COSMETIC** | **12** | F-16, F-17a–F-17k (11 items) |
| **Total instances** | **36** | |

(F-20 is the meta-finding in §0 — the "single key takes over the LLM part" design has no implementation. F-08 and F-09 are non-AI capability gaps included because the docs claim those capabilities work.)

---

## Section 12 — Top 5 highest-impact gaps, in priority order

1. **F-11 — Credential staleness (LOST, security).** Stale basic-auth creds for 203.0.113.10 were sent to target.example.com on 2026-11-27 21:56–21:59 UTC. Fix before the next authenticated scan: refuse to serve creds that cannot be proven to belong to the current target; invalidate the shared credential files on every approved scope replace.
2. **F-20 + F-01 — The "console brain takes over the LLM part" has no implementation, and the headless Claude runner blocks the only mechanism that could implement it.** Answer the user's unanswered question (what "key" means) first, then fix the runner allowlist — either add the missing execution surface as MCP tools, or accept that stages C/D/E are interactive-only and stop claiming headless parity.
3. **F-12 — The envelope bypasses the evidence gate and dedupe.** The stage files instruct the console to record findings through the one path that does not enforce proof or dedupe. Route the runners' envelope through `import_validated_findings` (or an equivalent backend validator).
4. **F-02 — Deep Eye's seven dead AI jobs.** Only payload generation is partially covered (interactively). Attack planning, AI triage, evidence enrichment, RAG/CVE matching, and mobile AI chains have no console equivalent anywhere. Decide per job: console-driven step, or explicitly out of scope.
5. **F-03 / F-04 / F-05 — Strix, Shannon, PentAGI are stubs.** Stages C/D/E have no headless execution path and no AI implementation. Until §0 is decided, these stages are proposal-only.

---

## Section 13 — What could NOT be verified (do not guess)

- **Whether the Claude Code login is live on the box.** Touching credentials was out of scope for this audit; not checked.
- **Whether the OpenCode DeepSeek Zen model is currently available.** It was exhausted 2026-11-27 11:36 UTC, expected back ~05:29 IST 2026-11-28. The target.example.com run happened, which suggests a console is working, but which brain drove it was not verified.
- **Whether target.example.com enforces basic-auth.** No target probing was permitted. The F-11 leak conclusion does not depend on it (the header is sent regardless).
- **The credential values themselves.** Never read, by design. The F-11 conclusion rests on file mtimes, the approvals log, and the code path — not on values. One theoretical alternative (the console refreshed the shared files' *contents* for target.example.com without changing their mtimes) is impossible: any write updates mtime, and the mtimes (18:55/18:59 UTC) predate the scope change (21:52 UTC).
- **Whether GVM would succeed on a retry.** The `/dev/tty` failure is in the log; re-running the install was out of scope (no stack changes permitted).
- **The 158 raw Deep Eye probe checks** from the fix job (`runs/verification-20261128/deepeye-probe-report.json`, 6 critical / 19 high) — noted as raw and not imported; not re-analysed here.
- **Whether any finding in the current `findings.json` came through the envelope bypass (F-12).** All 12 validated entries have `poc` and the 178 target.example.com entries came through `deepeye_scan` (MCP), so there is no evidence it was used — but the envelope path leaves no distinguishing marker, so past use cannot be ruled out from the data alone.

---

## Appendix — Evidence index (files read on the box)

- `~/tools/pipeline/unified-mcp/server.py` (all 17 tools; header :49-66; `_redamon_create_project` :710-720; `_redamon_import_triage` :750-786; `deepeye_scan` :1263; `pentagi_sweep` :1355; `shannon_whitebox` :1418; `strix_validate` :1485; `import_validated_findings` :1644; `redamon_triage` :1808; `redamon_fixpr` :1842; `hexstrike_tool` :1878, allowlist :1889; `generate_report` :1991; `mark_stage_done` :2079; `mark_stage_na` :2133)
- `~/tools/pipeline/target_credentials.py` (AUTH_AUDIT, `_cred_file_for`, `load_target_credentials`; cred files cited by name/perms/mtime only)
- `~/tools/pipeline/pipeline-run.mjs` (`applyEnvelope` :184; spawn args :253; no `--tools`, no `--stages`)
- `~/tools/pipeline/claude-run.mjs` (header :24-27; `ALLOWED_MCP_TOOLS` :118; system prompt :382; `--tools` :406; `applyEnvelope` :264)
- `~/tools/pipeline/verify_setup.sh`, `run_pipeline.py`, `test_unified_mcp.py`, `ports.json`, `stages_state.json`, `approvals.log`, `scope.txt`
- `~/tools/pipeline/AGENTS.md`, `README.md` (incl. :250 angr claim), `shared-endpoint.md`, `stages/*.md` (A, B, C, D, E, F, G, gvm_solo)
- `~/tools/pipeline/report/generate_report.py`, `verify_report.py`, `test_safety_net.py`
- `~/tools/deep-eye/config/config.yaml` (ai_providers :4-130 all `enabled: false`; `ai_provider: "none"` :134; `payload_generation.use_ai: false` :228; `evidence_summary.enabled: false` :415; `fp_replay.enabled: false` :421; `compliance.enabled: false` :433; `rag.enabled: false` :438; `ai_triage.enabled: false` :446; `ai_planner` :406-408; `enable_browser_use_ai: false` :544; `enable_cve_matching: false` :597; `mobile.use_ai: false` :621), `deep_eye.py` (:284, :298-300), `ai_providers/provider_manager.py` (:148-190), `core/scanner_engine.py` (:819, :868-874, :927-936), `core/ai_payload_generator.py:423`, `modules/ai_planner/planner.py:67`, `modules/ai_triage/triage.py:69`, `modules/ai_triage/bounty_writer.py:57`, `modules/evidence_summary/summarizer.py:42`, `modules/mobile_ai_chain/planner.py:40`, `modules/frida_mobile/tester.py:242`
- `~/tools/hexstrike-ai/hexstrike_server.py` (:3541 angr health check), angr import failure (`TypeError: 'CLexer' object is not callable`)
- `~/tools/redamon/.env` (internal tokens only), `redamon-gvm.log` (`/dev/tty` failure), absence of `.gvm-enabled`
- `~/tools/pipeline/runs/verification-20261128/` (only `VERIFICATION.md`, `deepeye-probe-report.json`, `deepeye-probe.log` — no generic checker)
- `~/tools/pipeline/findings.json` (counts only: 218 entries; 12 validated, 206 unvalidated; 154 with poc, 203 with url; 3 thin Stage A entries on 203.0.113.20)
- Local (home workspace): `~/workspace/user/files/career-ops-and-claude-code.md`, `~/workspace/user/files/claude-run.mjs`

*No credential/password/token value appears anywhere in this report. No file on the box was modified except this report. No MCP tool was called with `approved=true`. No scan, probe, VM, stack, or VPN change was made.*
