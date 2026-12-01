# Verdict: tools and workflow when a target is assigned

Checked against the live code on 2026-11-29 (tool count reconciled 2026-12-01): `unified-mcp/server.py` registers **67 MCP tools**.
The full suite (27 suites, 1493 checks) passes on the same tree. Nothing here has been run against a
live target: the only targets used are local 127.0.0.1 fixtures.

## 1. Gating rules (apply to every tool below)

- **Proposal first.** Any executing tool called with `approved=false` (the default) returns a proposal
  and sends nothing. It runs only with `approved=true`, after you have read the proposal.
- **Scope.** A target must be in `scope.txt`. The scope check uses one parser (`_target_parts`): it
  refuses userinfo (`@`), and it refuses shell operators in the target and in `extra_args`.
- **Stage order.** Stage X executes only when every earlier stage is `done` or `na`
  (order A → B → C → D → E → F → G → R). Proposals are never blocked by this gate.
- **Authenticated stages.** Stages A, B, C and E send traffic as the target user. They are refused unless
  `auth_verify` has succeeded in the current run (the A2 gate, kept as decided).
- **Approval is per run.** It is never reused for another target.

## 2. Tool list

Kind: **G** = executing, approval-gated · **R** = read-only · **B** = bookkeeping that writes state
(see section 4).

| Area | Tool | Kind | Purpose |
|---|---|---|---|
| Scope | `add_scope_target` | G | Replace the scope target (only a target you named in chat) |
| Scope | `remove_scope_target` | G | Remove a target when a lab ends |
| Scope | `classify_scope_domain` | G | Record Target / Accessible / Out-of-scope for a domain |
| Scope | `get_scope_classification` | R | Show the classification |
| Scope | `verify_domain` | R | Ownership check for one URL before active traffic |
| Auth | `auth_verify` | G | Preflight login for every stored credential (named outcomes) |
| Auth | `auth_status` | R | Per-credential state for the current run |
| Auth | `mfa_submit_code` | G | Submit the one-time code for an email-MFA login waiting for input |
| Run | `dry_run` | R* | Preflight: tool registration, scope, plan timeouts, checkpoint writable |
| Run | `start_run` | G | Start a run (playbook input contract) |
| Run | `pause_run` / `resume_run` | G | Pause at a stage boundary; resume with the same run ID (version +1) |
| Run | `wait_for_stage_terminal` | R | Poll a stage to a terminal state (watchdog) |
| Run | `velocity_status` | R | Request-rate ledger per stage |
| Run | `usage_dashboard` | R | Per-run requests, wall time, cost |
| Run | `end_of_run` / `end_of_run_action` | R / G | Summary when all stages are terminal; clear credentials, retest, etc. |
| Run | `cleanup_run` | G | List leftover temp files and containers (not silently skipped) |
| Plan | `generate_plan` | G | Contextual test plan from the context graph |
| Plan | `update_plan_task` | **B** | Change one plan task's status (writes the plan file) |
| Plan | `add_guided_task` | **B** | Add a guided task (writes the plan file) |
| Context | `build_context_graph` | G | Per-target context JSON (endpoints, auth flows, trust boundaries; OpenAPI optional) |
| Context | `generate_threat_model` | G | STRIDE threat model from docs or code |
| Session | `get_session_record` | R | Immutable process log, hash-chain checked |
| Session | `record_session_event` | **B** | Append a process-log event (writes the session record) |
| Stage A | `redamon_recon` | G | RedAmon deterministic recon (needs RedAmon running) |
| Stage A | `redamon_recon_status` | R | Poll a RedAmon run (the `approved` parameter is unused) |
| Stage A | `gvm_solo` | G | GVM (Greenbone) network/service scan, solo (170k+ checks) |
| Stage B | `deepeye_scan` | G | Deep Eye scan; output is unvalidated candidates |
| Stage C | `hexstrike_tool` | G | Pass-through to the HexStrike tools (nuclei, ffuf, sqlmap, dalfox, nikto and others) |
| Stage C | `deterministic_probe` | G | Scoped HTTP probe; session-expiry handling and re-login run after the gate |
| Stage C | `mint_collaborator_token` / `collaborator_callbacks` | G / R | Out-of-band callback token and callback record |
| Stage C | `pentagi_sweep` | G | **Unavailable** (no model); returns a named refusal |
| Stage D | `shannon_whitebox` | G | **Unavailable** (no model); D is N/A without source + staging URL |
| Stage E | `strix_validate` | G | **Unavailable** (no model); E is console-driven |
| Stage E | `audit_finding` / `debate_finding` | G | Specialist auditor and debater bookkeeping |
| Stage E | `prove_finding` | G | Prove stage: runs a PoC under a budget and a 10-code failure taxonomy |
| Stage E | `validate_finding` | G | Three-layer validation (deterministic first; LLM optional) |
| Stage E | `import_validated_findings` | G | Import proven findings, subject to the PoC policy (refuses the whole batch on a violation) |
| Stage E | `revalidate_finding` / `diff_scan` | G | Re-run a finding; diff scan after a fix |
| Stage E | `retest_previous_findings` / `get_evidence_package` | R / R* | Retest-first list; per-finding evidence package (writes a file) |
| Stage F | `triage_findings` | G | Console triage (records the triage count the report reconciles) |
| Stage F | `redamon_triage` | G | RedAmon CypherFix triage (manual alternative) |
| Stage F | `prioritize_findings` / `build_attack_paths` | G | Rank by reachability, exploitability, asset; chain into attack paths |
| Stage F | `dedup_findings` | R | Patch-based dedup analysis |
| Stage F | `close_finding` / `record_personalization` | G | Close a finding only when its latest revalidation says fixed; learn from a human edit |
| Stage G | `draft_fixpr` / `build_fix_package` | G | Fix-PR draft or downloadable diff carrying the evidence |
| Stage G | `redamon_fixpr` | G | RedAmon CodeFix PR (manual alternative; opens a GitHub PR) |
| Stage G | `record_shield` / `retire_shield` / `list_shields` | G / G / R | Shield before patch, as an explicit human choice |
| Report | `generate_report` | G | HTML report; refuses unless the run is terminal-complete |
| Gate | `mark_stage_done` / `mark_stage_na` | G | Record a stage done or N/A (needs the stage's evidence; N/A needs a reason) |
| Findings | `get_findings` | R | Findings from findings.json |
| Findings | `record_reproduction` | G | Reproduction steps for one unvalidated candidate |
| Findings | `run_config` | G | Record the run seed and consolidation (R16) |
| Maintenance | `verdict_status` | R | Stage readiness, disk, RAM, findings count |
| Maintenance | `disk_status` | R | Live disk and Docker usage |
| Maintenance | `prune_build_cache` | G | Delete Docker build cache only (no images, containers or volumes) |

R* = read-only by intent, but it writes a checkpoint probe file and a run-config record (section 4).

## 3. Workflow when a target is assigned

Preconditions: `bash verify_setup.sh` reports 0 FAIL. For stage A, RedAmon must be running
(`redamon.sh up`). The HexStrike server must be running for stage C tools.

1. **Name the target in chat.** Call `add_scope_target`; it returns a proposal showing the new target
   and the old one it removes. Approve it, and `scope.txt` holds only that target. Stored credentials
   move to the per-target files.
2. **Classify and verify ownership.** `classify_scope_domain` (Target / Accessible / Out-of-scope), and
   `verify_domain` before any active traffic.
3. **Preflight (dry-run rung 1).** `dry_run`: 67 tools registered, scope valid, plan timeouts, checkpoint
   writable. No attack traffic.
4. **Auth (dry-run rung 2).** `auth_verify` with approval. Each credential gets a named outcome:
   Success, Failed(reason), Timed out, or Unverified. A captcha page ends as
   `Failed(captcha-challenge-present)` and is never solved. Email MFA: with a mailbox configured the code
   is read from it; without one, the run waits with `mfa-code-required` and you submit the code with
   `mfa_submit_code`, approved. `auth_status` shows the state.
5. **Start the run.** `start_run` checks the playbook input contract (every required tool set up);
   `generate_plan` (approved) builds the plan from the context graph.
6. **Stage A.** `redamon_recon` (approved), then poll with `redamon_recon_status`. Mark A done.
7. **Stage B.** `deepeye_scan` (approved). Mark B done.
8. **Stage C.** `mint_collaborator_token` if needed; `hexstrike_tool` for the sweep (nuclei, ffuf, sqlmap,
   dalfox, nikto and others) and `deterministic_probe` for scoped requests. Mark C done. It needs sweep
   evidence and nuclei's executed-request count (`-stats-json`). A sweep that is only planned is partial.
9. **Stage D.** Mark D N/A with a reason (`mark_stage_na`), because there is no source + staging URL.
10. **Stage E.** `validate_finding` and `prove_finding` (budgeted, with the failure taxonomy),
    `revalidate_finding` for anything already fixed, then `import_validated_findings` (the PoC policy
    refuses a batch that breaks it). Mark E done.
11. **Stage F.** `triage_findings` (records the triage count), then `prioritize_findings`,
    `build_attack_paths` and `dedup_findings`. Mark F done.
12. **Stage G.** `draft_fixpr` or `build_fix_package` (the PR body carries the evidence; a public repo gets
    a diff, never a PR). `record_shield` only when you choose it. Mark G done.
13. **Report.** `generate_report` refuses unless the run is terminal-complete, and the counts reconcile
    (R15). Section 4.0 shows unvalidated candidates labelled as such. `end_of_run` summarises, and
    `end_of_run_action` clears credentials or starts a retest.

At any point: `pause_run` stops at the next stage boundary; `resume_run` continues with the same run ID;
`wait_for_stage_terminal`, `velocity_status` and `usage_dashboard` show progress.

## 4. Known issues in this list

1. **Three bookkeeping tools write state without an approval gate:** `update_plan_task`,
   `add_guided_task`, `record_session_event`. This is open decision D-4. The fix is to gate them.
2. **`dry_run` is labelled read-only but writes.** It creates and deletes a checkpoint probe file in the
   pipeline directory and records a run config under `dry-run-test`. Gate it, or write only to a temp dir.
3. **`get_evidence_package` writes a file** and is labelled read-only.
4. **`redamon_recon_status` accepts `approved` and ignores it.** It only reads status.
5. **`stage_gate_refusal` is defined twice** with identical bodies. Harmless, but remove one.

## 5. What is not built or not verified

- Not built: `threat_intel_candidates` tool; `record_benign_check` tool (a finding is closed as fixed only
  after a benign replay); `reserve_velocity` (one atomic reservation); prove-budget wiring in the prove
  path; `gated_view` and `coverage_matrix` wiring in `get_findings` and the report.
- Partial: R3 stall check runs on each status call, not in the background; R4 pause takes effect at stage
  boundaries only; R6 per-tool two-tier timeouts are not defined; findings append still rewrites the whole
  file (slow above about 50k findings).
- Mailbox MFA: tested against a local fake IMAP server only. No real mailbox, no real IMAP TLS.
  Temp-mail.io's terms restrict its data to its own products, so no reader is built for it; YOPmail's
  terms are unclear.
- Stages C, D and E: Strix, Shannon and PentAGI return `unavailable_no_model`, so the console does that work.
- Live targets: nothing has been run against one. HTTP and HTTPS are exercised only on 127.0.0.1 fixtures.
