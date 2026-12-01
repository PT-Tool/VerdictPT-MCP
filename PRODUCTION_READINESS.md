# Verdict — production readiness (updated 2026-11-29, after code fixes)

## Verdict
Code-side blockers P1–P7 and T1–T7 are fixed and verified (21 suites, 0 failures, sequential run
on a copy of the merged tree). Pipeline is ready for a DRY RUN 1 (preflight, no traffic) once a human
approves it. It is NOT yet ready for a live run on 203.0.113.30 until decisions D-1 and D-2 below are made.
Each live step still needs its own per-run human approval (by design, not a backlog item).

## Verification (2026-11-29, merged tree, each suite run on its own)
| Suite | Pass/Fail |
|---|---|
| auth_gate | 10/0 |
| basic_auth | 19/0 |
| dryrun_fixes | 93/0 |
| end_of_run | 24/0 |
| envelope_cli | 18/0 |
| handshake | 28/0 |
| mcp_impl | 41/0 |
| p2_p3 | 23/0 |
| p4_p5 | 18/0 |
| phase1 | 71/0 |
| phase2 | 136/0 |
| phase3 | 127/0 |
| phase4 | 131/0 |
| phase5 | 93/0 |
| readiness_reports | 87/0 |
| readiness_server | 72/0 |
| reproduction | 16/0 |
| scopesmart | 37/0 |
| staleness | 13/0 |
| student_login_csrf | 20/0 |
| tls_probe | 7/0 |

Total: 1084 checks, 0 failures. Suites bind fixed loopback ports (test_scopesmart 8767,
test_dryrun_fixes 18767), so run them one at a time.

## Status of the original blockers
- **P1 approval gate — FIXED.** `run_config` now normalizes its action before the gate (a `RECORD`
  previously skipped approval). `redamon_recon_status`, `collaborator_callbacks`, `auth_verify`,
  `audit_finding`, `debate_finding` were already gated (the 07:30 note was stale). Read-only tools
  need no approval. NOT GATED by design (plan/session bookkeeping, no network, no findings or
  stage state): `add_guided_task`, `update_plan_task`, `record_session_event` — see D-4.
- **P2 stage order — ALREADY FIXED.** `stage_gate` checks every prior stage (E needs A–D).
- **P3 report lies — FIXED.** The generator computes run state before writing, `--require-terminal`
  exits 3 with nothing written, partial runs carry a banner. Server `generate_report` passes
  `--require-terminal`.
- **P4 silent data loss — FIXED.** A corrupt findings.json (and stage state, auth verification,
  paused completions) is never overwritten; the corrupt bytes are copied aside first.
- **P5 degraded / fail-open — FIXED.** Call sites exist in all four modules (the "zero call sites"
  claim was stale). Pause fence, pause gate and run lock now fail closed.
- **P6 stale evidence — FIXED, with a migration gap: see D-1.**
- **P7 coverage — FIXED.** nuclei runs with `-stats-json`; the executed count is measured, and
  loaded-but-unmeasured or under-100% coverage is recorded as partial. Gap: see D-1.
- **P8 auth never exercised — NEEDS HUMAN: see D-2.** The 07:30 note (no login prompts, no basic-auth
  file) is stale: files now exist for 203.0.113.30. Login has still never been exercised.

## Status of the test/docs items
- **T1 nikto expectation — ALREADY FIXED** (test_phase2 expects the format the installed binary emits).
- **T2 hardcoded /tmp — FIXED.** `tests/_harness.py` gives each suite its own temp dir. Residual:
  fixed-port suites must run one at a time (see above).
- **T3 disk_status top-level status — FIXED.** Reports `degraded` when the verdict is unknown.
- **T4 prove stage — FIXED.** Timeout ceiling is configurable (`VERDICT_PROVE_TIMEOUT_MAX`, default
  900, bounded 30–3600), prove-stage reason codes added, evidence-level taxonomy wired.
- **T5 nikto UPDATES — FIXED.** Every nikto config has `UPDATES=no`; the no-auth path uses a per-run
  overlay; the system config is untouched.
- **T6 docs — FIXED.** README and AGENTS.md now state 65 registered tools and the actual wiring.
  Policy and approval text unchanged.
- **T7 corrupt-file handling — FIXED for the degraded, env, TLS, nikto-probe and generator-input reads.**
  Remaining unrecorded handlers return the error to the caller or are read-only display fallbacks.

## Test fixture changes made in this pass (intentional, not a weakening)
P6 and P7 deliberately changed what counts as evidence. Two fixture sets encoded the old rules:
- `tests/test_dryrun_fixes.py` and `tests/test_mcp_impl.py`: seeded run and manifest records had no
  timestamp or a 2026-11-27/29 timestamp, so they fell outside the current run. The fixtures now
  backdate scope.txt by one hour and stamp their records one minute ago, the way the real tools do.
  The full-run manifest row now includes `requests_planned` and `requests_completed`.
- Pre-edit copies are in the session scratchpad (`fixture-pre/`).
The P6 and P7 rules themselves are still covered by `tests/test_readiness_server.py`.

## Human decisions still pending
- **D-1 Legacy records on the live target (203.0.113.30).** All 353 findings were written before
  the P6 fix and have no timestamp, so they never count as current-run evidence. The live Stage C
  manifest row (11586 templates) predates P7 and has no executed-request stats, so re-checking Stage C
  reports partial coverage. Stage states already marked done are not rewritten. Options:
  (a) keep the strict rule and re-run the affected stages (live traffic, needs approval each step);
  (b) a one-time migration that stamps legacy records with a provenance marker. (b) asserts timing
  nobody can verify, so only choose it if you can vouch for when those records were created.
- **D-2 Login prompts and credentials (P8/D1).** Basic-auth credentials and 12 app-account entries
  exist for 203.0.113.30 (0600 files, values never printed here). Login prompts exist for all 12 roles,
  and learned login steps exist for 12 roles. AGENTS.md requires prompts to be human-written; their
  provenance is unverified. The credentials have never been tested since they were written. Needs:
  confirm the prompts are yours, then approve `auth_verify` (a live login) to test them.
- **D-3 DRY RUN 1 approval (D2).** Preflight with no traffic. Not started; needs your per-run approval.
- **D-4 Ungated bookkeeping writes.** `add_guided_task`, `update_plan_task`, `record_session_event`
  write plan/session state without an approval gate. Confirm that is acceptable, or gate them.
- **D-5 Cleanup.** Old `/tmp/test-*` directories from earlier runs are still on disk, not deleted.
  The approvals.log line at 15:31 (`prune_build_cache` PROPOSED, source unidentified) is kept as an
  audit record. Nothing was executed; the build cache is 0B.

## Known residuals (not blocking)
- `degraded.py` falls back to the live verdict directory when `PIPELINE_DIR` is unset, matching the
  server default. Tests always set a temp `PIPELINE_DIR`.
- `prune_build_cache` and the other maintenance tools were not exercised with approval.

## Workflow once a target is assigned (summary)
add_scope_target → (credentials served only for the in-scope host, fresh after scope change) →
auth_verify (preflight; live login) → A redamon_recon → B deepeye_scan → C hexstrike_tool +
deterministic_probe (console-driven) → D shannon_whitebox (N/A unless source + staging URL) →
E prove/validate/import/revalidate → F triage_findings → G draft_fixpr → R generate_report.
Each executing step needs approved=true; the MCP itself has no confirmation prompt — the runner
scripts add it.

## Research notes (official sources, corrections)
- Microsoft Perception: three agent groups (red/blue/green); "100+ auditor agents" not confirmed on product pages.
- AWS Continuum: job statuses (PAUSING/PAUSED/STOPPED/FAILED/COMPLETED); "Completed at task-hours budget";
  credential test outcomes Success/Failed/Timed out/Unverified; no documented stalled status or heartbeat.
- CVE Bench 92.5% / 80%: unconfirmed.
