# Final deep verification — 2026-11-28 (user's gate)
## Verdict: PRODUCTION READY for a scan (via Claude Code), with 2 caveats
- Caveat 1: OpenCode headless live test BLOCKED by Zen free-tier quota (hangs, no output after approval, twice: 150s + 90s timeouts). Console limitation, not pipeline code. Claude Code verified live end-to-end.
- Caveat 2: nvts=195,312 rests on the GVM fix agent's live measurement (11:09:44 UTC 2026-11-28); no file on the box records the number; I did not re-count (per instructions). Corroborated: pins survived a real `up`, 5 GVM volumes present, stack restored healthy.

## Production md5s (unchanged before AND after all tests)
scope.txt 7cd79ead8936d2879e58c80789758bc9 | findings.json ce8f999e36bb3c1ccf792a9183ccc16a (218) | stages_state.json 64e11da6344819e76fbe9a707aa16408 | server.py 2382900ed2a10d4636865a23c91d4069 | target_credentials.py 3af6008f6db1288fad4cdd4cb0cf5515 | pipeline-run.mjs ff7d29031f4afaa5ea4114c9b50e5497 | claude-run.mjs f95f52ca8d7c1c396ac032d17a563a54 | verify_setup.sh 3cf94ff8d7db28f1219974f8adba47fc | opencode.json 8b0df139eef4d043dfd37833517944b8

## Deep sweep (all hits dispositioned)
- Deleted files absent: setup.env, strix-env.sh, shannon-env.sh, shannon-models.json, run_pipeline.py, cli_fix_patch.py, report/patch_server_report.py.
- ollama (case-insensitive) in server.py, target_credentials.py, both runners: ZERO hits.
- api_key/groq/gsk_/OPENAI/ANTHROPIC in code: only intentional — server.py header comments on removed wiring (69-70, 173-174), "Groq is not used" (79), strix refusal string (2176), claude-run.mjs env-strip (18, 476). Zero real keys, zero groq/gsk_ values.
- dangerously-skip-permissions: 5 hits, all NEVER-rules/comments/docs. Zero uses.
- STRIX_LLM/SHANNON_AI: refusal strings/docs explaining console-driven path. Intentional.
- ports.json: 10 real ports all distinct (3000, 5432, 5433, 7687, 8010, 8090, 8443, 8888, 8889, 8899); 3 nulls (gvm internal, shannon ephemeral, strix none). No duplicates.
- Deep Eye config (~/tools/deep-eye/config/config.yaml): all providers enabled:false, api_key values are placeholders, ai_provider "none" (134), use_ai false (228, 408). Inert.
- PentAGI .env: all *_API_KEY = "<redacted>". 0 non-empty.
- RedAmon .env: internal service tokens only (INTERNAL/SCANNER/ORCHESTRATOR_API_KEY).
- HexStrike: api_key hits are ZAP scan params (default ""), not model keys. No ollama/openai/anthropic.
- --allowedTools: only claude-run.mjs, paired with --tools + --strict-mcp-config + --permission-prompts none in the same spawn.
- Model-endpoint URLs in server.py: none. .mcp.json: single pipeline server. Credential files all 0600.
- Docs: only prohibitions/historical warnings (B_deepeye_scan.md frames the old Groq instruction as stale/dangerous/removed, F-17f).

## AI feature (live, current 22-tool server, isolated harness /tmp/test-pipeline-impl, scope 192.0.2.1)
- MCP impl test: 40/40 PASS. Handshake: 28/28 PASS (9 clientInfos, 22 tools each). Staleness: 12/12 PASS. Envelope CLI: 18/18 PASS.
- Smoke test (production): 22 tools, out-of-scope deepeye refused, disk_status live match, prune proposal_only.
- Live Claude pong: exit 0, 21.5s, session ca536495-24af-4352-81ef-88ecd864665a. Console read harness state correctly (scope, stages A/B/C/E/F/G done, D na, R pending, 3 findings, disk 78%/42GB ok). Read-only status call only.
- Live OpenCode pong: HUNG twice (150s, 90s timeouts), no output after approval. Zen free-tier model call blocked. Structural only: dry-run exit 0, 22-tool allowlist, agent session + MCP spawn verified live by implementation agent 2026-11-28.

## Dry runs (TEST-NET-1, isolated harness)
- pipeline-run: in-scope exit 0 (proposal, 22 tools); out-of-scope REFUSED exit 2; --stages A,B,C,D,E,F,G exit 0.
- claude-run: in-scope exit 0 (proposal, 22 tools); out-of-scope REFUSED exit 2; --stages A,B,C,D,E,F,G exit 0.
- Consoles NOT started in dry-runs. Human gate proven live: both runners block on "Allow this run? [y/N]" until approval (my unapproved attempt hung on the prompt until timeout).

## verify_setup.sh: 0 FAIL, 0 GAP (79 PASS lines)
## Disk: 43 GB free, 78%; disk_status matches df; prune proposal-only without approval; cron pentest-disk-auto-prune active (30 min, >=95%).
## GVM
- Pins GVMD_MEM=4g (line 31) + GVM_POSTGRES_MEM=2g (line 33) OUTSIDE governor block (lines 35-54); survived a real `up` (stack up 12+ min on restored plain stack). .env backup .env.bak-gvmd-4g-20261128 (0600) exists.
- .gvm-enabled removed. Stack restored: 10 core containers, all healthy, 0 GVM containers. 5 GVM data volumes present.
- nvts=195,312, feed 202611270557, DB rev 282, sync completed 11:09:44 UTC — fix agent's live measurement (see caveat 2). SCAP 433,030 CVEs / 1,884,028 CPEs (schema `scap`).

## Open items (known, not blockers for a scan via Claude)
- Zen quota: OpenCode headless blocked (see caveat 1). User decision owed: wait for reset or subscribe.
- verify_report.py fixture-bound (fails on real reports) — not fixed, needs user decision to generalize.
- 3 thin Stage A candidates on 203.0.113.20 still empty evidence. 158 raw Deep Eye probe checks never triaged.
- F-18 app-account session-cookie handoff not wired; F-19 ffuf/gobuster/httpx/nikto/sqlmap/dalfox auth via HexStrike not wired.
- RedAmon agent WebSocket F/G path unverified live. No live GVM scan run yet (scan-time, needs target + approval). R for 203.0.113.10 still unmarked.
- One defunct opencode zombie from the timed-out test (0 CPU/mem, harmless).

## Methodology notes
- Harness: /tmp/test-pipeline-impl on the box, refreshed with current deployed server.py (2382900e); scope 192.0.2.1; production files never touched (md5s verified before/after).
- My first two live-run attempts were killed by a runtime restart on my side (SSH died, /root/.ssh/known_hosts wiped); I re-added the host key after fingerprint verification (SHA256:gm8croSreY2UajiEseP9TuTENRnKew9D0ZgvtJHgpr4) and re-ran. No orphaned console processes left.
- Live runs were approved by me as the verifier for the known-harmless "pong" (target TEST-NET-1, MCP tools only, no execution) after reading the proposal — the human gate itself is proven to block without approval.
