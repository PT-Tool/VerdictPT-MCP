# Verification — auth fix + nuclei timeout + report gaps (2026-11-28, agent 01d689cc)

Target in scope: 203.0.113.10 (unchanged). findings.json: 40 entries (untouched).
Stages: A/B/C/E done, D/F/G na, R pending (R NOT marked — needs user approval in console).

## FIX 1 — generic auth (target_credentials.py, NEW, 0600)
- Credential store: 0600 files `.target-basic-auth.env` (BASIC_AUTH_USER/PASS) and
  `.target-app-accounts.env` (12 APP_<ROLE> = email:password). Served only for a target
  in scope.txt; values never logged/printed. Per-target files take precedence over shared.
- Delivery is config-file-only (never on a command line): Deep Eye gets a per-run config
  overlay (custom_headers Authorization) deleted after the run; nuclei gets a temp config
  with a `header:` entry, also deleted. No values in logs/approvals.log/error messages.
- Wired: Deep Eye, nuclei. RedAmon already credential-aware (own stored admin login).
  NOT wired: ffuf/gobuster/httpx/nikto/sqlmap/dalfox via HexStrike (auth only via -H,
  which the HexStrike server logs). Strix/Shannon/PentAGI: unavailable_no_model.
  App-account session-cookie handoff: not wired yet (next step, needs user decision).
- Deep Eye auth probe (VERIFIED): HTTPClient probe — no-auth root = 401; with overlay
  header = 200 (2034 bytes, app content); /api/ = 404 (app answering, past basic-auth).
  Bounded live run (timeout 300, pid 551289, 19:57:43 UTC): 1m56s, crawled only 1 URL
  (JS SPA, no static links — Deep Eye cannot discover its routes), 158 raw checks
  (6 critical, 19 high, 118 medium, 1 low, 14 info). RAW, NOT imported into
  findings.json. Probe report: runs/verification-20261128/deepeye-probe-report.json
  (94,900 B); log: runs/verification-20261128/deepeye-probe.log (148 lines).
  Limitation: auth is fixed, but SPA route discovery still needs the console's
  JS-bundle route mapping.
- Nuclei config mechanism verified: config file had exactly 1 `header:` line
  (redacted `Basic ***`); `nuclei -config <file> -h` rc=0 (config parses). Temp config
  file deleted after verification.

## FIX 2 — nuclei timeout (hexstrike_server.py COMMAND_TIMEOUT 300 -> 1800s; MCP client 1200 -> 1900s)
- Diagnosis: HexStrike server capped commands at 300s; the console's broad runs were
  direct Bash calls with `timeout 280` / `timeout 900` wrappers (killed, 0 lines written).
  Full ~14k-template run at gentle rate exceeds 280-300s. No kill/timeout in
  hexstrike-server.log; only HexStrike-logged nuclei runs were DVWA broad (24.5s) and
  13.206 tagged (2.28s, 0 matches).
- Broad re-run (VERIFIED): pid 548660, started 19:54:26 UTC, `timeout 1700 nuclei
  -config <auth config> -u http://203.0.113.10 -severity low,medium,high,critical
  -rl 100 -c 25 -timeout 10 -silent -nc -duc -jsonl -o runs/nuclei-broad-verify.jsonl`.
  Ran ~9 min, exited on its own before the 1700s wrapper (no kill), 0 findings lines.
  Result: completed with 0 findings (nuclei templates do not cover app-logic issues
  like BOLA — the console's custom probing remains the coverage there).
- Smoke-test caveat: a `-tags misconfig` smoke run with a 150s timeout was killed
  (rc=124) — the tagged subset alone exceeds 150s with auth (200s instead of 401s).
  Performance observation, not a config failure; the full broad run is the verification.
- HexStrike restart: first attempt killed the old server (pid 468497) but the pkill -f
  pattern matched the invoking shell and the restart never ran (server left down).
  Restarted cleanly afterwards: /health = healthy (uptime 0s), log shows
  "Command Timeout: 1800s" — new timeout is live.

## FIX 3 — report gaps
- generate_report.py: `--target` now FILTERS findings.json by target (host-based
  matching); per-target queue files `revalidation_queue_<target>.json`.
  run_pipeline.py reads the per-target queue (legacy fallback kept).
- Reports regenerated 2026-11-27 19:58 UTC (`--date 2026-11-27`, fixed filter):
  - report_10_49_187_82_20261127.html — 197,924 B, 3 validated + 25 unvalidated = 28,
    HIGH, 5.5d, 28 PoC boxes, 28 unique vuln IDs, queue 25 entries.
  - report_13_232_64_185_20261127.html — 41,389 B, 2 validated + 3 unvalidated = 5,
    HIGH, 3.5d, 5 PoC boxes, 5 IDs, queue 3 entries. (3 no-proof PoC boxes: Stage A
    recon candidates recorded with empty evidence — generator refuses to fabricate.)
  - report_13_206_190_44_20261127.html — 76,868 B, 7 validated + 0 unvalidated = 7,
    HIGH, 13.0d, 7 PoC boxes, 7 IDs, queue 0 entries.
  DVWA and 13.206 sizes exactly match the previously verified files. Stale legacy
  revalidation_queue.json deleted (superseded by per-target files).
- Verification: test_safety_net.py ALL PASSED (rc=0). Generic checker (HTML-unescaped,
  counts from findings.json) passes on all three: counts, PoC boxes == total, unique
  IDs == total, copy buttons == 2x findings, no template data leaked, validated in §3,
  unvalidated in §4.
- verify_report.py is FIXTURE-BOUND by design: it hardcodes the sample report
  (2 validated, 1 unvalidated, 7.0d, CRITICAL) and FAILS/crashes on any real report.
  Not a report defect. Generalizing it is a follow-up (needs user decision).

## Final verification (2026-11-27 ~20:06 UTC)
- verify_setup.sh: RESULT 0 FAIL, 0 GAP (incl. new checks: target_credentials compiles,
  server.py imports it, HexStrike timeout 1800s, report filter, per-target queues,
  credential files 0600).
- MCP smoke test (test_unified_mcp.py): 17 tools listed, MISSING: none;
  pipeline_status ok, findings_count 40, scope [203.0.113.10], R pending;
  deepeye_scan proposal for example.com correctly refused (out of scope).
- py_compile: server.py, target_credentials.py, generate_report.py, run_pipeline.py,
  hexstrike_server.py all OK. verify_setup.sh syntax OK. Both runners node --check OK.
- All edited .py files compile; AGENTS.md + README.md updated.
- Backups: ~/tools/pipeline-backups/ suffix 2026-11-28-auth-fix (7 files).

## Deliberately NOT done
- No stage marked done/na; no MCP tool called with approved=true; findings.json never
  written directly; scope.txt untouched; no reports deleted; VM/RedAmon stack/VPN
  never started or stopped. Probe/nuclei results live only in verification files for
  the console to import via the approved MCP import tool.

## Needs user decision
- Generalize verify_report.py for real reports (currently fixture-bound).
- Wire app-account login / session-cookie handoff (Deep Eye auth_session role store).
- Enrich the 3 thin Stage A recon candidates on 203.0.113.20 (empty evidence).
- Confirm the broad nuclei 0-findings result stands (console custom probing is the
  app-logic coverage).
