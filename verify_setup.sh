#!/usr/bin/env bash
# verify_setup.sh -- setup-time activation check (2026-11-27 strip-out).
# Proves every pipeline integration is active WITHOUT running anything
# against a target. Usage: bash ~/tools/verdict/verify_setup.sh
# Exit code = number of FAILs (0 = all critical checks pass).
#
# DECIDED 2026-11-27: NO per-tool model, NO shared model endpoint.
# The console is the only brain; tools run deterministic CLI/API modes.
# Ollama is NOT used by this pipeline (removed 2026-11-27, user decision) -- this script must
# NOT fail when Ollama is absent. Strix / Shannon / PentAGI honestly
# return unavailable_no_model; this script verifies THAT state.
set -u
PIPE="$HOME/tools/verdict"
# Non-interactive ssh shells do not source .bashrc, so ~/.local/bin is
# NOT on PATH by default -- add it (all user-local tools live there).
export PATH="$HOME/.local/bin:$HOME/.local/node22/bin:$HOME/.local/go/bin:$HOME/go/bin:$PATH"
FAIL=0; GAP=0
ok()   { echo "PASS: $1"; }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
gap()  { echo "GAP:  $1"; GAP=$((GAP+1)); }
note() { echo "NOTE: $1"; }

# --- Ports registry: single source of truth, no duplicates ---
python3 -c "import json; json.load(open('$PIPE/ports.json'))" 2>/dev/null \
  && ok "ports.json parses" || bad "ports.json missing/unparsable"
python3 - "$PIPE/ports.json" << 'EOF' 2>/dev/null && ok "ports.json: no duplicate port numbers" || bad "ports.json has duplicate port numbers"
import json, sys
from collections import Counter
ports = [v["port"] for v in json.load(open(sys.argv[1]))["ports"].values() if isinstance(v, dict) and v.get("port") is not None]
dups = [p for p, c in Counter(ports).items() if c > 1]
sys.exit(1 if dups else 0)
EOF

# --- No model wiring anywhere (the strip-out) ---
[ -f "$PIPE/setup.env" ] && bad "setup.env still exists -- it was removed 2026-11-27 (no per-tool model wiring)" || ok "setup.env gone (no per-tool model wiring)"
grep -q "_load_setup_env\|SETUP_ENV_FILE" "$PIPE/unified-mcp/server.py" \
  && bad "server.py still loads a model env file" || ok "server.py loads no model env file"
# 2026-12-01 amendment: Strix routes through a headless claude-code backend
# with NO model name -- the console's /model choice applies. STRIX_LLM must
# therefore be exactly 'claude-code/' (never a concrete model name, which
# would be the prohibited per-tool-model pattern).
if grep -q "STRIX_LLM=" "$PIPE/unified-mcp/server.py"; then
  grep -q "STRIX_LLM=claude-code/" "$PIPE/unified-mcp/server.py" \
    && ok "server.py STRIX_LLM is claude-code/ (headless backend, no model name)" \
    || bad "server.py STRIX_LLM is set to a model name (must be claude-code/)"
else
  ok "server.py sets no STRIX_LLM"
fi
for f in "$PIPE/strix-env.sh" "$PIPE/shannon-env.sh" "$PIPE/shannon-models.json"; do
  [ -f "$f" ] && bad "removed file still present: $f" || ok "removed: $(basename "$f")"
done
grep -q "OLLAMA_SERVER_URL\|OLLAMA_SERVER_MODEL" "$HOME/tools/pentagi/.env" \
  && bad "PentAGI .env still has Ollama wiring" || ok "PentAGI .env: no Ollama wiring"

# --- Ollama: not used, never a FAIL ---
if curl -fs -m 5 http://127.0.0.1:11434/api/tags 2>/dev/null | grep -q deepseek-r1:7b; then
  note "Ollama up on 127.0.0.1:11434 (not used by the pipeline -- the connected console is the brain)"
else note "Ollama not running (expected -- not used by the pipeline)"; fi

# --- Deep Eye (deterministic CLI, no AI at all) ---
grep -q "use_ai: false" "$HOME/tools/deep-eye/config/config.yaml" \
  && ok "Deep Eye config: payload_generation.use_ai=false (deterministic)" \
  || bad "Deep Eye config still has AI payload generation on"
grep -q 'ai_provider: "none"' "$HOME/tools/deep-eye/config/config.yaml" \
  && ok "Deep Eye config: ai_provider none (no AI provider enabled)" \
  || bad "Deep Eye config still names an AI provider"
"$HOME/tools/deep-eye/.deep-venv/bin/python" "$HOME/tools/deep-eye/deep_eye.py" --help >/dev/null 2>&1 \
  && ok "Deep Eye CLI --help works" || bad "Deep Eye CLI --help failed"

# --- Strix: binary + sandbox image present, honestly model-free ---
[ -x "$HOME/.strix/bin/strix" ] && ok "Strix binary present ($("$HOME/.strix/bin/strix" --version 2>/dev/null | head -1))" || bad "Strix binary missing"
docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -q "ghcr.io/usestrix/strix-sandbox:1.4.1" \
  && ok "Strix sandbox image present" || gap "Strix sandbox image missing (docker pull ghcr.io/usestrix/strix-sandbox:1.4.1)"
# Post-2026-12-01: Strix routes through the console shim (claude-code/), not a direct model key.
# The old "STRIX_LLM is not set" refusal no longer fires; verify the shim is wired instead.
grep -q "STRIX_LLM.*claude-code" "$PIPE/unified-mcp/server.py" \
  && ok "Strix wired to console shim (STRIX_LLM=claude-code/, amendment 2026-12-01)" \
  || bad "Strix not wired to console shim -- check STRIX_LLM in server.py"

# --- Shannon: CLI responds, honestly credential-free ---
[ -f "$PIPE/shannon-models.json" ] && bad "shannon-models.json still exists (removed)" || ok "shannon-models.json removed"
timeout 60 npx --yes @keygraph/shannon@latest version >/dev/null 2>&1 \
  && ok "Shannon CLI responds" || gap "Shannon CLI version check failed/timed out"
mkdir -p /tmp/shannon-probe-repo && printf 'print("hello")\n' > /tmp/shannon-probe-repo/app.py
if timeout 150 env -u SHANNON_AI_MODEL -u SHANNON_AI_API_KEY npx --yes @keygraph/shannon@latest start -u http://127.0.0.1:9 -r /tmp/shannon-probe-repo --validate-model -o /tmp/shannon-probe-out 2>&1 | grep -q "No credentials configured"; then
  ok "Shannon honestly refuses without credentials (unavailable_no_model)"
else bad "Shannon did NOT refuse cleanly without credentials -- check it by hand"; fi

# --- PentAGI: images present, distinct port, admin + token stored ---
docker images --format '{{.Repository}}' 2>/dev/null | grep -q "vxcontrol/pentagi" \
  && ok "PentAGI image present" || bad "PentAGI image missing"
grep -q "^PGVECTOR_LISTEN_PORT=5433" "$HOME/tools/pentagi/.env" \
  && ok "PentAGI postgres on its own host port 5433" || bad "PentAGI postgres port not 5433 in .env"
[ -f "$PIPE/.pentagi-admin.env" ] && [ "$(stat -c %a "$PIPE/.pentagi-admin.env")" = "600" ] \
  && ok "PentAGI admin credentials stored (0600, values never printed)" \
  || gap "PentAGI admin not created yet -- one-time: bash $PIPE/pentagi_admin_setup.sh (needs stack up)"
[ -f "$PIPE/.pentagi-token.env" ] && [ "$(stat -c %a "$PIPE/.pentagi-token.env")" = "600" ] \
  && ok "PentAGI API token stored in .pentagi-token.env (0600, value never printed)" \
  || gap "PentAGI API token not in .pentagi-token.env -- one-time: bash $PIPE/pentagi_token_setup.sh (needs stack up + admin login)"
docker compose -f "$HOME/tools/pentagi/docker-compose.yml" config -q 2>/dev/null \
  && ok "PentAGI compose config parses (no Ollama vars)" || bad "PentAGI compose config fails to parse"

# --- console shim: auto-install/sync if missing or outdated ---
# The shim routes to whichever console is currently connected (auto-detected
# from runtime/console.json, written live by the MCP server on every connect).
# No manual console selection is needed: the shim always uses the live console.
if sh "$PIPE/install/console-shim.sh" --check >/dev/null 2>&1; then
  ok "console shim installed ($HOME/.local/share/verdict/console-bin/claude)"
elif sh "$PIPE/install/console-shim.sh" >/dev/null 2>&1; then
  ok "console shim auto-synced ($HOME/.local/share/verdict/console-bin/claude)"
else
  bad "console shim auto-install failed -- run: sh $PIPE/install/console-shim.sh"
fi
for b in claude opencode cmd; do
  case "$b" in
    claude) command -v claude >/dev/null 2>&1 || [ -x "$HOME/.local/bin/claude" ] ;;
    opencode) [ -x "$HOME/.opencode/bin/opencode" ] || command -v opencode >/dev/null 2>&1 ;;
    cmd) [ -x "$HOME/.local/node22/bin/cmd" ] || command -v cmd >/dev/null 2>&1 ;;
  esac && ok "console binary present: $b" || gap "console binary missing: $b"
done
# OpenCode v2.4.5+ stores credentials in opencode.db (SQLite), not auth.json.
_oc_db="$HOME/.local/share/opencode/opencode.db"
_oc_legacy="$HOME/.local/share/opencode/auth.json"
if ([ -f "$_oc_db" ] && python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]).cursor(); n=0
for t in ('credential','account'):
    try: n+=c.execute('SELECT COUNT(*) FROM '+t).fetchone()[0]
    except Exception: pass
print(n)" "$_oc_db" 2>/dev/null | grep -qv '^0$') \
   || ([ -f "$_oc_legacy" ] && [ "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$_oc_legacy" 2>/dev/null || echo 0)" -gt 0 ]); then
  ok "OpenCode is logged in"
else
  gap "OpenCode has no login -- run: opencode auth login (needed for the opencode backend)"
fi
grep -q "CONSOLE_BACKEND" "$PIPE/unified-mcp/server.py" \
  && ok "server.py names the console backend in tool spawns" || bad "server.py does not wire CONSOLE_BACKEND"

# --- RedAmon ---
[ -f "$PIPE/redamon-ready.txt" ] && ok "RedAmon ready marker present" || bad "redamon-ready.txt missing"
docker images --format '{{.Repository}}' 2>/dev/null | grep -q "redamon-webapp" \
  && ok "RedAmon images present" || bad "RedAmon images missing"
grep -q "^CAPTURE_PROXY_PORT=8889" "$HOME/tools/redamon/.env" \
  && ok "RedAmon capture-proxy on its own host port 8889" || bad "RedAmon capture-proxy port not 8889 in .env"
[ -f "$PIPE/.redamon-admin.env" ] && [ "$(stat -c %a "$PIPE/.redamon-admin.env")" = "600" ] \
  && ok "RedAmon admin credentials stored (0600, values never printed)" \
  || gap "RedAmon admin not created yet -- one-time: bash $PIPE/redamon_admin_setup.sh"
# Live check (the setup log was a one-time artefact and is not kept): ask the
# running RedAmon webapp whether its admin exists. Stack down = GAP, not FAIL.
RA_ADMIN=$(cd "$HOME/tools/redamon" 2>/dev/null && timeout 60 docker compose exec -T webapp node scripts/check-admin.mjs 2>/dev/null | tr -d '[:space:]')
if [[ "$RA_ADMIN" =~ ^[1-9][0-9]*$ ]]; then ok "RedAmon admin account verified present (live check-admin=$RA_ADMIN)"
elif [ -z "$RA_ADMIN" ]; then gap "RedAmon stack not reachable -- admin presence not checked (start it: ./redamon.sh up)"
else gap "RedAmon admin check returned '$RA_ADMIN' (expected at least 1)"; fi

# --- HexStrike / MCP / tools ---
"$HOME/tools/hexstrike-ai/hexstrike_env/bin/python" -m py_compile "$PIPE/unified-mcp/server.py" \
  && ok "unified-mcp/server.py compiles" || bad "server.py does not compile"
node --check "$PIPE/verdict-run.mjs" && node --check "$PIPE/claude-run.mjs" \
  && ok "both headless runners pass node --check" || bad "runner node --check failed"
command -v google-chrome >/dev/null 2>&1 \
  && ok "Chrome: $(google-chrome --version 2>/dev/null)" || bad "google-chrome not on PATH"
for t in nmap nuclei subfinder httpx ffuf gobuster dalfox amass sqlmap masscan nikto whatweb; do
  command -v "$t" >/dev/null 2>&1 && ok "tool: $t" || bad "tool missing from PATH: $t"
done
command -v rustscan >/dev/null 2>&1 && ok "tool: rustscan" || gap "rustscan not on PATH (expected at ~/.local/bin/rustscan, 2.4.1 -- a PATH issue, not missing)"
# wafw00f + wpscan are wired into the hexstrike_tool allowlist (server.py, 2026-11-27).
# Install with ~/tools/verdict/install_scanners.sh. wpscan needs sudo ruby-dev once.
for t in wafw00f wpscan testssl.sh openssl katana arjun; do
  command -v "$t" >/dev/null 2>&1 && ok "tool: $t" || bad "tool missing from PATH: $t (run install_scanners.sh)"
done
# --- Target credentials + auth-aware tools (2026-11-28 fix) ---
"$HOME/tools/hexstrike-ai/hexstrike_env/bin/python" -m py_compile "$PIPE/unified-mcp/target_credentials.py" \
  && ok "target_credentials.py compiles" || bad "target_credentials.py does not compile"
grep -q "import target_credentials" "$PIPE/unified-mcp/server.py" \
  && ok "server.py loads target_credentials (generic auth)" || bad "server.py does not load target_credentials"
grep -q "COMMAND_TIMEOUT = 1800" "$HOME/tools/hexstrike-ai/hexstrike_server.py" \
  && ok "HexStrike server command timeout is 1800s (broad nuclei runs fit)" || bad "HexStrike COMMAND_TIMEOUT is not 1800"
grep -q "matches_target" "$PIPE/report/generate_report.py" \
  && ok "generate_report.py filters findings by --target" || bad "generate_report.py has no --target filter"
grep -q "revalidation_queue_{sanitize_filename" "$PIPE/report/generate_report.py" \
  && ok "generate_report.py writes per-target revalidation queues" || bad "generate_report.py still writes a single revalidation_queue.json"
# Basic-auth creds are per-target (.target-basic-auth-<host>.env). The shared
# file only holds the CURRENT target and is quarantined on scope change.
BA_SCOPE_HOST=$(grep -v '^#' "$PIPE/scope.txt" | grep -v '^$' | head -1 | sed -E 's#^[a-zA-Z]+://##; s#[/:].*$##' | tr '.' '_')
BA_FILE="$PIPE/.target-basic-auth-${BA_SCOPE_HOST}.env"
[ -f "$BA_FILE" ] || BA_FILE="$PIPE/.target-basic-auth.env"
[ -f "$BA_FILE" ] && [ "$(stat -c %a "$BA_FILE")" = "600" ] \
  && ok "target basic-auth credentials stored for scope host ${BA_SCOPE_HOST} (0600, values never printed)" \
  || gap "no stored target basic-auth credentials for scope host ${BA_SCOPE_HOST} -- a Basic-protected target will be refused by the auth guard"
# App-account creds are per-target (.target-app-accounts-<host>.env); the shared
# .target-app-accounts.env only holds the CURRENT scope target and is quarantined
# on scope change. Check the current scope host's file first, shared as fallback.
APP_SCOPE_HOST=$(grep -v '^#' "$PIPE/scope.txt" | grep -v '^$' | head -1 | sed -E 's#^[a-zA-Z]+://##; s#[/:].*$##' | tr '.' '_')
APP_ACCT_FILE="$PIPE/.target-app-accounts-${APP_SCOPE_HOST}.env"
[ -f "$APP_ACCT_FILE" ] || APP_ACCT_FILE="$PIPE/.target-app-accounts.env"
[ -f "$APP_ACCT_FILE" ] && [ "$(stat -c %a "$APP_ACCT_FILE")" = "600" ] \
  && ok "target app-account credentials stored for scope host ${APP_SCOPE_HOST} (0600, values never printed)" \
  || gap "no stored target app-account credentials for scope host ${APP_SCOPE_HOST} -- console probing uses them when present"

# --- Headless enforcement + envelope + staleness (2026-11-28 implementation) ---
# These checks must NOT pass merely because AI is off: they verify the
# enforcement mechanisms themselves exist.
grep -q '"--tools"' "$PIPE/claude-run.mjs" && grep -q 'ALLOWED_MCP_TOOLS.join' "$PIPE/claude-run.mjs" \
  && ok "claude-run.mjs: strict --tools allowlist (MCP tools only)" || bad "claude-run.mjs has no strict --tools allowlist"
grep -q '"--agent", HEADLESS_AGENT' "$PIPE/verdict-run.mjs" && grep -q 'HEADLESS_AGENT = "verdict-headless"' "$PIPE/verdict-run.mjs" \
  && ok "verdict-run.mjs: headless runs use the verdict-headless agent" || bad "verdict-run.mjs does not pass --agent verdict-headless"
python3 - "$PIPE" <<'PY' 2>/dev/null \
  && ok "opencode.json: verdict-headless agent (every registered verdict_* tool allowlisted, all built-ins false, * deny / verdict_* allow)" || bad "opencode.json verdict-headless agent is wrong or missing"
import json, re, sys
pipe = sys.argv[1]
a = json.load(open(pipe + "/opencode.json"))["agent"]["verdict-headless"]
assert a["permission"] == {"*": "deny", "verdict_*": "allow"}
allowed = {k[len("verdict_"):] for k, v in a["tools"].items() if k.startswith("verdict_") and v}
src = open(pipe + "/unified-mcp/server.py").read()
registered = set(re.findall(
    r"@mcp\.tool\(\)\s*\n(?:@[\w\.]+(?:\([^\n]*\))?\s*\n)*\s*(?:async\s+)?def\s+(\w+)", src))
assert registered, "could not parse any @mcp.tool() definitions"
missing = registered - allowed
assert not missing, "headless allowlist missing %d tool(s): %s" % (len(missing), sorted(missing))
assert all(not v for k, v in a["tools"].items() if not k.startswith("verdict_"))
PY
grep -q "validate-envelope" "$PIPE/claude-run.mjs" && grep -q "validate-envelope" "$PIPE/verdict-run.mjs" \
  && ok "both runners route envelopes through the backend validator" || bad "a runner does not route its envelope through the backend validator"
grep -q "def apply_envelope_payload" "$PIPE/unified-mcp/server.py" && grep -q '"--validate-envelope"' "$PIPE/unified-mcp/server.py" \
  && ok "server.py: backend envelope validator + validate-envelope CLI present" || bad "server.py has no backend envelope validator"
grep -q "def _shared_is_stale" "$PIPE/unified-mcp/target_credentials.py" && grep -q "def invalidate_shared_creds" "$PIPE/unified-mcp/target_credentials.py" \
  && ok "target_credentials.py: staleness guard (shared-stale refusal + quarantine) present" || bad "target_credentials.py has no staleness guard"
grep -q "invalidate_shared_creds" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: add/remove_scope_target quarantines stored creds on scope change" || bad "server.py does not quarantine creds on scope change"
grep -q "def deterministic_probe" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: deterministic_probe tool registered" || bad "server.py has no deterministic_probe tool"
[ "$(grep -c '@mcp.tool()' "$PIPE/unified-mcp/server.py")" = "91" ] \
  && ok "server.py: 91 MCP tools registered" || bad "server.py does not have 91 MCP tools (got $(grep -c '@mcp.tool()' "$PIPE/unified-mcp/server.py"))"
# Phase 3 (Context + planning, 2026-11-29): context graph, STRIDE threat
# model, scope classification, test plan, playbook session record.
for _t in build_context_graph generate_threat_model classify_scope_domain get_scope_classification generate_plan update_plan_task add_guided_task start_run get_session_record verify_domain record_session_event; do
  grep -q "def $_t" "$PIPE/unified-mcp/server.py" \
    && ok "server.py: Phase 3 tool $_t registered" || bad "server.py has no Phase 3 tool $_t"
done
grep -q "def _verified_domain_check" "$PIPE/unified-mcp/server.py" && grep -q "def _domain_refusal" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: verified-domain check + refusal helper present" || bad "server.py has no verified-domain check"
grep -q "context_planning" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: imports context_planning (Phase 3 module)" || bad "server.py does not import context_planning"
# Phase 4 (Discovery + validation smarts, 2026-11-29): audit/debate/prove/
# validate, evidence package, patch dedup, personalization, attack paths,
# prioritization, collaborator, pause/resume, wait-for-terminal, cleanup,
# dry run, run config, velocity.
for _t in audit_finding debate_finding prove_finding validate_finding get_evidence_package dedup_findings record_personalization build_attack_paths prioritize_findings mint_collaborator_token collaborator_callbacks pause_run resume_run wait_for_stage_terminal cleanup_run dry_run run_config velocity_status; do
  grep -q "def $_t" "$PIPE/unified-mcp/server.py" \
    && ok "server.py: Phase 4 tool $_t registered" || bad "server.py has no Phase 4 tool $_t"
done
grep -q "discovery_validation" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: imports discovery_validation (Phase 4 module)" || bad "server.py does not import discovery_validation"
"$HOME/tools/hexstrike-ai/hexstrike_env/bin/python" -m py_compile "$PIPE/unified-mcp/discovery_validation.py" \
  && ok "discovery_validation.py compiles" || bad "discovery_validation.py does not compile"
if grep -i "captcha" "$PIPE/unified-mcp/discovery_validation.py" | grep -vi "parked" | grep -q .; then
  bad "discovery_validation.py mentions captcha outside a PARKED note (captcha is parked -- no mechanism)"
else
  ok "discovery_validation.py: no captcha mechanism (parked)"
fi
# Phase 5 (Fix loop + reporting, 2026-11-29): revalidation jobs,
# retest-previous-first, diff scan, fix packages, shield-before-
# patch, honest coverage, usage dashboard. Taxonomy gap fix:
# "broken-access-control" class in discovery_validation.py.
for _t in revalidate_finding retest_previous_findings diff_scan build_fix_package record_shield retire_shield list_shields close_finding usage_dashboard; do
  grep -q "def $_t" "$PIPE/unified-mcp/server.py" \
    && ok "server.py: Phase 5 tool $_t registered" || bad "server.py has no Phase 5 tool $_t"
done
grep -q "fixloop_reporting" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: imports fixloop_reporting (Phase 5 module)" || bad "server.py does not import fixloop_reporting"
"$HOME/tools/hexstrike-ai/hexstrike_env/bin/python" -m py_compile "$PIPE/unified-mcp/fixloop_reporting.py" \
  && ok "fixloop_reporting.py compiles" || bad "fixloop_reporting.py does not compile"
"$HOME/tools/hexstrike-ai/hexstrike_env/bin/python" -m py_compile "$PIPE/unified-mcp/surface_catalog.py" \
  && ok "surface_catalog.py compiles" || bad "surface_catalog.py does not compile"
"$HOME/tools/hexstrike-ai/hexstrike_env/bin/python" -m py_compile "$PIPE/unified-mcp/discovery_spec.py" \
  && ok "discovery_spec.py compiles" || bad "discovery_spec.py does not compile"
if grep -i "captcha" "$PIPE/unified-mcp/fixloop_reporting.py" | grep -vi "parked" | grep -q .; then
  bad "fixloop_reporting.py mentions captcha outside a PARKED note (captcha is parked -- no mechanism)"
else
  ok "fixloop_reporting.py: no captcha mechanism (parked)"
fi
grep -q '"broken-access-control"' "$PIPE/unified-mcp/discovery_validation.py" \
  && ok "discovery_validation.py: broken-access-control class present (taxonomy gap fix)" || bad "discovery_validation.py has no broken-access-control class"
grep -q 'COVERAGE_HTML' "$PIPE/report/generate_report.py" && grep -q 'COVERAGE_HTML' "$PIPE/report/report_template.html" \
  && ok "report generator + template: §2.4 Coverage present (honest report)" || bad "report generator/template missing §2.4 Coverage"
grep -q -- "--stage-state" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: generate_report passes --stage-state to the generator" || bad "server.py does not pass --stage-state to the generator"
"$HOME/tools/hexstrike-ai/hexstrike_env/bin/python" -m py_compile "$PIPE/unified-mcp/context_planning.py" \
  && ok "context_planning.py compiles" || bad "context_planning.py does not compile"
if grep -i "captcha" "$PIPE/unified-mcp/context_planning.py" | grep -vi "parked" | grep -q .; then
  bad "context_planning.py mentions captcha outside a PARKED note (captcha is parked -- no mechanism)"
else
  ok "captcha PARKED in context_planning.py (no mechanism)"
fi
if grep -h -- "--dangerously-skip-permissions" "$PIPE/unified-mcp/server.py" "$PIPE/unified-mcp/target_credentials.py" "$PIPE/verdict-run.mjs" "$PIPE/claude-run.mjs" 2>/dev/null | grep -v "NEVER" | grep -q .; then
  bad "--dangerously-skip-permissions used in pipeline code"
else
  ok "no --dangerously-skip-permissions used in pipeline code (NEVER-rules in comments/docs are intentional)"
fi
grep -q '"--allowedTools"' "$PIPE/claude-run.mjs" && grep -q '"--tools"' "$PIPE/claude-run.mjs" \
  && ok "claude-run.mjs: --allowedTools is only ever used WITH --tools" || bad "claude-run.mjs uses --allowedTools without --tools"
if grep -qE '^[A-Z_]*_API_KEY=[^[:space:]#]' "$HOME/tools/pentagi/.env" 2>/dev/null; then
  bad "PentAGI .env has a non-empty *_API_KEY (a per-tool model key)"
else
  ok "PentAGI .env: no non-empty *_API_KEY (service token file is intentional, not a model key)"
fi
grep -E 'ai_provider:' "$HOME/tools/deep-eye/config/config.yaml" | grep -qv '"none"' \
  && bad "Deep Eye config sets ai_provider to something other than none" || ok "Deep Eye config: ai_provider is none everywhere"
grep -rq "ollama" "$PIPE/unified-mcp/server.py" "$PIPE/verdict-run.mjs" "$PIPE/claude-run.mjs" 2>/dev/null \
  && bad "ollama mentioned in server.py or a runner (code must not reference it)" || ok "no ollama reference in server.py or the runners"

# --- Disk guard via MCP (2026-11-28) ---
# disk_status (read-only) + prune_build_cache (human-approved). Build
# cache ONLY: plain `docker builder prune -f` frees 0B on this box
# (cache referenced by existing images), so -a is the working form;
# image/system/volume prune must never appear in server.py.
grep -q "def disk_status" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: disk_status tool registered" || bad "server.py has no disk_status tool"
grep -q "def prune_build_cache" "$PIPE/unified-mcp/server.py" \
  && ok "server.py: prune_build_cache tool registered" || bad "server.py has no prune_build_cache tool"
grep -q "docker builder prune -a -f" "$PIPE/unified-mcp/server.py" \
  && ok "prune_build_cache hardcodes docker builder prune -a -f (plain -f frees 0B here)" || bad "prune_build_cache does not use docker builder prune -a -f"
if grep -q "docker image prune\|docker system prune\|docker volume prune" "$PIPE/unified-mcp/server.py"; then
  bad "server.py contains an image/system/volume prune (build cache only)"
else
  ok "server.py: no image/system/volume prune anywhere (build cache only)"
fi
grep -q '"disk_status"' "$PIPE/verdict-run.mjs" && grep -q '"prune_build_cache"' "$PIPE/verdict-run.mjs" \
  && ok "verdict-run.mjs allowlist includes disk_status + prune_build_cache" || bad "verdict-run.mjs allowlist missing disk tools"
grep -q '"disk_status"' "$PIPE/claude-run.mjs" && grep -q '"prune_build_cache"' "$PIPE/claude-run.mjs" \
  && ok "claude-run.mjs allowlist includes disk_status + prune_build_cache" || bad "claude-run.mjs allowlist missing disk tools"
python3 -c "import json; t=json.load(open('$PIPE/opencode.json'))['agent']['verdict-headless']['tools']; assert t.get('verdict_disk_status') is True and t.get('verdict_prune_build_cache') is True" 2>/dev/null \
  && ok "opencode.json verdict-headless agent includes both disk tools" || bad "opencode.json verdict-headless agent missing disk tools"
# Live: _disk_info() numbers must match df + docker system df right now,
# and prune_build_cache(approved=False) must propose only (deleting nothing).
"$HOME/tools/hexstrike-ai/hexstrike_env/bin/python" - "$PIPE" << 'PYEOF' 2>/dev/null \
  && ok "disk_status live values match df + docker system df; prune_build_cache refuses without approval and deletes nothing" \
  || bad "disk_status live values do not match df/docker, or prune_build_cache executed without approval"
import importlib.util, json, subprocess, sys
pipe = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "verdict_server", pipe + "/unified-mcp/server.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
info = mod._disk_info()
out = subprocess.run(["df", "--output=size,used,avail,pcent", "-B1", "/"],
                     capture_output=True, text=True).stdout.splitlines()
vals = out[1].split()
total, pcent = int(vals[0]), int(vals[3].rstrip("%"))
assert abs(info["disk"]["total_gb"] * (1024 ** 3) - total) < 1024 ** 3, "disk total mismatch vs df"
assert abs(info["disk"]["use_pct"] - pcent) <= 1, "disk use_pct mismatch vs df"
dout = subprocess.run(["docker", "system", "df", "--format", "{{json .}}"],
                      capture_output=True, text=True).stdout
for line in dout.splitlines():
    row = json.loads(line)
    if row["Type"] == "Build Cache":
        assert info["docker"]["build_cache"] == row["Size"], "build-cache size mismatch vs docker system df"
before = info["docker"]["build_cache"]
r = mod.prune_build_cache(approved=False)
assert r.get("status") == "proposal_only", "prune without approval must return proposal_only, got %s" % r.get("status")
after = mod._disk_info()
assert after["docker"]["build_cache"] == before, "proposal-only prune changed the build cache"
print("disk_status live values match df + docker system df; prune_build_cache refuses without approval and deletes nothing")
PYEOF

# --- console environment: key and source variables are removed before a console starts
if node -e 'import("'"$PIPE"'/console-env.mjs").then(m => { const e = {ANTHROPIC_API_KEY:"x", CLAUDE_CODE_USE_VERTEX:"1", COMMAND_CODE_API_KEY:"x", OPENAI_API_KEY:"x", PATH:"/p"}; const c = m.childEnv(e); if (Object.keys(c).some(k => m.BILLING_ENV_VARS.includes(k)) || c.PATH !== "/p") process.exit(1); if (Object.keys(e).filter(k => m.BILLING_ENV_VARS.includes(k)).length !== 4) process.exit(1); })' 2>/dev/null; then
  ok "console-env.mjs removes every key/source variable from the child environment"
else
  bad "console-env.mjs does not remove every key/source variable"
fi
for f in claude-run.mjs verdict-run.mjs; do
  grep -q "childEnv" "$PIPE/$f" && ok "$f: child environment goes through childEnv" || bad "$f spawns a console with the raw environment"
done
if grep -q 'delete env.ANTHROPIC_API_KEY' "$PIPE/claude-run.mjs"; then bad "claude-run.mjs still uses the old two-variable strip"; else ok "claude-run.mjs: no old two-variable strip left"; fi
live_keys=$(env | grep -E -c "^(ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|CLAUDE_CODE_OAUTH_TOKEN|COMMAND_CODE_API_KEY|OPENAI_API_KEY|GROQ_API_KEY|OPENROUTER_API_KEY|DEEPSEEK_API_KEY|GEMINI_API_KEY)=" || true)
if [ "${live_keys:-0}" = "0" ]; then
  ok "this shell has no model/provider key or billing variable set"
else
  bad "$live_keys billing/key variable(s) set in this shell's environment"
fi
if grep -l -E '"apiKeyHelper"' "$HOME/.claude/settings.json" "$HOME/.claude/settings.local.json" "$PIPE/.claude/settings.json" "$PIPE/.claude/settings.local.json" 2>/dev/null | grep -q .; then
  bad "a Claude Code settings file sets apiKeyHelper"
else
  ok "no Claude Code settings file sets apiKeyHelper"
fi
if python3 - "$HOME/tools/deep-eye/config" <<'PYEOF' 2>/dev/null
import glob, os, re, sys
d = sys.argv[1]
hits = []
for f in [os.path.join(d, "config.yaml"), os.path.join(d, "config.example.yaml")] + sorted(glob.glob(os.path.join(d, "config.yaml.bak-*"))):
    for ln in open(f, encoding="utf-8"):
        m = re.match(r"^\s*api_key:\s*(.*?)\s*(#.*)?$", ln)
        if m and m.group(1) not in ('""', "''", ""):
            hits.append(os.path.basename(f))
sys.exit(1 if hits else 0)
PYEOF
then ok "Deep Eye configs (live, example and backups): no plaintext api_key value"; else bad "Deep Eye config still holds a plaintext api_key value"; fi
if grep -q -E '^(STRIX_LLM|LLM_API_BASE|LLM_API_KEY)=' "$HOME/tools/strix/.env" 2>/dev/null; then bad "tools/strix/.env sets a model (STRIX_LLM/LLM_API_BASE/LLM_API_KEY)"; else ok "tools/strix/.env: no model or key set"; fi

# --- 2026-11-30: three consoles, one rule (Claude Code, OpenCode, Command Code)
for f in console-env.mjs claude-run.mjs verdict-run.mjs commandcode-run.mjs console-run.mjs; do
  node --check "$PIPE/$f" 2>/dev/null && ok "$f parses" || bad "$f does not parse"
done
# console-model-endpoint.mjs: parses AND never silently falls back to the PAID
# Claude console on an unknown/stale state sample (that path spent real quota).
node --check "$PIPE/console-model-endpoint.mjs" 2>/dev/null && ok "console-model-endpoint.mjs parses" || bad "console-model-endpoint.mjs does not parse"
if grep -q "paidFallbackAllowed" "$PIPE/console-model-endpoint.mjs" \
   && grep -q 'CONSOLE_ALLOW_PAID_FALLBACK' "$PIPE/console-model-endpoint.mjs" \
   && ! grep -qE 'for \(const name of \[\"commandcode\", \"opencode\", \"claude\"\]\)' "$PIPE/console-model-endpoint.mjs"; then
  ok "console-model-endpoint.mjs: paid Claude console is never an automatic fallback (opt-in via CONSOLE_ALLOW_PAID_FALLBACK)"
else
  bad "console-model-endpoint.mjs can silently fall back to the paid Claude console"
fi
if node -e 'import("'"$PIPE"'/commandcode-run.mjs").then(m => process.exit(m.lockdownProblems().length ? 1 : 0))' 2>/dev/null; then
  ok "Command Code lockdown intact (dont-ask, MCP-only allow list, read/shell/write denied)"
else
  bad "Command Code lockdown is missing or weakened (commandcode-headless/.commandcode/settings.json)"
fi
if node -e 'import("'"$PIPE"'/console-run.mjs").then(m => { let refused = false; try { m.resolveModel("opencode","glm"); } catch { refused = true; } if (!refused) process.exit(1); if (m.resolveModel("commandcode","glm") !== "z-ai/glm-5.3-flash") process.exit(1); if (m.resolveModel("commandcode","deepseek") !== "deepseek/deepseek-v4.1-flash") process.exit(1); })' 2>/dev/null; then
  ok "console-run: deepseek and glm map to each console's model; glm is refused where it is not offered"
else
  bad "console-run model mapping is wrong"
fi

echo "---"
echo "scope.txt: $(grep -v '^#' "$PIPE/scope.txt" | grep -v '^$' | tr '\n' ' ')"
echo "RESULT: $FAIL FAIL(s), $GAP GAP(s)"
exit "$FAIL"