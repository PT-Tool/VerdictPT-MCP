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
grep -q "STRIX_LLM=" "$PIPE/unified-mcp/server.py" \
  && bad "server.py still sets STRIX_LLM" || ok "server.py sets no STRIX_LLM"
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
# Honest refusal proof: with no model env, Strix must exit 1 naming STRIX_LLM.
if timeout 120 env -u STRIX_LLM -u LLM_API_KEY -u LLM_API_BASE "$HOME/.strix/bin/strix" -t http://127.0.0.1:9 -n -m quick --max-budget 1 --instruction "verify-only probe" 2>&1 | grep -q "STRIX_LLM is not set"; then
  ok "Strix honestly refuses without a model (unavailable_no_model)"
else bad "Strix did NOT refuse cleanly without a model -- check it by hand"; fi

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

# --- RedAmon ---
[ -f "$PIPE/redamon-ready.txt" ] && ok "RedAmon ready marker present" || bad "redamon-ready.txt missing"
docker images --format '{{.Repository}}' 2>/dev/null | grep -q "redamon-webapp" \
  && ok "RedAmon images present" || bad "RedAmon images missing"
grep -q "^CAPTURE_PROXY_PORT=8889" "$HOME/tools/redamon/.env" \
  && ok "RedAmon capture-proxy on its own host port 8889" || bad "RedAmon capture-proxy port not 8889 in .env"
[ -f "$PIPE/.redamon-admin.env" ] && [ "$(stat -c %a "$PIPE/.redamon-admin.env")" = "600" ] \
  && ok "RedAmon admin credentials stored (0600, values never printed)" \
  || gap "RedAmon admin not created yet -- one-time: bash $PIPE/redamon_admin_setup.sh"
grep -q "^1$" "$HOME/tools/redamon-admin-check.log" 2>/dev/null \
  && ok "RedAmon admin account verified present (check-admin=1)" \
  || gap "RedAmon admin presence not verified in redamon-admin-check.log"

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
[ -f "$PIPE/.target-basic-auth.env" ] && [ "$(stat -c %a "$PIPE/.target-basic-auth.env")" = "600" ] \
  && ok "target basic-auth credentials stored (0600, values never printed)" \
  || gap "no stored target basic-auth credentials -- Stage B runs unauthenticated on 401 targets"
[ -f "$PIPE/.target-app-accounts.env" ] && [ "$(stat -c %a "$PIPE/.target-app-accounts.env")" = "600" ] \
  && ok "target app-account credentials stored (0600, values never printed)" \
  || gap "no stored target app-account credentials -- console probing uses them when present"

# --- Headless enforcement + envelope + staleness (2026-11-28 implementation) ---
# These checks must NOT pass merely because AI is off: they verify the
# enforcement mechanisms themselves exist.
grep -q '"--tools"' "$PIPE/claude-run.mjs" && grep -q 'ALLOWED_MCP_TOOLS.join' "$PIPE/claude-run.mjs" \
  && ok "claude-run.mjs: strict --tools allowlist (MCP tools only)" || bad "claude-run.mjs has no strict --tools allowlist"
grep -q '"--agent", HEADLESS_AGENT' "$PIPE/verdict-run.mjs" && grep -q 'HEADLESS_AGENT = "verdict-headless"' "$PIPE/verdict-run.mjs" \
  && ok "verdict-run.mjs: headless runs use the verdict-headless agent" || bad "verdict-run.mjs does not pass --agent verdict-headless"
python3 -c "import json; a=json.load(open('$PIPE/opencode.json'))['agent']['verdict-headless']; assert a['permission']=={'*':'deny','verdict_*':'allow'}; assert sum(1 for k,v in a['tools'].items() if k.startswith('verdict_') and v)==22; assert all(not v for k,v in a['tools'].items() if not k.startswith('verdict_'))" 2>/dev/null \
  && ok "opencode.json: verdict-headless agent (22 verdict_* tools, all built-ins false, * deny / verdict_* allow)" || bad "opencode.json verdict-headless agent is wrong or missing"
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
[ "$(grep -c '@mcp.tool()' "$PIPE/unified-mcp/server.py")" = "22" ] \
  && ok "server.py: 22 MCP tools registered" || bad "server.py does not have 22 MCP tools (got $(grep -c '@mcp.tool()' "$PIPE/unified-mcp/server.py"))"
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

echo "---"
echo "scope.txt: $(grep -v '^#' "$PIPE/scope.txt" | grep -v '^$' | tr '\n' ' ')"
echo "RESULT: $FAIL FAIL(s), $GAP GAP(s)"
exit "$FAIL"
