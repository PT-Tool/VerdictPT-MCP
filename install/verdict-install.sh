#!/usr/bin/env bash
# verdict-install.sh -- set up, check and start every Verdict tool on this machine.
#
#   verdict-install.sh --check     read-only: report every component (default)
#   verdict-install.sh --start     start what is installed but stopped (docker, temporal,
#                                  pentagi, redamon). No scan, no target, nothing deleted.
#   verdict-install.sh --install   --start plus the one-time installs that need the network
#                                  (Playwright browsers). System packages are never installed
#                                  here: the script names the missing package instead.
#
# Works the same from Claude Code and from Command Code: plain bash, no console-specific
# step. GVM is NOT started here; it is a solo step that Verdict asks about at run start.
set -u

MODE="${1:---check}"
VERDICT_DIR="${VERDICT_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
TOOLS="${VERDICT_TOOLS:-$HOME/tools}"
NODE22="${VERDICT_NODE22:-$HOME/.local/node22/bin}"
PASS=0; FAIL=0; WARN=0

ok()   { printf '  [ok]    %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '  [FAIL]  %s\n          -> %s\n' "$1" "$2"; FAIL=$((FAIL+1)); }
warn() { printf '  [warn]  %s\n          -> %s\n' "$1" "$2"; WARN=$((WARN+1)); }
have() { command -v "$1" >/dev/null 2>&1; }
port_up() { curl -sk -o /dev/null -m 3 "$1" >/dev/null 2>&1; }

section() { printf '\n== %s ==\n' "$1"; }

# ---------------------------------------------------------------- prerequisites
section "prerequisites"
have docker && ok "docker" || bad "docker" "install Docker Engine and add this user to the docker group"
have go && ok "go $(go version 2>/dev/null | awk '{print $3}')" || warn "go" "needed only to rebuild the PentAGI backend"
[ -x "$NODE22/node" ] && ok "node 22 ($NODE22)" || bad "node 22" "install Node 22 into ~/.local/node22 (Shannon and Command Code run on it)"
[ -f "$HOME/.claude/.credentials.json" ] && ok "Claude login present" || bad "Claude login" "run 'claude' and /login on this machine"
[ -x "$NODE22/cmd" ] && ok "Command Code CLI ($NODE22/cmd)" || warn "Command Code CLI" "install command-code into ~/.local/node22 to use the Command Code console"
if [ -x "$NODE22/cmd" ]; then
  "$NODE22/cmd" status 2>/dev/null | grep -q "Authenticated" && ok "Command Code login" || warn "Command Code login" "run: $NODE22/cmd login (interactive, once)"
fi
(have google-chrome || [ -x "$HOME/.local/bin/google-chrome" ]) && ok "Chrome (screenshots for the report)" || warn "Chrome" "install Google Chrome: the report uses it for screenshots"

# ---------------------------------------------------------------- verdict MCP
section "verdict MCP"
PY="$VERDICT_DIR/.venv/bin/python"
if [ -x "$PY" ] && "$PY" -c "import mcp" 2>/dev/null; then
  ok "MCP Python environment (mcp importable)"
else
  bad "MCP Python environment" "run: bash install/setup.sh --install"
fi
if [ -f "$VERDICT_DIR/unified-mcp/server.py" ]; then
  ok "server.py present"
  if [ -x "$PY" ] && (cd "$VERDICT_DIR/unified-mcp" && "$PY" -c "import server" >/dev/null 2>&1); then
    ok "server.py imports cleanly"
  else
    bad "server.py import" "run: cd $VERDICT_DIR/unified-mcp && $PY -c 'import server' and fix the reported error"
  fi
else
  bad "server.py" "verdict tree not found at $VERDICT_DIR"
fi
if [ -f "$VERDICT_DIR/report/report_sections.py" ] && [ -f "$VERDICT_DIR/report/generate_report.py" ]; then
  ok "report generator (report_sections + generate_report)"
else
  bad "report generator" "report/ is incomplete"
fi

# ---------------------------------------------------------------- services
section "services (local only)"
if port_up "http://127.0.0.1:8888/health"; then ok "HexStrike MCP :8888"
else bad "HexStrike MCP :8888" "start the HexStrike server (see ~/tools/hexstrike-ai)"; fi

if [ "$MODE" = "--start" ] || [ "$MODE" = "--install" ]; then
  HX="$TOOLS/hexstrike-ai"
  if ! port_up "http://127.0.0.1:8888/health" && [ -x "$HX/hexstrike_env/bin/python" ]; then
    (cd "$HX" && nohup "$HX/hexstrike_env/bin/python" hexstrike_server.py --port 8888 >> "$HX/verdict-hexstrike.log" 2>&1 &)
    echo "  started HexStrike on :8888"
    sleep 5
  fi
fi
if [ "$MODE" = "--start" ] || [ "$MODE" = "--install" ]; then
  docker start shannon-temporal >/dev/null 2>&1 && echo "  started shannon-temporal"
  (cd "$TOOLS/pentagi" && docker compose up -d >/dev/null 2>&1) && echo "  started PentAGI stack (compose)"
  (cd "$TOOLS/redamon" && ./redamon.sh up >/dev/null 2>&1) && echo "  started RedAmon (./redamon.sh up)"
  sleep 15
fi

if docker ps --format '{{.Names}}' | grep -q '^shannon-temporal$'; then
  docker inspect shannon-temporal --format '{{.State.Health.Status}}' 2>/dev/null | grep -q healthy \
    && ok "Shannon Temporal (healthy, :7233)" || warn "Shannon Temporal" "container up but not healthy yet"
else
  bad "Shannon Temporal" "docker start shannon-temporal (or run this script with --start)"
fi
[ -f "$TOOLS/shannon/apps/worker/dist/temporal/worker.js" ] && ok "Shannon worker built" \
  || bad "Shannon worker" "cd $TOOLS/shannon/apps/worker && npx tsc -p tsconfig.json (Node 22)"

if port_up "https://127.0.0.1:8443/"; then ok "PentAGI API :8443"
else bad "PentAGI API :8443" "cd $TOOLS/pentagi && docker compose up -d (or --start)"; fi
docker image inspect pentagi-claude:local >/dev/null 2>&1 && ok "PentAGI image with the Claude provider (pentagi-claude:local)" \
  || bad "PentAGI image" "build it: see $TOOLS/pentagi-claude (base build, then the derived image)"
if [ -f "$HOME/.claude/pentagi-credentials.json" ] && [ -f "$HOME/.claude/pentagi-settings.json" ]; then
  ok "PentAGI scoped credentials and model setting"
else
  bad "PentAGI scoped credentials" "run: sh $TOOLS/pentagi/claude-session-sync.sh"
fi

if port_up "http://127.0.0.1:3000/"; then ok "RedAmon webapp :3000 (stage A)"
else bad "RedAmon" "cd $TOOLS/redamon && ./redamon.sh up (or --start)"; fi

[ -x "$HOME/.strix/bin/strix" ] && ok "Strix wrapper ($HOME/.strix/bin/strix)" \
  || bad "Strix" "create the venv in $TOOLS/strix-venv and the wrapper in ~/.strix/bin"
docker image inspect ghcr.io/usestrix/strix-sandbox:1.4.1 >/dev/null 2>&1 && ok "Strix sandbox image" \
  || bad "Strix sandbox image" "docker pull ghcr.io/usestrix/strix-sandbox:1.4.1"

[ -f "$TOOLS/deep-eye/deep_eye.py" ] && ok "Deep Eye (stage B)" || bad "Deep Eye" "missing $TOOLS/deep-eye"

section "browsers for the report and for tools that drive a page (Chrome + Playwright)"
PWDIR="$VERDICT_DIR/runtime/playwright"
NODE_BIN="$NODE22/node"; [ -x "$NODE_BIN" ] || NODE_BIN="$(command -v node 2>/dev/null)"
if [ "$MODE" = "--install" ] && [ ! -d "$PWDIR/node_modules/playwright-core" ]; then
  mkdir -p "$PWDIR" && (cd "$PWDIR" && { [ -f package.json ] || npm init -y >/dev/null; } \
    && npm install playwright-core@1.56.0 --no-audit --no-fund >/dev/null 2>&1) \
    && cp "$VERDICT_DIR/install/playwright-check.js" "$PWDIR/check-chrome.js" \
    && echo "  installed playwright-core 1.56.0 (no browser download: it uses the installed Chrome)"
fi
if [ -d "$PWDIR/node_modules/playwright-core" ] && [ -n "$NODE_BIN" ]; then
  if (cd "$PWDIR" && timeout 120 "$NODE_BIN" check-chrome.js >/dev/null 2>&1); then
    ok "Playwright drives the installed Chrome (headless launch and page render)"
  else
    bad "Playwright + Chrome" "launch failed: check Chrome at ~/.local/bin/google-chrome and run: cd $PWDIR && node check-chrome.js"
  fi
else
  bad "Playwright" "not installed: run this script with --install (npm, no browser download)"
fi

section "GVM (solo step, off by default)"
ok "GVM is started only when a run answers yes to 'Do you want GVM for this run?' (gvm_solo)"

printf '\nResult: %d ok, %d failed, %d warnings\n' "$PASS" "$FAIL" "$WARN"
[ "$FAIL" -eq 0 ]
