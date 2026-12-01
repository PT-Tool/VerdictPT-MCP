#!/usr/bin/env bash
# setup.sh -- the one command that sets Verdict up on a machine.
#
#   bash install/setup.sh --check     read-only: every prerequisite, login, config and tool (default)
#   bash install/setup.sh --install   does everything that needs no sudo, then verifies it
#
# Run it from the repository (the folder that holds this install/ folder). It never runs sudo.
# Anything that needs sudo or an interactive login is printed as the exact command to run once.
set -u

MODE="${1:---check}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="${VERDICT_TOOLS:-$HOME/tools}"
NODE22="${VERDICT_NODE22:-$HOME/.local/node22/bin}"
VENV="$REPO/.venv"
PY="$VENV/bin/python"
SERVER="$REPO/unified-mcp/server.py"
PASS=0; FAIL=0; WARN=0
ok()   { printf '  [ok]    %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '  [FAIL]  %s\n          -> %s\n' "$1" "$2"; FAIL=$((FAIL+1)); }
warn() { printf '  [warn]  %s\n          -> %s\n' "$1" "$2"; WARN=$((WARN+1)); }
section() { printf '\n== %s ==\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
INSTALL=$([ "$MODE" = "--install" ] && echo 1 || echo 0)

echo "Verdict setup: repository $REPO, tools in $TOOLS, mode $MODE"

# --------------------------------------------------------------- prerequisites
section "system prerequisites (install once; this script never uses sudo)"
if have docker && docker info >/dev/null 2>&1; then ok "docker (daemon reachable)"
elif have docker; then bad "docker daemon" "sudo systemctl start docker && sudo usermod -aG docker \$USER  (then log out and back in)"
else bad "docker" "sudo apt-get install -y docker.io && sudo usermod -aG docker \$USER  (then log out and back in)"; fi
if have gh && gh auth status >/dev/null 2>&1; then ok "GitHub CLI logged in"
elif have gh; then bad "GitHub login" "gh auth login  (once; needed to clone the private repository)"
else bad "GitHub CLI" "sudo apt-get install -y gh  (or see https://cli.github.com)"; fi
if have go; then ok "go $(go version | awk '{print $3}')"
else warn "go" "needed only to rebuild the PentAGI backend: install from https://go.dev/dl and put it on PATH"; fi
if have python3.12; then ok "python3.12 (Strix venv)"
else bad "python3.12" "sudo apt-get install -y python3.12 python3.12-venv"; fi
if have python3 && python3 -m venv --help >/dev/null 2>&1; then ok "python3 with venv (Verdict MCP)"
else bad "python3 venv" "sudo apt-get install -y python3-venv"; fi
if [ -x "$NODE22/node" ]; then ok "node 22 ($NODE22)"
else bad "node 22" "install Node 22 into \$HOME/.local/node22 (official tarball from nodejs.org, extracted there), or set VERDICT_NODE22"; fi
if have claude; then ok "Claude Code CLI"
else bad "Claude Code CLI" "npm install -g @anthropic-ai/claude-code  (or the official installer), then: claude, /login"; fi
if [ -x "$NODE22/cmd" ]; then ok "Command Code CLI"
else bad "Command Code CLI" "$NODE22/npm install -g command-code"; fi
if have google-chrome || [ -x "$HOME/.local/bin/google-chrome" ]; then ok "Google Chrome (report screenshots, Playwright)"
else bad "Google Chrome" "install the .deb from https://www.google.com/chrome, or put google-chrome on PATH"; fi

# --------------------------------------------------------------------- logins
section "logins (once per machine)"
if [ -f "$HOME/.claude/.credentials.json" ]; then ok "Claude login present"
else bad "Claude login" "run: claude   then /login"; fi
if [ -x "$NODE22/cmd" ] && "$NODE22/cmd" status 2>/dev/null | grep -q "Authenticated"; then ok "Command Code login"
elif [ -x "$NODE22/cmd" ]; then bad "Command Code login" "$NODE22/cmd login"; fi

# ------------------------------------------------------- repository Python env
section "Verdict MCP environment"
if [ "$INSTALL" = 1 ] && [ ! -x "$PY" ] && have python3; then
  python3 -m venv "$VENV" && "$VENV/bin/pip" install -q -r "$REPO/unified-mcp/requirements.txt" \
    && ok "created $VENV (mcp)" || bad "virtualenv" "python3 -m venv $VENV && $VENV/bin/pip install -r unified-mcp/requirements.txt"
fi
if [ -x "$PY" ] && "$PY" -c "import mcp" >/dev/null 2>&1; then ok "virtualenv with mcp ($VENV)"
else bad "virtualenv" "run: bash install/setup.sh --install"; fi
if [ -f "$SERVER" ] && [ -x "$PY" ] && (cd "$REPO/unified-mcp" && "$PY" -c "import server" >/dev/null 2>&1); then
  ok "server.py imports cleanly"
else bad "server.py" "run: cd $REPO/unified-mcp && $PY -c 'import server' and fix the error it names"; fi

# --------------------------------------------------- generated, per-machine config
section "per-machine configuration (generated, not committed)"
if [ "$INSTALL" = 1 ]; then
  sed -e "s#@VERDICT_PYTHON@#$PY#g" -e "s#@VERDICT_SERVER@#$SERVER#g" \
    "$REPO/install/templates/opencode.json.in" > "$REPO/opencode.json" && ok "opencode.json written for this machine"
  python3 - "$PY" "$SERVER" "$REPO/.mcp.json" <<'PYEOF'
import json, sys
py, server, out = sys.argv[1:4]
json.dump({"mcpServers": {"verdict": {"command": py, "args": [server]}}}, open(out, "w"), indent=2)
print("  .mcp.json written for this machine")
PYEOF
  mkdir -p "$REPO/commandcode-headless" && cp "$REPO/.mcp.json" "$REPO/commandcode-headless/.mcp.json" \
    && echo "  commandcode-headless/.mcp.json written for this machine"
fi
[ -f "$REPO/commandcode-headless/.mcp.json" ] && ok "Command Code lockdown config present" \
  || bad "Command Code lockdown config" "run: bash install/setup.sh --install"
[ -f "$REPO/opencode.json" ] && ok "opencode.json present" || bad "opencode.json" "run: bash install/setup.sh --install"
[ -f "$REPO/.mcp.json" ] && ok ".mcp.json present" || bad ".mcp.json" "run: bash install/setup.sh --install"

# ------------------------------------------- register the MCP server with consoles
section "Verdict MCP registered with each console (user scope: available from any folder)"
if have claude; then
  if claude mcp list 2>/dev/null | grep -q "^verdict"; then ok "Claude Code: verdict registered"
  elif [ "$INSTALL" = 1 ]; then
    claude mcp add --scope user verdict -- "$PY" "$SERVER" >/dev/null 2>&1 \
      && ok "Claude Code: verdict registered (user scope)" \
      || bad "Claude Code registration" "claude mcp add --scope user verdict -- $PY $SERVER"
  else bad "Claude Code: verdict" "run: bash install/setup.sh --install"; fi
fi
if [ -x "$NODE22/cmd" ]; then
  if "$NODE22/cmd" mcp list 2>/dev/null | grep -q "verdict"; then ok "Command Code: verdict registered"
  elif [ "$INSTALL" = 1 ]; then
    "$NODE22/cmd" mcp add-json --scope user verdict "{\"command\":\"$PY\",\"args\":[\"$SERVER\"]}" >/dev/null 2>&1 \
      && ok "Command Code: verdict registered (user scope)" \
      || bad "Command Code registration" "$NODE22/cmd mcp add-json --scope user verdict '{\"command\":\"$PY\",\"args\":[\"$SERVER\"]}'"
  else bad "Command Code: verdict" "run: bash install/setup.sh --install"; fi
fi

# ----------------------------------------------------- tools and services
section "always-on MCP service (systemd user unit: the Verdict server on 127.0.0.1:8899)"
UNIT_DIR="$HOME/.config/systemd/user"
if command -v systemctl >/dev/null 2>&1 && systemctl --user is-system-running >/dev/null 2>&1; then
  if [ "$INSTALL" = 1 ] && [ -x "$PY" ]; then
    mkdir -p "$UNIT_DIR" && cat > "$UNIT_DIR/verdict-mcp.service" <<UNITEOF
[Unit]
Description=Verdict unified MCP server (streamable HTTP on 127.0.0.1:8899)
After=network.target

[Service]
Type=simple
WorkingDirectory=$REPO
ExecStart=$PY $SERVER --http
Restart=always
RestartSec=3
StandardOutput=append:$REPO/mcp-http.log
StandardError=append:$REPO/mcp-http.log

[Install]
WantedBy=default.target
UNITEOF
    systemctl --user daemon-reload && systemctl --user enable verdict-mcp.service >/dev/null 2>&1 \
      && systemctl --user restart verdict-mcp.service \
      && ok "verdict MCP service enabled and restarted from this checkout" \
      || bad "verdict MCP service" "systemctl --user restart verdict-mcp.service (see $REPO/mcp-http.log)"
    if loginctl show-user "$USER" -p Linger 2>/dev/null | grep -q "Linger=yes"; then
      ok "user services keep running after logout and reboot (linger on)"
    else
      warn "linger" "run once: sudo loginctl enable-linger $USER  (keeps the MCP service up when you are logged out)"
    fi
  elif systemctl --user is-active verdict-mcp.service >/dev/null 2>&1; then
    ok "verdict MCP service running"
  else
    bad "verdict MCP service" "run: bash install/setup.sh --install"
  fi
else
  warn "systemd user services" "not available: start the server by hand with: $PY $SERVER --http"
fi

section "tools (clone, pin, patch, build)"
if [ "$INSTALL" = 1 ]; then
  VERDICT_TOOLS="$TOOLS" bash "$REPO/install/bootstrap.sh" --apply || FAIL=$((FAIL+1))
else
  VERDICT_TOOLS="$TOOLS" bash "$REPO/install/bootstrap.sh" --check | grep -E '^ *\[(FAIL|warn)\]|^ *->|^Result' | sed 's/^/  /'
fi

section "services and checks"
if [ "$INSTALL" = 1 ]; then
  VERDICT_DIR="$REPO" VERDICT_TOOLS="$TOOLS" VERDICT_NODE22="$NODE22" bash "$REPO/install/verdict-install.sh" --install > /dev/null
fi
VERDICT_DIR="$REPO" VERDICT_TOOLS="$TOOLS" VERDICT_NODE22="$NODE22" bash "$REPO/install/verdict-install.sh" --check \
  | grep -E '^ *\[(FAIL|warn)\]|^ *->' | sed 's/^/  /'
[ "${PIPESTATUS[0]}" -eq 0 ] || FAIL=$((FAIL+1))

echo
printf 'Result: %d ok, %d failed, %d warnings\n' "$PASS" "$FAIL" "$WARN"
if [ "$FAIL" -eq 0 ]; then
  echo "Verdict is set up. Restart Claude Code and Command Code once so they load the verdict server."
  echo "GVM stays off until a run answers yes to 'Do you want GVM for this run?'."
fi
[ "$FAIL" -eq 0 ]
