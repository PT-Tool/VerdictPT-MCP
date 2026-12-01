#!/usr/bin/env bash
# install_scanners.sh -- installs the scanner tools the unified MCP pipeline
# calls through hexstrike_tool (server.py allowlist). Idempotent: re-run safely.
#
#   whatweb  -- Ruby gem/system package; checked, not installed here
#   nmap     -- system package (apt install nmap); checked, not installed here
#   wafw00f  -- Python, installed into an isolated venv, symlinked into ~/.local/bin
#   wpscan   -- Ruby gem; needs ruby development headers (sudo apt install
#               ruby-dev libyajl-dev). This script does NOT run sudo.
#
# Nothing here scans a target. It only installs and checks binaries.
set -u
BIN="$HOME/.local/bin"
mkdir -p "$BIN"
export PATH="$BIN:$PATH"
status=0

say() { printf '%-10s %s\n' "$1" "$2"; }

# --- wafw00f (isolated venv, avoids PEP 668 "externally managed" error)
VENV="$HOME/tools/wafw00f-venv"
if [ ! -x "$VENV/bin/wafw00f" ]; then
  python3 -m venv "$VENV" && "$VENV/bin/pip" install -q wafw00f || status=1
fi
if [ -x "$VENV/bin/wafw00f" ]; then
  ln -sf "$VENV/bin/wafw00f" "$BIN/wafw00f"
  say wafw00f "OK ($BIN/wafw00f)"
else
  say wafw00f "MISSING -- venv install failed"
fi

# --- testssl.sh (pinned release v3.2.5, cloned from GitHub, no sudo needed)
TESTSSL="$HOME/tools/testssl.sh"
if [ ! -d "$TESTSSL/.git" ]; then
  git clone -q --depth 1 --branch v3.2.5 https://github.com/testssl/testssl.sh.git "$TESTSSL" || status=1
fi
if [ -x "$TESTSSL/testssl.sh" ]; then
  ln -sf "$TESTSSL/testssl.sh" "$BIN/testssl.sh"
  say testssl.sh "OK (v3.2.5, $BIN/testssl.sh)"
else
  say testssl.sh "MISSING -- git clone failed"; status=1
fi

# --- katana v1.8.0: prebuilt release, SHA-256 verified against the published checksums.
KATANA_VER=1.8.0
KATANA_DIR="$HOME/tools/katana-$KATANA_VER"
KATANA_SHA="cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2"
if [ ! -x "$KATANA_DIR/katana" ]; then
  mkdir -p "$KATANA_DIR" && (cd "$KATANA_DIR" && \
    curl -sL -o katana.zip "https://github.com/projectdiscovery/katana/releases/download/v$KATANA_VER/katana_${KATANA_VER}_linux_amd64.zip" && \
    [ "$(sha256sum katana.zip | awk '{print $1}')" = "$KATANA_SHA" ] && \
    python3 -I -c "import zipfile;zipfile.ZipFile('katana.zip').extract('katana','.')" && \
    chmod +x katana) || { rm -f "$KATANA_DIR/katana"; status=1; }
fi
if [ -x "$KATANA_DIR/katana" ]; then
  ln -sf "$KATANA_DIR/katana" "$BIN/katana"
  say katana "OK (v$KATANA_VER, sha256 verified)"
else
  say katana "MISSING -- download or checksum failed"; status=1
fi

# --- arjun 2.2.7: Python, isolated venv (same PEP 668 reason as wafw00f).
ARJUN_VENV="$HOME/tools/arjun-venv"
if [ ! -x "$ARJUN_VENV/bin/arjun" ]; then
  python3 -m venv "$ARJUN_VENV" && "$ARJUN_VENV/bin/pip" install -q arjun==2.2.7 || status=1
fi
if [ -x "$ARJUN_VENV/bin/arjun" ]; then
  ln -sf "$ARJUN_VENV/bin/arjun" "$BIN/arjun"
  say arjun "OK (2.2.7, $BIN/arjun)"
else
  say arjun "MISSING -- venv install failed"; status=1
fi

# --- openssl ships with the OS; only checked here.
if command -v openssl >/dev/null 2>&1; then say openssl "OK ($(openssl version))"; else say openssl "MISSING -- sudo apt install openssl"; status=1; fi

# --- wpscan: official WPScan image, pinned by digest, run through a wrapper.
# Chosen over the gem because it needs no sudo (the gem needs ruby-dev + libyajl-dev).
# Needs docker usable by this user (docker group).
WPSCAN_DIGEST="sha256:428abd3f648d7b1f19961fb6f9130fd0be2bc2afd0bc4cf9c57a53c990f8720d"
if docker info >/dev/null 2>&1; then
  if ! docker image inspect "wpscanteam/wpscan@$WPSCAN_DIGEST" >/dev/null 2>&1; then
    docker pull -q "wpscanteam/wpscan@$WPSCAN_DIGEST" >/dev/null 2>&1 || status=1
  fi
  cat > "$BIN/wpscan" <<WRAP
#!/usr/bin/env bash
# wpscan wrapper (written by install_scanners.sh). Mounts only the current dir.
set -eu
env_args=()
[ -n "\${WPSCAN_API_TOKEN:-}" ] && env_args=(-e WPSCAN_API_TOKEN)
exec docker run --rm -i "\${env_args[@]}" -v "\$PWD:/out" -w /out "wpscanteam/wpscan@$WPSCAN_DIGEST" "\$@"
WRAP
  chmod +x "$BIN/wpscan"
  say wpscan "OK (docker image pinned, $BIN/wpscan)"
else
  say wpscan "MISSING -- docker is not usable by this user"; status=1
fi

# --- already-installed tools the allowlist relies on
for t in nmap whatweb; do
  if command -v "$t" >/dev/null 2>&1; then say "$t" "OK"; else say "$t" "MISSING -- sudo apt install $t (whatweb: apt or gem)"; status=1; fi
done

exit $status
