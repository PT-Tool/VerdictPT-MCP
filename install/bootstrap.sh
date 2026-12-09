#!/usr/bin/env bash
# bootstrap.sh -- clone, pin, patch and build the Verdict tool set on this machine.
#
#   bootstrap.sh --check   read-only: is each pinned repo present, at its pin, with its
#                          patches applied? (default)
#   bootstrap.sh --apply   clone what is missing at its pin, apply the patches and overlays,
#                          then build (PentAGI images, Strix venv, Shannon worker, MCP venv).
#                          Never scans, never contacts a target, never deletes data.
#
# Patches are git patches against the pinned commit; overlays are whole files (the exact
# versions in use). Both live in this folder, so the tree is reproducible from pins.txt.
set -u
MODE="${1:---check}"
INSTALL="$(cd "$(dirname "$0")" && pwd)"
TOOLS="${VERDICT_TOOLS:-${TOOLS:-$HOME/tools}}"
BASE="$(cd "$INSTALL/.." && pwd)/tools"   # branch bases ship inside this repository
PATCHES="$INSTALL/patches"
OVERLAYS="$INSTALL/overlays"
NODE22="$HOME/.local/node22/bin"
ok()   { printf '  [ok]    %s\n' "$1"; }
bad()  { printf '  [FAIL]  %s\n          -> %s\n' "$1" "$2"; FAILS=$((FAILS+1)); }
warn() { printf '  [warn]  %s\n          -> %s\n' "$1" "$2"; }
FAILS=0
pin_of() { awk -v n="$1" '$1==n {print $3}' "$INSTALL/pins.txt"; }
repo_of() { awk -v n="$1" '$1==n {print $2}' "$INSTALL/pins.txt"; }

# clone_pinned NAME: clone if missing; check out the pin; never resets a dirty tree.
clone_pinned() {
  local name="$1" dir="$TOOLS/$1" pin; pin="$(pin_of "$name")"
  if [ ! -d "$dir/.git" ]; then
    if [ "$MODE" = "--apply" ]; then
      if [ "$name" = "verdict-mcp" ]; then
        gh repo clone PT-Tool/verdict-mcp "$dir" -- -q && git -C "$dir" checkout -q "$pin"
      else
        git clone -q "$(repo_of "$name")" "$dir" && git -C "$dir" checkout -q "$pin"
      fi && ok "$name cloned at pin ${pin:0:7}" || bad "$name clone" "clone of $name failed"
    else
      bad "$name" "not cloned: run: bash install/setup.sh --install (pin ${pin:0:7})"
    fi
    return
  fi
  local head; head="$(git -C "$dir" rev-parse HEAD 2>/dev/null)"
  if [ "${head:0:7}" = "${pin:0:7}" ]; then ok "$name at pin ${pin:0:7}"
  elif [ "$MODE" = "--apply" ] && [ -z "$(git -C "$dir" status --porcelain -uno)" ]; then
    git -C "$dir" checkout -q "$pin" && ok "$name moved to pin ${pin:0:7}" \
      || bad "$name checkout" "could not check out ${pin:0:7}"
  else
    warn "$name is at ${head:0:7}, not the pin ${pin:0:7}" "left as is: it has local work, or this is a check"
  fi
}

# apply_patch NAME PATCH: apply once; already-applied patches are recognised and skipped.
apply_patch() {
  local dir="$TOOLS/$1" patch="$PATCHES/$2"
  if git -C "$dir" apply --reverse --check "$patch" >/dev/null 2>&1; then ok "$1: $2 already applied"
  elif [ "$MODE" = "--apply" ] && git -C "$dir" apply --check "$patch" >/dev/null 2>&1; then
    git -C "$dir" apply "$patch" && ok "$1: applied $2"
  elif git -C "$dir" apply --check "$patch" >/dev/null 2>&1; then
    warn "$1: $2 not applied" "run: bash install/setup.sh --install"
  else
    bad "$1: $2" "does not apply to this tree"
  fi
}

# overlay SRC DST: copy whole files or whole folders (idempotent; only in --apply).
overlay() {
  local src="$1" dst="$2" name; name="$(basename "$dst")"
  if [ "$MODE" = "--apply" ]; then
    if [ -d "$src" ]; then mkdir -p "$dst" && cp -a "$src/." "$dst/" && ok "overlay $name"
    else mkdir -p "$(dirname "$dst")" && cp -a "$src" "$dst" && ok "overlay $name"; fi
  else
    if [ -d "$src" ]; then diff -rq "$src" "$dst" >/dev/null 2>&1 && ok "overlay $name in place" \
        || warn "overlay $name" "not in place: run: bash install/setup.sh --install"
    else cmp -s "$src" "$dst" 2>/dev/null && ok "overlay $name in place" \
        || warn "overlay $name" "not in place: run: bash install/setup.sh --install"; fi
  fi
}

# base_present PATH LABEL: the branch base file/folder an overlay is laid over.
base_present() { if [ -e "$1" ]; then ok "$2 present"; return 0; fi; warn "$2" "missing: fetched from the verdict-mcp clone in --apply"; return 1; }

echo "== pinned repositories =="
clone_pinned strix
clone_pinned pentagi
clone_pinned shannon
clone_pinned redamon
clone_pinned deep-eye
clone_pinned hexstrike-ai

echo "== patches and overlays =="
if [ -d "$TOOLS/strix/.git" ]; then
  apply_patch strix strix-core-runner.patch
  apply_patch strix strix-main-warmup.patch
  overlay "$BASE/strix/strix/claude_code" "$TOOLS/strix/strix/claude_code"
  overlay "$BASE/strix/tests/test_claude_code.py" "$TOOLS/strix/tests/test_claude_code.py"
fi
if [ -d "$TOOLS/pentagi/.git" ]; then
  for p in pentagi-config pentagi-registry pentagi-catalog pentagi-provider pentagi-models; do apply_patch pentagi "$p.patch"; done
  base_present "$BASE/pentagi/backend/pkg/providers/claude-code" pentagi-claude-code-base \
    && [ "$MODE" = "--apply" ] && overlay "$BASE/pentagi/backend/pkg/providers/claude-code" "$TOOLS/pentagi/backend/pkg/providers/claude-code"
  for f in "$OVERLAYS"/pentagi/claude-code/*; do overlay "$f" "$TOOLS/pentagi/backend/pkg/providers/claude-code/$(basename "$f")"; done
  overlay "$OVERLAYS/pentagi/migrations/20261201_120000_add_claude_code_provider.sql" "$TOOLS/pentagi/backend/migrations/sql/20261201_120000_add_claude_code_provider.sql"
  overlay "$OVERLAYS/pentagi/claude-session-sync.sh" "$TOOLS/pentagi/claude-session-sync.sh"
  overlay "$OVERLAYS/pentagi/Dockerfile" "$TOOLS/pentagi-claude/Dockerfile"
  overlay "$OVERLAYS/pentagi/claude-wrapper.sh" "$TOOLS/pentagi-claude/claude-wrapper.sh"
  overlay "$OVERLAYS/pentagi/console-wrapper.sh" "$TOOLS/pentagi-claude/console-wrapper.sh"
  overlay "$OVERLAYS/pentagi/opencode-wrapper.sh" "$TOOLS/pentagi-claude/opencode-wrapper.sh"
  overlay "$OVERLAYS/pentagi/opencode.json" "$TOOLS/pentagi-claude/opencode.json"
  overlay "$OVERLAYS/pentagi/console-cli.mjs" "$TOOLS/pentagi-claude/console-cli.mjs"
  overlay "$OVERLAYS/pentagi/docker-compose.override.yml" "$TOOLS/pentagi/docker-compose.override.yml"
fi
# The console shim is host-wide state for Strix/Shannon/PentAGI, not a repo overlay.
sh "$INSTALL/console-shim.sh" >/dev/null 2>&1 && ok "console shim present" \
  || warn "console shim" "run: sh install/console-shim.sh"
if [ -d "$TOOLS/shannon/.git" ]; then
  apply_patch shannon shannon-call-sites.patch
  base_present "$BASE/shannon/apps/worker/src/ai/claude/claude-executor.ts" shannon-executor-base \
    && [ "$MODE" = "--apply" ] && overlay "$BASE/shannon/apps/worker/src/ai/claude/claude-executor.ts" "$TOOLS/shannon/apps/worker/src/ai/claude/claude-executor.ts"
  overlay "$OVERLAYS/shannon/claude/claude-executor.ts" "$TOOLS/shannon/apps/worker/src/ai/claude/claude-executor.ts"
fi
[ -d "$TOOLS/deep-eye/.git" ] && apply_patch deep-eye deep-eye-local.patch
[ -d "$TOOLS/hexstrike-ai/.git" ] && apply_patch hexstrike-ai hexstrike-local.patch

if [ "$MODE" = "--apply" ]; then
  echo "== builds =="
  # Strix: venv from the patched source; the wrapper stays in ~/.strix/bin.
  if [ ! -x "$TOOLS/strix-venv/bin/strix" ] && have_py=$(command -v python3.12); then
    "$have_py" -m venv "$TOOLS/strix-venv" && "$TOOLS/strix-venv/bin/pip" install -q "$TOOLS/strix" pytest pytest-asyncio \
      && ok "Strix venv built from the patched source" || bad "Strix venv" "pip install of $TOOLS/strix failed"
  fi
  # PentAGI: base image from the patched backend, then the derived Claude image.
  if docker image inspect pentagi-claude-base:local >/dev/null 2>&1; then ok "PentAGI base image present"
  elif docker build -q -t pentagi-claude-base:local "$TOOLS/pentagi" >/dev/null 2>&1; then ok "PentAGI base image built"
  else bad "PentAGI base image" "docker build -t pentagi-claude-base:local $TOOLS/pentagi  (needs Docker and Go module access)"; fi
  # The derived image copies the Claude Code binary of this machine. The official installer puts it in
  # ~/.local/share/claude/versions; an npm-only install does not, and then this build cannot run.
  CLAUDE_VERS="$HOME/.local/share/claude/versions"
  CONSOLE_BIN="$HOME/.opencode/bin"
  if docker image inspect pentagi-claude:local >/dev/null 2>&1; then ok "PentAGI console image present"
  elif [ ! -d "$CLAUDE_VERS" ]; then bad "PentAGI console image" "no Claude Code binary folder at $CLAUDE_VERS: install Claude Code with the official installer, then run setup again"
  elif [ ! -x "$CONSOLE_BIN/opencode" ]; then bad "PentAGI console image" "no OpenCode binary at $CONSOLE_BIN/opencode: install OpenCode, then run setup again"
  elif docker build -q -t pentagi-claude:local --build-context claudebin="$CLAUDE_VERS" --build-context consolebin="$CONSOLE_BIN" "$TOOLS/pentagi-claude" >/dev/null 2>&1; then ok "PentAGI console image built"
  else bad "PentAGI console image" "docker build -t pentagi-claude:local --build-context claudebin=$CLAUDE_VERS --build-context consolebin=$CONSOLE_BIN $TOOLS/pentagi-claude"; fi
  # Shannon: install and build the worker under Node 22.
  if [ -d "$TOOLS/shannon" ] && [ -x "$NODE22/node" ]; then
    (cd "$TOOLS/shannon" && PATH="$NODE22:$PATH" npx --yes pnpm@10.33.0 install --frozen-lockfile >/dev/null 2>&1) \
      && (cd "$TOOLS/shannon/apps/worker" && PATH="$NODE22:$PATH" ./../../node_modules/.bin/tsc -p tsconfig.json >/dev/null 2>&1) \
      && ok "Shannon worker built (Node 22)" || bad "Shannon worker" "pnpm install or tsc failed"
  fi
  # HexStrike: its own virtualenv from its own requirements (the MCP server calls it on :8888).
  if [ -d "$TOOLS/hexstrike-ai" ] && [ ! -x "$TOOLS/hexstrike-ai/hexstrike_env/bin/python" ] && have_py=$(command -v python3); then
    "$have_py" -m venv "$TOOLS/hexstrike-ai/hexstrike_env" && [ -f "$TOOLS/hexstrike-ai/requirements.txt" ] \
      && "$TOOLS/hexstrike-ai/hexstrike_env/bin/pip" install -q -r "$TOOLS/hexstrike-ai/requirements.txt" \
      && ok "HexStrike virtualenv built from its requirements" || bad "HexStrike virtualenv" "pip install -r requirements.txt failed"
  fi
  # Deep Eye: the virtualenv verdict runs it from (.deep-venv), built from its own requirements.
  if [ -d "$TOOLS/deep-eye" ] && [ ! -x "$TOOLS/deep-eye/.deep-venv/bin/python" ] && have_py=$(command -v python3); then
    "$have_py" -m venv "$TOOLS/deep-eye/.deep-venv" && "$TOOLS/deep-eye/.deep-venv/bin/pip" install -q -r "$TOOLS/deep-eye/requirements.txt" \
      && ok "Deep Eye virtualenv built from its requirements" || bad "Deep Eye virtualenv" "pip install -r requirements.txt failed"
  fi
  # RedAmon: its installer takes flags and asks nothing. Runs only when RedAmon is not installed yet.
  if [ -x "$TOOLS/redamon/redamon.sh" ] && ! docker image inspect redamon-webapp:latest >/dev/null 2>&1; then
    (cd "$TOOLS/redamon" && ./redamon.sh install --cpu > "$TOOLS/redamon/verdict-install.log" 2>&1) \
      && ok "RedAmon installed (log: $TOOLS/redamon/verdict-install.log)" \
      || bad "RedAmon install" "see $TOOLS/redamon/verdict-install.log"
  fi
fi
echo
echo "Result: $([ "$FAILS" -eq 0 ] && echo 'no failures' || echo "$FAILS failure(s)")"
[ "$FAILS" -eq 0 ]
