#!/bin/sh
# claude-session-sync.sh — scope the operator's ACTIVE Claude session for
# the PentAGI backend container.
#
# The PentAGI backend runs in a Docker container, and the `claude` child it
# spawns runs inside that container too — so the child needs the operator's
# Claude login inside the container. The whole ~/.claude/.credentials.json
# must NEVER be mounted there: it also holds OAuth tokens for other
# services (asana, atlassian, figma, intercom, linear, notion, slack),
# and the container runs as root.
#
# This script runs ON THE HOST, under the operator's own account. It reads
# the operator's own credentials file, extracts ONLY the Claude login
# ("claudeAiOauth" — the active session's own token; no new session, no
# new token, no `claude setup-token`), and writes it to a scoped file the
# container mounts instead:
#
#   sh tools/pentagi/claude-session-sync.sh
#   docker run ... -v ~/.claude/pentagi-credentials.json:/root/.claude/.credentials.json ...
#
# Token values are never printed, logged, or copied anywhere else. The
# scoped file is the container's copy of the active session's login; the
# binary refreshes it in place. If the console session ever reports an
# auth failure after container runs, re-run this script to re-sync.
#
# Usage: claude-session-sync.sh [--check] [source] [dest]
#   --check  verify a file contains only the Claude login (key names only,
#            never values); exit 0 if clean, 1 if it carries other logins
#   source   default ~/.claude/.credentials.json
#   dest     default ~/.claude/pentagi-credentials.json
set -eu

command -v python3 >/dev/null 2>&1 || { echo "error: python3 is required (for JSON handling)" >&2; exit 1; }

CHECK=0
if [ "${1:-}" = "--check" ]; then
  CHECK=1
  shift
fi

if [ "$CHECK" = "1" ]; then
  FILE="${1:-$HOME/.claude/pentagi-credentials.json}"
  python3 - "$FILE" <<'PYEOF'
import json, sys
path = sys.argv[1]
try:
    with open(path) as f:
        data = json.load(f)
except FileNotFoundError:
    print(f"error: no file at {path}", file=sys.stderr)
    sys.exit(1)
except json.JSONDecodeError as e:
    print(f"error: {path} is not valid JSON: {e}", file=sys.stderr)
    sys.exit(1)
offenders = sorted(k for k in data if k != "claudeAiOauth")
if offenders:
    print(f"FAIL: {path} contains other logins: {', '.join(offenders)} — mount only the Claude login", file=sys.stderr)
    sys.exit(1)
print(f"OK: {path} contains only the Claude login")
PYEOF
  exit $?
fi

SOURCE="${1:-$HOME/.claude/.credentials.json}"
DEST="${2:-$HOME/.claude/pentagi-credentials.json}"

if [ "$SOURCE" = "$DEST" ]; then
  echo "error: source and dest must differ — refusing to overwrite the original credentials file" >&2
  exit 1
fi

python3 - "$SOURCE" "$DEST" <<'PYEOF'
import json, os, sys
src, dst = sys.argv[1], sys.argv[2]
try:
    with open(src) as f:
        data = json.load(f)
except FileNotFoundError:
    print(f"error: no credentials file at {src} — run `claude` and sign in on the host first", file=sys.stderr)
    sys.exit(1)
except json.JSONDecodeError as e:
    print(f"error: {src} is not valid JSON: {e}", file=sys.stderr)
    sys.exit(1)
if "claudeAiOauth" not in data:
    print("error: no Claude login (claudeAiOauth) in source — run `claude` and sign in on the host first", file=sys.stderr)
    sys.exit(1)
scoped = {"claudeAiOauth": data["claudeAiOauth"]}
tmp = dst + ".tmp"
with open(tmp, "w") as f:
    json.dump(scoped, f)
os.chmod(tmp, 0o600)
os.replace(tmp, dst)
print(f"wrote scoped Claude-only credentials to {dst} (mode 0600)")
print("mount it in the backend container as ~/.claude/.credentials.json:")
print(f"  -v {dst}:/root/.claude/.credentials.json")
print("never mount the whole ~/.claude/.credentials.json: it holds logins for other services")
PYEOF

# The model the operator picked with /model lives in the host settings file.
# Carry ONLY that key into the container, so the container's `claude` uses the
# same model without any model being pinned in the provider.
SETTINGS_SRC="${SETTINGS_SRC:-$HOME/.claude/settings.json}"
SETTINGS_DST="${SETTINGS_DST:-$HOME/.claude/pentagi-settings.json}"
python3 - "$SETTINGS_SRC" "$SETTINGS_DST" <<'PYEOF'
import json, os, sys
src, dst = sys.argv[1], sys.argv[2]
model = None
try:
    with open(src) as f:
        model = json.load(f).get("model")
except (FileNotFoundError, json.JSONDecodeError):
    pass
scoped = {"model": model} if model else {}
tmp = dst + ".tmp"
with open(tmp, "w") as f:
    json.dump(scoped, f)
os.chmod(tmp, 0o600)
os.replace(tmp, dst)
print(f"wrote scoped model setting to {dst} (model: {model or 'none chosen with /model'})")
PYEOF
