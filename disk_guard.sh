#!/usr/bin/env bash
# Disk guard (the "pentest-disk-auto-prune" cron, every 30 min).
# When / reaches 95%, prune the Docker BUILD CACHE only.
# Never touches images, containers or volumes (see AGENTS.md, "Disk guard").
# Below 95% it exits without doing anything.
# Log: ~/tools/verdict/runs/disk_guard.log (cron output is not shown anywhere else).
set -u

LOG="$HOME/tools/verdict/runs/disk_guard.log"
mkdir -p "$(dirname "$LOG")"

usage_pct() {
  df --output=pcent / | tail -1 | tr -dc '0-9'
}

ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
use=$(usage_pct)
if [ -z "$use" ]; then
  echo "$ts ERROR could not read disk usage for /" >> "$LOG"
  exit 1
fi
if [ "$use" -lt 95 ]; then
  exit 0
fi

echo "$ts / at ${use}% -- pruning Docker build cache (docker builder prune -a -f)" >> "$LOG"
docker builder prune -a -f >> "$LOG" 2>&1
rc=$?
after=$(usage_pct)
echo "$ts prune exit=${rc}, / now at ${after:-?}%" >> "$LOG"
if [ -n "$after" ] && [ "$after" -ge 95 ]; then
  echo "$ts still >=95% after the build-cache prune. Nothing else was deleted -- human decision needed." >> "$LOG"
fi
exit 0
