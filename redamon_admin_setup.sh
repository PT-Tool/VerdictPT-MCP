#!/bin/bash
# One-time RedAmon admin setup (2026-11-27 CLI fix).
# Generates a random password, stores it 0600, brings the stack up with
# ADMIN_* env vars (non-interactive create), verifies via check-admin.mjs,
# then stops the stack. NEVER prints the password value.
set -e
cd ~/tools/redamon
PW=$(openssl rand -hex 16)
printf 'ADMIN_NAME=admin\nADMIN_EMAIL=admin@redamon.local\nADMIN_PASSWORD=%s\n' "$PW" > ~/tools/verdict/.redamon-admin.env
chmod 600 ~/tools/verdict/.redamon-admin.env
set -a
# shellcheck disable=SC1091
. ~/tools/verdict/.redamon-admin.env
set +a
./redamon.sh up > ~/tools/redamon-admin-up.log 2>&1
echo "UP DONE rc=$?"
docker compose exec -T webapp node scripts/check-admin.mjs > ~/tools/redamon-admin-check.log 2>&1 || true
echo "ADMIN CHECK:"
cat ~/tools/redamon-admin-check.log
./redamon.sh down >> ~/tools/redamon-admin-up.log 2>&1 || true
echo "ADMIN SETUP COMPLETE"
