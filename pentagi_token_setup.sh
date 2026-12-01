#!/bin/bash
# Mint PentAGI API token for the pipeline (2026-11-27 CLI fix).
# API-only: login with the stored admin password, POST /api/v1/tokens/.
# Requires COOKIE_SIGNING_SALT != "salt" in pentagi .env (token creation
# is disabled with the default salt) -- that is fixed by the caller
# before running this script. The token value is NEVER printed; only
# HTTP codes are echoed. It is stored in ~/tools/verdict/.pentagi-token.env
# (0600) -- NOT in setup.env (setup.env was removed 2026-11-27 with all
# per-tool model wiring; the token is an admin credential, not a model key).
set -u
cd ~/tools/pentagi
ADMIN_PW=$(grep '^PENTAGI_ADMIN_PASSWORD=' ~/tools/verdict/.pentagi-admin.env | cut -d= -f2-)
JAR=/tmp/pentagi-cookies3.txt
TOK_JSON=/tmp/pentagi-token.json
rm -f "$JAR" "$TOK_JSON"
CODE=$(curl -sk -c "$JAR" -o /dev/null -w "%{http_code}" -X POST https://127.0.0.1:8443/api/v1/auth/login -H 'Content-Type: application/json' -d '{"mail":"admin@example.com","password":"'"$ADMIN_PW"'"}')
echo "LOGIN HTTP=$CODE"
CODE2=$(curl -sk -b "$JAR" -o "$TOK_JSON" -w "%{http_code}" -X POST https://127.0.0.1:8443/api/v1/tokens/ -H 'Content-Type: application/json' -d '{"name":"pipeline","ttl":94608000}')
echo "MINT HTTP=$CODE2"
TOK=$(python3 -c "import json; d=json.load(open('$TOK_JSON')); print((d.get('data') or {}).get('token') or d.get('token') or '')" 2>/dev/null)
if [ "$CODE2" = "201" ] && [ -n "$TOK" ]; then
  printf 'PENTAGI_API_TOKEN=%s\n' "$TOK" > ~/tools/verdict/.pentagi-token.env
  chmod 600 ~/tools/verdict/.pentagi-token.env
  echo "TOKEN STORED in .pentagi-token.env (0600)"
  CODE3=$(curl -sk -o /dev/null -w "%{http_code}" https://127.0.0.1:8443/api/v1/flows -H "Authorization: Bearer $TOK")
  echo "TOKEN CHECK (GET /api/v1/flows) HTTP=$CODE3"
else
  echo "MINT FAILED -- response was:"
  python3 -c "import json; d=json.load(open('$TOK_JSON')); print(str(d)[:300])" 2>/dev/null || cat "$TOK_JSON" | head -c 300
  echo
fi
rm -f "$JAR" "$TOK_JSON"
