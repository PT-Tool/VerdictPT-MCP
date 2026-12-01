#!/bin/bash
: "${PENTAGI_DEFAULT_PASSWORD:?set PENTAGI_DEFAULT_PASSWORD to the PentAGI default admin password}"
# One-time PentAGI default-admin password change (2026-11-27 CLI fix).
# API-only (POST /auth/login, PUT /user/password). Random password is
# generated ON the box and stored 0600; NEVER printed (only HTTP codes
# are echoed). Verifies the new login works, then cleans up cookies.
set -u
cd ~/tools/pentagi
NEW_PW=$(tr -dc 'A-Za-z0-9!@#$%^&*_' < /dev/urandom | head -c 24)
printf 'PENTAGI_ADMIN_EMAIL=admin@example.com\nPENTAGI_ADMIN_PASSWORD=%s\n' "$NEW_PW" > ~/tools/verdict/.pentagi-admin.env
chmod 600 ~/tools/verdict/.pentagi-admin.env
JAR=/tmp/pentagi-cookies.txt
LOGIN_JSON=/tmp/pentagi-login.json
rm -f "$JAR" "$LOGIN_JSON"
CODE=$(curl -sk -c "$JAR" -o "$LOGIN_JSON" -w "%{http_code}" -X POST https://127.0.0.1:8443/api/v1/auth/login -H 'Content-Type: application/json' -d "{\"mail\":\"admin@example.com\",\"password\":\"${PENTAGI_DEFAULT_PASSWORD}\"}")
echo "LOGIN(default) HTTP=$CODE"
TOK=$(python3 -c "import json; d=json.load(open('$LOGIN_JSON')); print(d.get('token') or d.get('access_token') or (d.get('data') or {}).get('token') or '')" 2>/dev/null)
AUTH=()
[ -n "$TOK" ] && AUTH=(-H "Authorization: Bearer $TOK")
PAYLOAD=$(NEW_PW="$NEW_PW" python3 -c "import json,os; print(json.dumps({'current_password':os.environ['PENTAGI_DEFAULT_PASSWORD'],'password':os.environ['NEW_PW'],'confirm_password':os.environ['NEW_PW']}))")
CODE2=$(curl -sk -b "$JAR" "${AUTH[@]}" -o /dev/null -w "%{http_code}" -X PUT https://127.0.0.1:8443/api/v1/user/password -H 'Content-Type: application/json' -d "$PAYLOAD")
echo "CHANGE HTTP=$CODE2"
JAR2=/tmp/pentagi-cookies2.txt
rm -f "$JAR2"
PAYLOAD2=$(NEW_PW="$NEW_PW" python3 -c "import json,os; print(json.dumps({'mail':'admin@example.com','password':os.environ['NEW_PW']}))")
CODE3=$(curl -sk -c "$JAR2" -o /dev/null -w "%{http_code}" -X POST https://127.0.0.1:8443/api/v1/auth/login -H 'Content-Type: application/json' -d "$PAYLOAD2")
echo "RELOGIN(new) HTTP=$CODE3"
rm -f "$JAR" "$JAR2" "$LOGIN_JSON"
if [ "$CODE2" = "200" ] && [ "$CODE3" = "200" ]; then echo "PENTAGI ADMIN PASSWORD CHANGED + VERIFIED"; else echo "PENTAGI ADMIN PASSWORD CHANGE FAILED (change=$CODE2 relogin=$CODE3)"; fi
