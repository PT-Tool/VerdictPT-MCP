# Neo4j admin password -> <your-admin-password> (DONE 2026-11-28)

User decision 2026-11-27: every login on the box is <your-admin-password>.
The reset was DONE 2026-11-28 during the GVM maintenance window
(stack stopped): DB password is now <your-admin-password> (verified login
`cypher-shell -u neo4j -p admin "RETURN 1"`), pinned as
NEO4J_PASSWORD=admin in ~/tools/redamon/.env.

## What was learned doing it (read before ever changing it again)

(a) Neo4j 5.26 enforces a MINIMUM password length of 8 — `ALTER USER
    neo4j SET PASSWORD '*****'` is rejected with "A password must be
    at least 8 characters." The same check runs at CONTAINER START:
    the entrypoint validates NEO4J_AUTH=neo4j/admin against the
    minimum, so a container started with the 5-char password
    crash-loops.
(b) The persistent fix is ~/tools/redamon/docker-compose.override.yml
    (auto-loaded by Compose, no upstream file edit), containing:
    services: neo4j: environment:
      NEO4J_dbms_security_auth__minimum__password__length: "1"
    The env var name uses DOUBLE underscores — single underscores are
    parsed as dots and fail with "Unrecognized setting. No declared
    setting with name: dbms.security.auth.minimum.password.length"
    and the container crash-loops. Do NOT delete the override file.
(c) SEQUENCE: pin .env ONLY AFTER the DB change succeeds. An early
    unconditional pin once left .env saying admin while the DB still
    had the old password.
(d) Recovery path if the old password is lost from .env:
    ~/tools/redamon/.env.bak-cli-strip (Nov 27 14:54) holds the
    original NEO4J_PASSWORD (verify length 48 before use), restore
    .env from it, verify auth, then run the ALTER.
(e) `docker compose up` bare uses compose defaults neo4j 8 CPUs /
    agent 8 CPUs and Docker rejects them on this 4-vCPU box ("range
    of CPUs is from 0.01 to 4.00"). Always start via redamon.sh
    (its export_cpu_caps clamps each cap to nproc), or export e.g.
    NEO4J_CPUS=4 for a bare compose call.

## Original procedure (for reference; the reset is done)

Apply ONLY with the stack down (`cd ~/tools/redamon && ./redamon.sh down`):

1. Change the DB password (current password is in ~/tools/redamon/.env as
   NEO4J_PASSWORD; the new password is the standard <your-admin-password>):
   docker exec redamon-neo4j cypher-shell -u neo4j -p "$OLD" \
     "ALTER USER neo4j SET PASSWORD '*****';"
   (Note: `docker exec redamon-neo4j` fails while the container is down --
   start Neo4j alone first if needed:
   `cd ~/tools/redamon && docker compose up -d neo4j`, wait for healthy,
   run the ALTER, then `docker compose stop neo4j`.)
2. Pin the same value in the env file so the stack picks it up on next up:
   sed -i "s/^NEO4J_PASSWORD=.*/NEO4J_PASSWORD=admin/" ~/tools/redamon/.env
   -- ONLY after step 1 succeeded (see (c) above).
3. Verify (status only, after the next `redamon.sh up`):
   docker exec redamon-neo4j cypher-shell -u neo4j -p admin \
     --format plain "RETURN 1 AS ok;"
   Expect `ok` / `1`. The MCP's CypherFix path reads NEO4J_PASSWORD from
   the same .env, so it keeps working once both sides agree.
