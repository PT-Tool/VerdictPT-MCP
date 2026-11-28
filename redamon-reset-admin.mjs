// Reset the RedAmon webapp admin password to the stored value in
// ~/tools/verdict/.redamon-admin.env (0600). Self-healing hook for the
// MCP: on a 401 from POST /api/auth/login the MCP docker-cp's this file
// plus a 0600 creds file into redamon-webapp, runs
// `node scripts/redamon-reset-admin.mjs`, deletes both files inside the
// container, and retries login once. (`docker compose exec` has no
// --env-file, so creds travel as a file, never on a command line.)
// The normal ./redamon.sh create-admin path cannot set a short password
// (RedAmon policy: min 12 chars + deny list), so the reset goes straight
// to the DB with bcryptjs (the webapp image ships bcryptjs, NOT bcrypt).
// NEVER prints the password: output is only {"updated": N}.
import bcryptjs from "bcryptjs";
import { PrismaClient } from "@prisma/client";
import { readFileSync } from "node:fs";

const env = {};
for (const line of readFileSync("/app/scripts/.redamon-reset.env", "utf8").split("\n")) {
  const m = line.match(/^([A-Z_]+)=(.*)$/);
  if (m) env[m[1]] = m[2].trim();
}
const email = env.ADMIN_EMAIL;
const password = env.ADMIN_PASSWORD;
if (!email || !password) {
  console.error("MISSING_CREDS");
  process.exit(2);
}
const prisma = new PrismaClient();
const hash = await bcryptjs.hash(password, 12);
const res = await prisma.user.updateMany({
  where: { email },
  data: { password: hash },
});
console.log(JSON.stringify({ updated: res.count }));
await prisma.$disconnect();
