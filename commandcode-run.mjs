#!/usr/bin/env node
// commandcode-run.mjs — run the pipeline's AI console headlessly with Command
// Code (`cmd -p`), the third console next to claude-run.mjs (Claude Code) and
// verdict-run.mjs (OpenCode). Same rules as the other two:
//  - the console runs on its SAVED LOGIN (`cmd login`). The runner removes
//    COMMAND_CODE_API_KEY and related variables from the child environment (console-env.mjs).
//  - MCP ONLY. The run starts in commandcode-headless/, whose settings use
//    permission mode dont-ask with an allow list of mcp__verdict__* and deny
//    rules for every file, shell, web and scheduling tool. Anything not allowed
//    is denied. The runner also kills the run if a non-Verdict tool ever runs.
//  - Human approval first. The exact proposal is printed; no "y" = no run.
//  - Envelope: findings go to the backend validator (server.py validate-envelope);
//    this runner never writes findings.json.
//  - Scope: the target must be in scope.txt.
// Models: deepseek/deepseek-v4.1-flash and z-ai/glm-5.3-flash (Command Code's
// open-model catalog; see `cmd --list-models`). Usage:
//   node commandcode-run.mjs [--model <id>] [--target <url>] [--stages A,B] [--dry-run] "prompt"

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";
import { childEnv } from "./console-env.mjs";
import { extractEnvelope, applyEnvelopeViaBackend, ALLOWED_MCP_TOOLS } from "./claude-run.mjs";

export const PIPELINE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
export const LOCKDOWN_DIR = path.join(PIPELINE_DIR, "commandcode-headless");
export const DEFAULT_MODEL = "deepseek/deepseek-v4.1-flash";
export const MAX_PROMPT_CHARS = 30000;
const APPROVALS_LOG = path.join(PIPELINE_DIR, "approvals.log");

/** Find the `cmd` binary: PATH first, then the Node install that holds Command Code. */
export function findCmd() {
  for (const dir of (process.env.PATH || "").split(path.delimiter).filter(Boolean)) {
    const c = path.join(dir, "cmd");
    if (fs.existsSync(c) && fs.statSync(c).isFile()) return c;
  }
  const fallback = path.join(os.homedir(), ".local", "node22", "bin", "cmd");
  return fs.existsSync(fallback) ? fallback : null;
}

/** true only when `cmd status` reports a saved login. Never reads the credential file. */
export function commandCodeLoggedIn(bin = findCmd()) {
  if (!bin) return false;
  const res = spawnSync(bin, ["status"], { env: childEnv(process.env), encoding: "utf8", timeout: 30_000 });
  const out = `${res.stdout || ""}${res.stderr || ""}`;
  return res.status === 0 && !/not authenticated/i.test(out);
}

/** Lockdown must be intact before any run: dont-ask, MCP-only allow list, read/shell/write denied. */
export function lockdownProblems(dir = LOCKDOWN_DIR) {
  const file = path.join(dir, ".commandcode", "settings.json");
  let p;
  try {
    p = JSON.parse(fs.readFileSync(file, "utf8")).permissions || {};
  } catch (e) {
    return [`${file} missing or unreadable (${e.message})`];
  }
  const problems = [];
  if (p.defaultMode !== "dont-ask") problems.push("defaultMode must be dont-ask");
  if (!(p.allow || []).includes("mcp__verdict__*")) problems.push("allow must include mcp__verdict__*");
  for (const must of ["Read", "Shell", "Edit", "Write"]) {
    if (!(p.deny || []).includes(must)) problems.push(`deny must include ${must}`);
  }
  if (!fs.existsSync(path.join(dir, ".mcp.json"))) problems.push(".mcp.json missing in the lockdown dir");
  return problems;
}

// Command Code's own read-only schema lookup. It loads deferred tool schemas and
// cannot run anything, so it is allowed; every other non-Verdict tool still stops the run.
export const HARNESS_LOOKUP_TOOLS = ["search_tools"];

/** A tool name is allowed only when it is a Verdict MCP tool or a harness lookup tool. */
export function isVerdictTool(name) {
  const n = String(name || "");
  return n.startsWith("mcp__verdict__") || ALLOWED_MCP_TOOLS.includes(n) || HARNESS_LOOKUP_TOOLS.includes(n);
}

/** Read one NDJSON frame; returns { tool } for a tool that ran, { result } for the final line. */
export function parseFrame(line) {
  let ev;
  try {
    ev = JSON.parse(line);
  } catch {
    return {};
  }
  if (ev.type === "event" && ev.event && ev.event.type === "tool_running") return { tool: ev.event.toolName };
  if (ev.type === "result") return { result: ev };
  return {};
}

function scopeContains(target) {
  try {
    const lines = fs.readFileSync(path.join(PIPELINE_DIR, "scope.txt"), "utf8").split("\n");
    const host = target.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
    return lines.map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith("#")).some((entry) => {
      const e = entry.replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
      return host === e || host.endsWith("." + e);
    });
  } catch {
    return false;
  }
}

function logApproval(decision, note, target = "", command = "") {
  const rec = { ts: new Date().toISOString(), stage: "", tool: "commandcode-run", target, command, decision, note };
  try {
    fs.appendFileSync(APPROVALS_LOG, JSON.stringify(rec) + "\n");
  } catch {
    /* logging must never block a decision */
  }
}

function askYesNo(question) {
  if (!process.stdin.isTTY) return Promise.resolve(false);
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (ans) => {
      rl.close();
      resolve(/^y(es)?$/i.test(String(ans).trim()));
    });
  });
}

/**
 * Run one prompt through headless Command Code.
 * @returns {Promise<{text, isError, durationMs, sessionId, toolsUsed, envelopeApplied, findingsWritten}>}
 */
export async function runCommandCodePipeline(prompt, { model = DEFAULT_MODEL, target = null, stages = null, dryRun = false, timeoutMs = 600_000 } = {}) {
  const started = Date.now();
  const bin = findCmd();
  if (!bin) throw new Error("cmd (Command Code) not found. Install it, then run `cmd login` once.");
  if (prompt.length > MAX_PROMPT_CHARS) throw new Error(`prompt too long (${prompt.length} > ${MAX_PROMPT_CHARS})`);
  if (target && !scopeContains(target)) throw new Error(`REFUSED: ${target} is NOT in scope.txt — add it first (add_scope_target), only for systems the trainer named`);
  const problems = lockdownProblems();
  if (problems.length) throw new Error("REFUSED: Command Code lockdown is not intact: " + problems.join("; "));
  const stageList = stages ? [...new Set(stages.map((s) => String(s).trim().toUpperCase()))] : [];

  const proposal = [
    "PIPELINE PROPOSAL (Command Code) — read before approving:",
    "  console       : cmd -p (saved Command Code login)",
    `  model         : ${model}`,
    `  target        : ${target || "(none — planning only, no tool will run)"}`,
    `  stages        : ${stageList.length ? stageList.join(", ") : "(none specified — follow the prompt)"}`,
    `  allowed tools : ONLY the unified Verdict MCP tools (mcp__verdict__*)`,
    "  denied        : every file read/write/edit, shell, web search/fetch, scheduling, worktree tool",
    "  permission    : dont-ask (fail-closed): anything not allowed is denied",
    `  prompt        : ${prompt.slice(0, 300)}${prompt.length > 300 ? "…" : ""}`,
  ].join("\n");

  if (dryRun) {
    console.log(`${proposal}\n  [dry-run] proposal only — Command Code was NOT started.`);
    logApproval("PROPOSED (dry-run)", `model=${model} target=${target || "none"} stages=${stageList.join(",") || "none"}`, target || "", "cmd -p (dry-run)");
    return { text: "", isError: false, durationMs: Date.now() - started, sessionId: null, toolsUsed: [], envelopeApplied: false, findingsWritten: 0 };
  }

  if (!commandCodeLoggedIn(bin)) throw new Error("Command Code is not logged in. Run `cmd login` once (interactive), then re-run.");
  console.log(proposal);
  const approved = await askYesNo("Allow this run? [y/N] ");
  if (!approved) {
    logApproval("DENIED", `model=${model} prompt=${prompt.slice(0, 120)}`, target || "", "cmd -p");
    return { text: "", isError: true, durationMs: Date.now() - started, sessionId: null, toolsUsed: [], envelopeApplied: false, findingsWritten: 0 };
  }
  logApproval("APPROVED", `model=${model} stages=${stageList.join(",") || "none"} prompt=${prompt.slice(0, 120)}`, target || "", "cmd -p");

  const args = ["-p", prompt, "--output-format", "json", "--permission-mode", "dont-ask", "--max-turns", "60", "--skip-onboarding", "-m", model];
  const env = childEnv({ ...process.env, PIPELINE_DIR });

  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { cwd: LOCKDOWN_DIR, env, stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    let buffer = "", stderr = "", result = null, violation = null;
    const toolsUsed = [];
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      let nl;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (!line) continue;
        const f = parseFrame(line);
        if (f.tool !== undefined) {
          toolsUsed.push(String(f.tool));
          if (!isVerdictTool(f.tool) && !violation) {
            violation = String(f.tool);
            child.kill("SIGTERM");
          }
        }
        if (f.result) result = f.result;
      }
    });
    child.stderr.on("data", (d) => { stderr = (stderr + d).slice(-4000); });
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (violation) {
        logApproval("BLOCKED", `non-Verdict tool ran: ${violation}; run stopped`, target || "", "cmd -p");
        return reject(new Error(`BLOCKED: Command Code ran a non-Verdict tool (${violation}); the run was stopped and nothing was applied.`));
      }
      if (!result) return reject(new Error(`cmd exited (${signal || code}) without a result. ${stderr.trim()}`));
      const text = String(result.finalText || "");
      const isError = result.subtype !== "success";
      let envelopeApplied = false, findingsWritten = 0;
      const envRes = extractEnvelope(text);
      if (envRes.ok) {
        try {
          const vres = applyEnvelopeViaBackend(PIPELINE_DIR, envRes.data, target || "");
          envelopeApplied = true;
          findingsWritten = vres.written || 0;
          logApproval("ENVELOPE", `applied via backend validator: ${vres.written} written`, target || "", "cmd -p");
        } catch (err) {
          logApproval("ENVELOPE REJECTED", `${err.message} — findings.json NOT written`, target || "", "cmd -p");
        }
      }
      resolve({ text, isError, durationMs: result.durationMs ?? Date.now() - started, sessionId: result.sessionId ?? null, toolsUsed, envelopeApplied, findingsWritten });
    });
  });
}

// CLI entry point.
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const opts = { model: DEFAULT_MODEL, dryRun: false };
  const rest = [];
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--model") opts.model = argv[++i];
    else if (argv[i] === "--target") opts.target = argv[++i];
    else if (argv[i] === "--stages") opts.stages = argv[++i].split(",");
    else if (argv[i] === "--dry-run") opts.dryRun = true;
    else rest.push(argv[i]);
  }
  const prompt = rest.join(" ").trim();
  if (!prompt) {
    console.error('usage: node commandcode-run.mjs [--model <id>] [--target <url>] [--stages A,B] [--dry-run] "prompt"');
    process.exit(2);
  }
  runCommandCodePipeline(prompt, opts)
    .then((r) => {
      process.stdout.write((r.text || "") + "\n");
      console.error(`[${r.isError ? "error" : "ok"}] ${r.durationMs} ms, tools=${r.toolsUsed.join(",") || "none"}, envelope=${r.envelopeApplied ? "applied" : "none"}`);
      process.exit(r.isError ? 1 : 0);
    })
    .catch((err) => { console.error(err.message); process.exit(1); });
}
