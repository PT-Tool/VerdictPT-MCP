#!/usr/bin/env node
// claude-run.mjs — run the pentest pipeline's AI console headlessly
// with Claude Code, the way career-ops runs Claude Code (see
// research_notes/career-ops-claude-code-understanding.md and
// workspace/user/files/claude-run.mjs, which this mirrors in structure
// but is NOT a copy of). This is the Claude Code twin of
// verdict-run.mjs (OpenCode runner). Do NOT break verdict-run.mjs.
//
// It launches the OFFICIAL `claude` binary already installed on this
// box, headless, with `claude -p`. Claude Code authenticates itself
// with the user's saved login (~/.claude/.credentials.json, from
// /login). This script never reads, copies, or forwards that login and
// never holds an API key. Each run is a fresh session; only the login is
// shared, not chat history. Usage counts against the user's Claude plan.
// Variables that select another key or billing source are removed from the
// child environment, so the saved login is the one in use.
//
// Safety rules baked into this runner (career-ops lessons):
//  - STRICT ALLOWLIST ONLY — never a deny-list. Claude Code is
//    started with --tools listing ONLY the 20 unified Verdict MCP
//    tools (mcp__verdict__<tool>). --tools is the mechanism that
//    makes those the ONLY tools that exist (career-ops finding,
//    Claude Code 2.1.173: with --tools Read,Glob,Grep those were
//    the only tools; --allowedTools alone does NOT shrink the set —
//    verified 2026-11-27 on 2.1.332, the session still listed Bash,
//    Edit, Write, Monitor, DesignSync and the claude.ai MCP servers).
//    --allowedTools (same list) is kept as a second, permission
//    layer, and --strict-mcp-config + --mcp-config make the pipeline
//    server the ONLY MCP server loaded (verified: init event lists
//    only the 22 pipeline tools, pipeline "connected"). No raw
//    Bash/Write/Edit/Task, no other MCP server. --permission-prompts
//    none means anything that would ask a permission prompt is denied
//    automatically instead of hanging. This is STRICTER than the
//    interactive console's permit fix: the headless runner never
//    grants Bash/Edit, even on instruction — stage runs are MCP-only.
//  - NEVER --dangerously-skip-permissions, NEVER --allow-dangerously-
//    skip-permissions, NEVER --permission-mode bypassPermissions.
//    The human approval gate runs BEFORE Claude Code is spawned:
//    the exact proposal is printed and the human must answer y/n.
//    No approval = no run. The MCP server enforces the same gate
//    per tool (approved=false returns a proposal only).
//  - ENVELOPE PATTERN. The console PRINTS each stage's findings
//    inside a <<findings-json ...>> envelope. This runner sends the
//    envelope to the BACKEND validator (server.py validate-envelope),
//    which enforces the import rules (nested poc {commands, output},
//    evidence required, dedupe) and writes findings.json itself. The
//    agent never writes findings.json or any report directly; a
//    malformed envelope or an entry without evidence is rejected,
//    never written.
//  - Untrusted input: scan results / target responses go into the
//    prompt, so they are treated as untrusted text, exactly like job
//    postings in career-ops. Least-privilege tools only.
//  - Preflight: the Verdict MCP server should be approved in an
//    interactive `claude` session (it shows as "Pending approval"
//    in `claude mcp list` until then). This runner NEVER auto-
//    approves it, but it does NOT hard-block on "pending": verified
//    2026-11-27, `claude -p` connects the project MCP server and
//    lists all 22 pipeline tools even while `claude mcp list` still
//    says pending — the pending flag is an interactive-session gate.
//    So a pending server prints a prominent warning (approve it in
//    your live `claude` session for interactive use) and the run
//    proceeds; a server that is MISSING from `claude mcp list` is a
//    hard error. If the server really is unavailable, the run fails
//    clearly (no pipeline tools in the session).
//
// CLI:
//   node claude-run.mjs [--model <id>] [--target <url>] [--scope <url>]
//                       [--stages A,B,E] [--dry-run] [--cwd <dir>] "prompt"
//   Streams the reply to stdout; prints a one-line summary to stderr.
//   --dry-run prints the proposal and exits without spawning Claude Code.
//   --model is optional: without it, Claude Code uses the model from
//   the user's saved login (the runner does NOT hardcode a model).
//   --stages reads stages/<letter>_*.md and tells the agent to run
//   those stages in order, one tool stack at a time.
//
// Module:
//   import { runClaudePipeline } from "./claude-run.mjs";
//   const r = await runClaudePipeline("Plan Stage B for 10.49.142.44", {
//     target: "10.49.142.44",
//   });
//   // r = { text, isError, costUsd, durationMs, sessionId, usage,
//   //       envelopeApplied, findingsWritten }

import { spawn, spawnSync } from "node:child_process";
import { childEnv } from "./console-env.mjs";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

export const PIPELINE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
// Backend envelope validator (F-12): the runner never writes
// findings.json itself -- it hands the envelope to server.py
// validate-envelope, which enforces the import rules and writes.
export const VALIDATOR_PY = path.join(PIPELINE_DIR, "unified-mcp", "server.py");
export const VALIDATOR_PY_BIN = process.env.VERDICT_PYTHON || path.join(PIPELINE_DIR, ".venv", "bin", "python");
export const MAX_PROMPT_CHARS = 30000; // Windows CreateProcess cap is 32,767
// No DEFAULT_MODEL: without --model, Claude Code uses the model from
// the user's saved login. Do NOT hardcode a model the user hasn't chosen.
export const DEFAULT_MODEL = null;

// The 62 unified Verdict MCP tools (read from unified-mcp/server.py —
// do not guess names). Claude Code names MCP tools mcp__<server>__<tool>.
// Phase 2 (2026-11-29) added auth_verify + auth_status.
// Phase 3 (2026-11-29) added build_context_graph, generate_threat_model,
// classify_scope_domain, get_scope_classification, generate_plan,
// update_plan_task, add_guided_task, start_run, get_session_record,
// verify_domain, record_session_event.
// Phase 4 (2026-11-29) added audit_finding, debate_finding, prove_finding,
// validate_finding, get_evidence_package, dedup_findings,
// record_personalization, build_attack_paths, prioritize_findings,
// mint_collaborator_token, collaborator_callbacks, pause_run, resume_run,
// wait_for_stage_terminal, cleanup_run, dry_run, run_config,
// velocity_status.
// Phase 5 (2026-11-29) added revalidate_finding,
// retest_previous_findings, diff_scan, build_fix_package,
// record_shield, retire_shield, list_shields, close_finding,
// usage_dashboard.
const MCP_SERVER = "verdict";
const PIPELINE_TOOLS = [
  "verdict_status",
  "get_findings",
  "add_scope_target",
  "remove_scope_target",
  "redamon_recon",
  "deepeye_scan",
  "deepeye_corroborate",
  "deepeye_corroborate_batch",
  "pentagi_sweep",
  "shannon_whitebox",
  "strix_validate",
  "redamon_triage",
  "redamon_fixpr",
  "triage_findings",
  "draft_fixpr",
  "hexstrike_tool",
  "deterministic_probe",
  "generate_report",
  "import_validated_findings",
  "redamon_recon_status",
  "mark_stage_done",
  "mark_stage_na",
  "disk_status",
  "prune_build_cache",
  "end_of_run",
  "end_of_run_action",
  "record_reproduction",
  "auth_verify",
  "mfa_submit_code",
  "auth_status",
  "build_context_graph",
  "generate_threat_model",
  "classify_scope_domain",
  "get_scope_classification",
  "generate_plan",
  "update_plan_task",
  "add_guided_task",
  "start_run",
  "get_session_record",
  "verify_domain",
  "record_session_event",
  "audit_finding",
  "debate_finding",
  "prove_finding",
  "validate_finding",
  "get_evidence_package",
  "dedup_findings",
  "record_personalization",
  "build_attack_paths",
  "prioritize_findings",
  "mint_collaborator_token",
  "collaborator_callbacks",
  "pause_run",
  "resume_run",
  "wait_for_stage_terminal",
  "cleanup_run",
  "dry_run",
  "run_config",
  "velocity_status",
  "revalidate_finding",
  "retest_previous_findings",
  "diff_scan",
  "build_fix_package",
  "record_shield",
  "retire_shield",
  "list_shields",
  "close_finding",
  "usage_dashboard",
  "gvm_solo",
];
export const ALLOWED_MCP_TOOLS = PIPELINE_TOOLS.map((t) => `mcp__${MCP_SERVER}__${t}`);

const STAGE_FILES = {
  A: "A_redamon_recon.md",
  B: "B_deepeye_scan.md",
  C: "C_pentagi_sweep.md",
  D: "D_shannon_whitebox.md",
  E: "E_strix_validate.md",
  F: "F_redamon_triage.md",
  G: "G_redamon_fixpr.md",
  GVM: "gvm_solo.md",
};

const VALID_SEVERITIES = ["critical", "high", "medium", "low", "info"];
const VALID_POC = ["unvalidated", "validated", "inconclusive", "failed_to_validate"];

/** Find the claude binary: PATH, then the known install location. */
export function findClaude() {
  for (const dir of (process.env.PATH || "").split(path.delimiter).filter(Boolean)) {
    const candidate = path.join(dir, "claude");
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
  }
  const home = process.env.HOME || "";
  for (const candidate of [
    path.join(home, ".local", "bin", "claude"),
  ]) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function scopeContains(cwd, target) {
  // Same host logic as server.py target_in_scope and verdict-run.mjs:
  // a URL target matches a domain/IP entry in scope.txt (host == entry,
  // subdomain, or substring).
  try {
    const lines = fs.readFileSync(path.join(cwd, "scope.txt"), "utf8").split("\n");
    const host = target.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
    return lines.some((l) => {
      const e = l.trim().toLowerCase();
      if (!e || e.startsWith("#")) return false;
      const eh = e.replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
      return host === eh || host.endsWith("." + eh) || target.toLowerCase().includes(eh);
    });
  } catch {
    return false;
  }
}

function logApproval(cwd, line) {
  const stamp = new Date().toISOString();
  fs.appendFileSync(path.join(cwd, "approvals.log"), `[${stamp}] ${line}\n`);
}

function askYesNo(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.question(question, (answer) => {
      rl.close();
      resolve(/^y(es)?$/i.test(answer.trim()));
    });
  });
}

/**
 * Preflight: is the Verdict MCP server approved in Claude Code?
 * `claude mcp list` works without a login. The server shows
 * "Pending approval" until the user approves it in an interactive
 * `claude` session — this runner never auto-approves it.
 * @returns {"ok"|"pending"|"missing"|"unknown"} — "unknown" means the
 * check itself failed (timeout/unparseable); the caller warns and proceeds.
 */
export function checkMcpApproval(bin, cwd, timeoutMs = 30_000) {
  return new Promise((resolve) => {
    const child = spawn(bin, ["mcp", "list"], { cwd, env: childEnv(process.env), stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => { child.kill(); resolve("unknown"); }, timeoutMs);
    let out = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (d) => { out += d; });
    child.on("error", () => { clearTimeout(timer); resolve("unknown"); });
    child.on("close", () => {
      clearTimeout(timer);
      const line = out.split("\n").find((l) => l.trim().startsWith(`${MCP_SERVER}:`));
      if (!line) return resolve("missing");
      if (/pending approval/i.test(line)) return resolve("pending");
      if (/failed|needs authentication/i.test(line)) return resolve("missing");
      return resolve("ok");
    });
  });
}

/** Read the stage files for --stages and build the stage-plan prompt block. */
function stagePlanBlock(cwd, stages) {
  if (!stages || stages.length === 0) return "";
  const blocks = [];
  for (const s of stages) {
    const file = STAGE_FILES[s];
    if (!file) throw new Error(`unknown stage "${s}" — use A,B,C,D,E,F,G or GVM`);
    const full = path.join(cwd, "stages", file);
    let text = "";
    try {
      text = fs.readFileSync(full, "utf8").trim();
    } catch {
      text = `(stage file ${file} not found — run the stage from the Verdict README)`;
    }
    blocks.push(`--- Stage ${s} (${file}) ---\n${text}`);
  }
  return [
    "STAGE PLAN — run these stages in order, one tool stack at a time,",
    "stopping each stack before the next stage starts. Do not run any",
    "stage not listed here.",
    ...blocks,
  ].join("\n");
}

/** Extract and validate a <<findings-json ...>> envelope from agent text. */
export function extractEnvelope(text) {
  const m = text.match(/<<findings-json>>([\s\S]*?)<<\/findings-json>>/);
  if (!m) return { ok: false, reason: "no envelope found" };
  let data;
  try {
    data = JSON.parse(m[1].trim());
  } catch (e) {
    return { ok: false, reason: `envelope is not valid JSON: ${e.message}` };
  }
  if (!data || !Array.isArray(data.findings)) {
    return { ok: false, reason: "envelope must be an object with a findings array" };
  }
  for (const [i, f] of data.findings.entries()) {
    for (const field of ["stage", "tool", "target", "severity", "poc_status"]) {
      if (typeof f[field] !== "string" || !f[field]) {
        return { ok: false, reason: `finding ${i} is missing field ${field}` };
      }
    }
    if (!VALID_SEVERITIES.includes(f.severity)) {
      return { ok: false, reason: `finding ${i} has invalid severity ${f.severity}` };
    }
    if (!VALID_POC.includes(f.poc_status)) {
      return { ok: false, reason: `finding ${i} has invalid poc_status ${f.poc_status}` };
    }
  }
  return { ok: true, data };
}

/** Backend writes findings.json — the agent never writes it directly.
 * The envelope goes to the backend validator (server.py
 * validate-envelope), which enforces the import rules (nested poc
 * {commands, output}, evidence required, dedupe) and writes
 * findings.json itself. A malformed envelope or an entry without
 * evidence is rejected, never written. The envelope JSON is passed
 * via a temp 0600 file that is deleted afterwards; the validator
 * reads it and prints its result JSON on stdout. Exit 0 = all
 * accepted, 1 = some rejected, 2 = malformed. Throws on validator
 * failure so the caller logs a rejection, never a silent skip. */
export function applyEnvelopeViaBackend(cwd, data, target = "") {
  const tmp = path.join(cwd, `.envelope-${process.pid}.json`);
  // The validator runs server.py, which imports the MCP SDK at module
  // level -- use the hexstrike venv python (the verified interpreter
  // for the MCP server), falling back to system python3.
  const py = fs.existsSync(VALIDATOR_PY_BIN) ? VALIDATOR_PY_BIN : "python3";
  try {
    fs.writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
    const res = spawnSync(
      py,
      [VALIDATOR_PY, "--validate-envelope", tmp, "--target", target || ""],
      { encoding: "utf8", timeout: 60_000 },
    );
    if (res.error) throw res.error;
    let result;
    try {
      result = JSON.parse((res.stdout || "").trim().split("\n").pop());
    } catch {
      throw new Error(`validator output not JSON: ${(res.stdout || "").slice(0, 200)}`);
    }
    if (res.status === 2 || result.malformed) {
      throw new Error(`malformed envelope: ${result.reason || "validator exit 2"}`);
    }
    return result;
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
  }
}

/** Backwards-compatible wrapper: returns the validator result. */
function applyEnvelope(cwd, data, target = "") {
  return applyEnvelopeViaBackend(cwd, data, target);
}

const CONSOLE_DRIVEN = [
  "CONSOLE-DRIVEN WORK (the tools' AI features run through YOU, the console brain — zero per-tool keys):",
  "PLAN: before sweeping, write a short attack plan per target from the Stage A recon map + Stage B candidates, then run the plan's probes in order.",
  "PROBE: use ONLY the Verdict MCP tools — deterministic_probe (scoped HTTP requests) and hexstrike_tool (nuclei, sqlmap, dalfox, gobuster, ffuf, Chrome headless) — never a raw shell/http client in a headless run.",
  "TRIAGE: record confidence (high/medium/low) + one-line rationale in each envelope entry; drop nothing silently — unproven candidates stay UNVALIDATED in report Section 4.0, never deleted, never presented as confirmed.",
  "ENRICH: attach the exact PoC commands + observed output to every validated finding (nested poc {commands, output}); a validated finding without PoC evidence is rejected by the backend validator.",
  "One failed PoC is inconclusive, not false-positive — only a human, after manual review, can mark a finding false-positive.",
].join("\n");

// Collect human-readable text out of Claude Code stream-json events:
// stream_event content_block_delta text_delta (with --verbose
// --include-partial-messages), plus assistant message content blocks
// as a fallback. Tool-use blocks are NOT text and are ignored.
function collectText(ev, out) {
  if (!ev || typeof ev !== "object") return;
  if (ev.type === "stream_event" && ev.event?.type === "content_block_delta") {
    const d = ev.event.delta;
    if (d?.type === "text_delta" && typeof d.text === "string") out.push(d.text);
    return;
  }
  if (ev.type === "assistant" && ev.message && Array.isArray(ev.message.content)) {
    for (const block of ev.message.content) {
      if (block?.type === "text" && typeof block.text === "string") out.push(block.text);
    }
  }
}

const LOGIN_HINT =
  "Claude Code is not logged in on this box. Run `claude` in Termius and sign in with /login (your premium Claude account) first, then re-run this command. This runner never logs in for you and never touches your credential.";

const SESSION_EXPIRED_HINT =
  "Claude Code session expired. Run `claude` in Termius and sign in again with /login (your premium Claude account), then re-run this command. This runner never logs in for you and never touches your credential.";

// Auth-failure signals (login missing OR session/credential expired).
// Rate-limit text ("5-hour limit", 429 usage_limit_reached) is NOT
// in this list — that resolves as a normal isError result instead.
const AUTH_FAILURE_RE = /session expired|invalid.*token|expired.*token|not logged|not authenticated|unauthorized|\b401\b|oauth/i;

/**
 * Run one prompt through headless Claude Code.
 * @returns {Promise<{text, isError, costUsd, durationMs, sessionId, usage, envelopeApplied, findingsWritten}>}
 */
export async function runClaudePipeline(
  prompt,
  { model = DEFAULT_MODEL, cwd = PIPELINE_DIR, target = null, stages = null, dryRun = false, timeoutMs = 300_000, onText } = {},
) {
  const started = Date.now();
  const bin = findClaude();
  if (!bin) {
    throw new Error("claude not found on PATH — install Claude Code (claude.ai/install.sh) and log in first");
  }
  if (prompt.length > MAX_PROMPT_CHARS) {
    throw new Error(`prompt too long (${prompt.length} chars > ${MAX_PROMPT_CHARS}); use a file/stdin instead`);
  }
  // Scope gate, chat-first (2026-11-27): the trainer names the target
  // in chat and adds it via the add_scope_target MCP tool.
  // A target not in scope.txt is refused here.
  if (target && !scopeContains(cwd, target)) {
    throw new Error(`REFUSED: ${target} is NOT in scope.txt — add it first via Claude Code / OpenCode chat (add_scope_target), only for systems the trainer named`);
  }

  const stageList = stages ? [...new Set(stages.map((s) => String(s).trim().toUpperCase()))] : [];
  const stageBlock = stagePlanBlock(cwd, stageList);

  const proposal = [
    "PIPELINE PROPOSAL (Claude Code) — read before approving:",
    `  console       : claude -p (saved Claude login)`,
    `  model         : ${model || "(login default — no model hardcoded)"}`,
    `  target        : ${target || "(none — planning only, no tool will run)"}`,
    `  stages        : ${stageList.length ? stageList.join(", ") : "(none specified — follow the prompt)"}`,
    `  allowed tools : ONLY the unified Verdict MCP tools: ${ALLOWED_MCP_TOOLS.join(", ")}`,
    "  tools         : MCP tools ONLY — no Bash / Write / Edit / Task in this headless run",
    `  prompt        : ${prompt.slice(0, 300)}${prompt.length > 300 ? "…" : ""}`,
  ].join("\n");

  if (dryRun) {
    console.log(`${proposal}\n  [dry-run] proposal only — Claude Code was NOT started.`);
    logApproval(cwd, `PROPOSED (dry-run, claude-run) model=${model || "login-default"} target=${target || "none"} stages=${stageList.join(",") || "none"} prompt=${prompt.slice(0, 120)}`);
    return { text: "", isError: false, costUsd: 0, durationMs: Date.now() - started, sessionId: null, usage: null, envelopeApplied: false, findingsWritten: 0 };
  }

  console.log(proposal);
  const approved = await askYesNo("Allow this run? [y/N] ");
  if (!approved) {
    logApproval(cwd, `DENIED (claude-run) model=${model || "login-default"} target=${target || "none"} prompt=${prompt.slice(0, 120)}`);
    return { text: "", isError: true, costUsd: 0, durationMs: Date.now() - started, sessionId: null, usage: null, envelopeApplied: false, findingsWritten: 0 };
  }
  logApproval(cwd, `APPROVED (claude-run) model=${model || "login-default"} target=${target || "none"} stages=${stageList.join(",") || "none"} prompt=${prompt.slice(0, 120)}`);

  // Preflight: the Verdict MCP server should already be approved
  // in an interactive `claude` session. Never auto-approve it.
  // "pending" only warns and proceeds — verified 2026-11-27, `claude
  // -p` connects the project MCP server even while `claude mcp list`
  // still says pending. "missing" is a hard error.
  const mcpState = await checkMcpApproval(bin, PIPELINE_DIR); // .mcp.json
  // is a project config of ~/tools/verdict -- the check must run there,
  // not in the run cwd (a temp/test cwd has no .mcp.json and would
  // wrongly report "missing").
  if (mcpState === "pending") {
    console.error(
      "[warn] Verdict MCP server is 'Pending approval' in `claude mcp list`. " +
      "Approve it in your live `claude` session (run `claude` from ~/tools/verdict) " +
      "for interactive use. Proceeding: headless `claude -p` still connects it.",
    );
    logApproval(cwd, "WARN (claude-run): Verdict MCP server pending approval in `claude mcp list`; proceeding (headless mode connects it)");
  }
  if (mcpState === "missing") {
    throw new Error(
      "Verdict MCP server not found in `claude mcp list`. Check ~/tools/verdict/.mcp.json exists and run `claude mcp list` from ~/tools/verdict.",
    );
  }
  if (mcpState === "unknown") {
    console.error("[warn] could not verify the Verdict MCP server approval state (check timed out) — proceeding; the run will fail clearly if the server is unavailable.");
  }

  const fullPrompt = [
    "You are the pentester console for this pipeline. Rules: use ONLY the unified Verdict MCP tools (mcp__verdict__*) listed in the proposal for stage work, one per stage — never Bash, Write, Edit, Read, Glob/Grep, WebFetch, Task, or any other tool or MCP server in this headless run; before any executing MCP tool call, show the human the exact proposal (stage, tool, target, scope, command) and wait for approval — the MCP tool itself returns a proposal until approved=true, so never pass approved=true until the human has read the proposal; print each stage's findings inside a <<findings-json>> envelope as {\"findings\":[{\"stage\",\"tool\",\"target\",\"finding\",\"severity\",\"cve_cwe\",\"poc_status\":\"unvalidated|validated\",\"evidence\",\"confidence\":\"high|medium|low\",\"rationale\":\"...\"}]} — the backend will write findings.json, you never write it yourself; findings are UNVALIDATED until Stage E proves them with a PoC — never present an unvalidated finding as confirmed.",
    CONSOLE_DRIVEN,
    stageBlock,
    "",
    prompt,
  ].filter(Boolean).join("\n");

  if (fullPrompt.length > MAX_PROMPT_CHARS) {
    throw new Error(`assembled prompt too long (${fullPrompt.length} chars > ${MAX_PROMPT_CHARS}); shorten the prompt or drop stages`);
  }

  return new Promise((resolve, reject) => {
    // --tools is the allowlist that makes ONLY the Verdict MCP tools
    // exist (see header). --allowedTools is a second permission layer
    // with the same list. --strict-mcp-config loads ONLY the pipeline
    // MCP server from --mcp-config — no claude.ai servers.
    // --permission-prompts none: anything that would ask a permission
    // prompt is denied automatically instead of hanging the run.
    // --mcp-config loads the Verdict MCP server explicitly.
    // stdin closed: a headless run gets no extra input.
    const args = [
      "-p", fullPrompt,
      "--output-format", "stream-json",
      "--verbose",
      "--include-partial-messages",
      "--tools", ALLOWED_MCP_TOOLS.join(","),
      "--allowedTools", ALLOWED_MCP_TOOLS.join(","),
      "--permission-prompts", "none",
      "--strict-mcp-config",
      "--mcp-config", path.join(PIPELINE_DIR, ".mcp.json"),
    ];
    if (model) args.push("--model", model);

    // The binary authenticates itself from the user's saved login.
    // Remove env vars that select another key or billing source.
    // PIPELINE_DIR is the run cwd so the MCP server the session
    // connects to reads the run cwd's scope/findings (test isolation;
    // a no-op in production, where cwd == PIPELINE_DIR).
    // Every such variable is removed (console-env.mjs).
    const env = childEnv({ ...process.env, PIPELINE_DIR: cwd });

    const child = spawn(bin, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => child.kill(), timeoutMs);

    let buffer = "", stderr = "", result = null, sessionId = null;
    const textParts = [];
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      let nl;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (!line) continue;
        let ev;
        try {
          ev = JSON.parse(line);
        } catch {
          continue; // not a JSON event line; ignore
        }
        const before = textParts.length;
        collectText(ev, textParts);
        for (let i = before; i < textParts.length; i++) onText?.(textParts[i]);
        if (ev.type === "result") result = ev;
        if (typeof ev.session_id === "string") sessionId = ev.session_id;
        if (typeof ev.sessionId === "string") sessionId = ev.sessionId;
      }
    });
    child.stderr.on("data", (d) => {
      stderr = (stderr + d).slice(-4000);
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      const text = result?.result && typeof result.result === "string" ? result.result : textParts.join("");
      const durationMs = Date.now() - started;
      if (!result) {
        const errText = stderr.trim();
        if (AUTH_FAILURE_RE.test(errText)) {
          return reject(new Error(`${/log\s*in|not logged/i.test(errText) ? LOGIN_HINT : SESSION_EXPIRED_HINT} (claude said: ${errText.slice(0, 300)})`));
        }
        return reject(new Error(`claude exited (${signal || code}) without a result. ${errText}`));
      }
      // Auth failure can also arrive AS a result event (is_error with
      // an auth api_error / message). Turn it into the same clear
      // session-expired message instead of a bare error result.
      const authText = [result.api_error, typeof result.result === "string" ? result.result : "", stderr].join(" ");
      if (result.is_error && AUTH_FAILURE_RE.test(authText)) {
        return reject(new Error(`${SESSION_EXPIRED_HINT} (claude said: ${String(result.result || result.api_error || "").slice(0, 300)})`));
      }
      const envRes = extractEnvelope(text);
      let envelopeApplied = false, findingsWritten = 0;
      if (envRes.ok) {
        try {
          const vres = applyEnvelopeViaBackend(cwd, envRes.data, target || "");
          envelopeApplied = true;
          findingsWritten = vres.written || 0;
          logApproval(cwd, `ENVELOPE applied via backend validator (claude-run): ${vres.written} written (${(vres.flipped || []).length} flipped, ${(vres.appended || []).length} appended), ${(vres.skipped_duplicate || []).length} skipped duplicate, ${(vres.rejected || []).length} rejected: ${(vres.rejected || []).map((r) => `${r.title || r.entry || "?"} (${r.reason})`).join("; ")}`);
        } catch (err) {
          logApproval(cwd, `ENVELOPE REJECTED by backend validator (claude-run): ${err.message} — findings.json NOT written`);
        }
      } else if (text.includes("<<findings-json>>")) {
        logApproval(cwd, `ENVELOPE REJECTED (claude-run): ${envRes.reason} — findings.json NOT written`);
      }
      resolve({
        text,
        isError: !!result.is_error || code !== 0,
        costUsd: result.total_cost_usd ?? 0,
        durationMs,
        sessionId: result.session_id || sessionId,
        usage: result.usage ?? null,
        envelopeApplied,
        findingsWritten,
      });
    });
  });
}

// CLI entry point.
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const opts = {};
  const rest = [];
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--model") opts.model = argv[++i];
    else if (argv[i] === "--target") opts.target = argv[++i];
    else if (argv[i] === "--scope") opts.target = argv[++i];
    else if (argv[i] === "--stages") opts.stages = argv[++i].split(",");
    else if (argv[i] === "--cwd") opts.cwd = argv[++i];
    else if (argv[i] === "--dry-run") opts.dryRun = true;
    else rest.push(argv[i]);
  }
  const prompt = rest.join(" ").trim();
  if (!prompt) {
    console.error('usage: node claude-run.mjs [--model <id>] [--target <url>] [--scope <url>] [--stages A,B,E] [--dry-run] [--cwd <dir>] "prompt"');
    process.exit(2);
  }
  let streamed = false;
  runClaudePipeline(prompt, { ...opts, onText: (t) => { streamed = true; process.stdout.write(t); } })
    .then((r) => {
      if (!streamed && r.text) process.stdout.write(r.text);
      process.stdout.write("\n");
      console.error(`[${r.isError ? "error" : "ok"}] ${r.durationMs} ms, session ${r.sessionId}, envelope: ${r.envelopeApplied ? `${r.findingsWritten} findings written` : "none"}`);
      process.exit(r.isError ? 1 : 0);
    })
    .catch((err) => {
      console.error(err.message);
      // Scope refusal is a usage-level refusal, like run_pipeline.py: exit 2.
      process.exit(err.message.startsWith("REFUSED:") ? 2 : 1);
    });
}
