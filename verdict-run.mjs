#!/usr/bin/env node
// verdict-run.mjs — run the pentest pipeline's AI console headlessly,
// the way career-ops runs Claude Code (see research_notes/
// career-ops-claude-code-understanding.md). Own code, same pattern —
// NOT a copy of career-ops or of claude-run.mjs.
//
// It launches the official `opencode` binary already installed on this
// box, headless, with `opencode run`. OpenCode authenticates itself
// with whatever login it already has (its own auth store — this script
// never reads, copies, or forwards any credential, and never holds an
// API key). The console's brain is the free OpenCode Zen model
// opencode/deepseek-v4.1-flash-free. Each run is a fresh session; only
// the login is shared, not chat history.
//
// Safety rules baked into this runner (career-ops lessons):
//  - TOOLS (headless runs ONLY). `opencode run` has NO --tools flag,
//    so enforcement is via the `verdict-headless` agent in
//    opencode.json: that agent disables every built-in tool (bash,
//    edit, read, write, glob, grep, task, webfetch, ...) and denies
//    everything except the verdict_* MCP tools (permission rules:
//    "*" deny, "verdict_*" allow, last match wins, agent rules
//    last). This runner passes --agent verdict-headless, so a
//    headless run has ONLY the unified Verdict MCP tools. The
//    INTERACTIVE console's permit (bash/edit allowed on explicit
//    human instruction, AGENTS.md) is UNCHANGED — this is
//    headless-runner enforcement only.
//  - STAGES. --stages A,B,C loads stages/<letter>_*.md into the
//    prompt so the headless run knows the stage instructions.
//  - NEVER --auto / --dangerously-skip-permissions. The human approval
//    gate runs BEFORE the console is spawned: the exact proposal is
//    printed and the human must answer y/n. No approval = no run.
//  - ENVELOPE PATTERN. The console PRINTS each stage's findings inside
//    a <<findings-json ...>> envelope. This runner sends the envelope
//    to the BACKEND validator (server.py validate-envelope), which
//    enforces the import rules (nested poc {commands, output},
//    evidence required, dedupe) and writes findings.json itself. The
//    agent never writes findings.json or any report directly; a
//    malformed envelope or an entry without evidence is rejected,
//    never written.
//  - Untrusted input: scan results / target responses go into the
//    prompt, so they are treated as untrusted text, exactly like job
//    postings in career-ops. Least-privilege tools only.
//
// CLI:
//   node verdict-run.mjs [--model <id>] [--target <url>] [--stages A,B,C]
//                         [--dry-run] [--cwd <dir>] "prompt"
//   Streams the reply to stdout; prints a one-line summary to stderr.
//   --dry-run prints the proposal and exits without spawning OpenCode.
//
// Module:
//   import { runPipeline } from "./verdict-run.mjs";
//   const r = await runPipeline("Plan Stage B for https://example.com", {
//     target: "https://example.com",
//   });
//   // r = { text, isError, costUsd, durationMs, sessionId, usage,
//   //       envelopeApplied, findingsWritten }

import { spawn, spawnSync } from "node:child_process";
import { childEnv } from "./console-env.mjs";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

export const DEFAULT_MODEL = "opencode/deepseek-v4.1-flash-free";
export const PIPELINE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
export const MAX_PROMPT_CHARS = 30000; // Windows CreateProcess cap is 32,767
// Backend envelope validator (F-12): the runner never writes
// findings.json itself -- it hands the envelope to server.py
// validate-envelope, which enforces the import rules and writes.
export const VALIDATOR_PY = path.join(PIPELINE_DIR, "unified-mcp", "server.py");
export const VALIDATOR_PY_BIN = process.env.VERDICT_PYTHON || path.join(PIPELINE_DIR, ".venv", "bin", "python");
// Headless agent (opencode.json): MCP tools ONLY. `opencode run` has
// no --tools flag, so the agent is the allowlist.
export const HEADLESS_AGENT = "verdict-headless";

const ALLOWED_MCP_TOOLS = [
  "verdict_status",
  "get_findings",
  "mfa_submit_code",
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
// OpenCode names MCP tools pipeline_<tool> (Claude Code uses
// mcp__verdict__<tool>).
export const OPENCODE_MCP_TOOLS = ALLOWED_MCP_TOOLS.map((t) => `verdict_${t}`);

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

/** Find the opencode binary: PATH, then the known install location. */
export function findOpencode() {
  for (const dir of (process.env.PATH || "").split(path.delimiter).filter(Boolean)) {
    const candidate = path.join(dir, "opencode");
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
  }
  const home = process.env.HOME || "";
  for (const candidate of [
    path.join(home, ".opencode", "bin", "opencode"),
  ]) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function scopeContains(cwd, target) {
  // Same host logic as server.py target_in_scope: a URL target matches
  // a domain/IP entry in scope.txt (host == entry, subdomain, or substring).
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

// Collect human-readable text out of OpenCode --format json events.
// Tolerant by design: event shapes vary between versions, so walk the
// object and collect strings from text-like fields.
function collectText(ev, out) {
  if (typeof ev === "string") return;
  if (Array.isArray(ev)) {
    for (const item of ev) collectText(item, out);
    return;
  }
  if (ev && typeof ev === "object") {
    const type = typeof ev.type === "string" ? ev.type : "";
    if (type === "text" || type === "text_delta" || type === "message") {
      if (typeof ev.text === "string") out.push(ev.text);
      if (typeof ev.delta === "string") out.push(ev.delta);
    }
    if (ev.part && typeof ev.part === "object") {
      if (typeof ev.part.text === "string") out.push(ev.part.text);
    }
    if (typeof ev.content === "string" && type.includes("text")) out.push(ev.content);
    for (const key of Object.keys(ev)) {
      if (key === "text" || key === "delta" || key === "part" || key === "content") continue;
      collectText(ev[key], out);
    }
  }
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

const CONSOLE_DRIVEN = [
  "CONSOLE-DRIVEN WORK (the tools' AI features run through YOU, the console brain — zero per-tool keys):",
  "PLAN: before sweeping, write a short attack plan per target from the Stage A recon map + Stage B candidates, then run the plan's probes in order.",
  "PROBE: use ONLY the Verdict MCP tools — deterministic_probe (scoped HTTP requests) and hexstrike_tool (nuclei, sqlmap, dalfox, gobuster, ffuf, Chrome headless) — never a raw shell/http client in a headless run.",
  "TRIAGE: record confidence (high/medium/low) + one-line rationale in each envelope entry; drop nothing silently — unproven candidates stay UNVALIDATED in report Section 4.0, never deleted, never presented as confirmed.",
  "ENRICH: attach the exact PoC commands + observed output to every validated finding (nested poc {commands, output}); a validated finding without PoC evidence is rejected by the backend validator.",
  "One failed PoC is inconclusive, not false-positive — only a human, after manual review, can mark a finding false-positive.",
].join("\n");

/**
 * Run one prompt through headless OpenCode.
 * @returns {Promise<{text, isError, costUsd, durationMs, sessionId, usage, envelopeApplied, findingsWritten}>}
 */
export async function runPipeline(
  prompt,
  { model = DEFAULT_MODEL, cwd = PIPELINE_DIR, target = null, stages = null, dryRun = false, timeoutMs = 300_000, onText } = {},
) {
  const started = Date.now();
  const bin = findOpencode();
  if (!bin) {
    throw new Error("opencode not found on PATH — install OpenCode and log in first");
  }
  if (prompt.length > MAX_PROMPT_CHARS) {
    throw new Error(`prompt too long (${prompt.length} chars > ${MAX_PROMPT_CHARS}); use a file/stdin instead`);
  }
  // Scope gate, chat-first (2026-11-27): the trainer names the target
  // in OpenCode chat and adds it via the add_scope_target MCP tool.
  // A target not in scope.txt is refused here.
  if (target && !scopeContains(cwd, target)) {
    throw new Error(`REFUSED: ${target} is NOT in scope.txt — add it first via OpenCode chat (add_scope_target), only for systems the trainer named`);
  }

  const stageList = stages ? [...new Set(stages.map((s) => String(s).trim().toUpperCase()))] : [];
  const stageBlock = stagePlanBlock(cwd, stageList);

  const proposal = [
    "PIPELINE PROPOSAL — read before approving:",
    `  console model : ${model}`,
    `  target        : ${target || "(none — planning only, no tool will run)"}`,
    `  stages        : ${stageList.length ? stageList.join(", ") : "(none specified — follow the prompt)"}`,
    `  agent         : ${HEADLESS_AGENT} (Verdict MCP tools ONLY — no Bash / Write / Edit / Task in this headless run)`,
    `  allowed tools : ONLY the unified Verdict MCP tools: ${OPENCODE_MCP_TOOLS.join(", ")}`,
    `  prompt        : ${prompt.slice(0, 300)}${prompt.length > 300 ? "…" : ""}`,
  ].join("\n");

  if (dryRun) {
    console.log(`${proposal}\n  [dry-run] proposal only — OpenCode was NOT started.`);
    logApproval(cwd, `PROPOSED (dry-run) model=${model} target=${target || "none"} stages=${stageList.join(",") || "none"} prompt=${prompt.slice(0, 120)}`);
    return { text: "", isError: false, costUsd: 0, durationMs: Date.now() - started, sessionId: null, usage: null, envelopeApplied: false, findingsWritten: 0 };
  }

  console.log(proposal);
  const approved = await askYesNo("Allow this run? [y/N] ");
  if (!approved) {
    logApproval(cwd, `DENIED model=${model} target=${target || "none"} prompt=${prompt.slice(0, 120)}`);
    return { text: "", isError: true, costUsd: 0, durationMs: Date.now() - started, sessionId: null, usage: null, envelopeApplied: false, findingsWritten: 0 };
  }
  logApproval(cwd, `APPROVED model=${model} target=${target || "none"} stages=${stageList.join(",") || "none"} prompt=${prompt.slice(0, 120)}`);

  const fullPrompt = [
    "You are the pentester console for this pipeline. Rules: use ONLY the unified Verdict MCP tools (verdict_*) listed in the proposal for stage work, one per stage — never Bash, Write, Edit, Read, Glob/Grep, WebFetch, Task, or any other tool or MCP server in this headless run (the verdict-headless agent only gives you the MCP tools); before any executing MCP tool call, show the human the exact proposal (stage, tool, target, scope, command) and wait for approval; print each stage's findings inside a <<findings-json>> envelope as {\"findings\":[{\"stage\",\"tool\",\"target\",\"finding\",\"severity\",\"cve_cwe\",\"poc_status\":\"unvalidated|validated\",\"evidence\",\"confidence\":\"high|medium|low\",\"rationale\":\"...\"}]} — the backend will write findings.json, you never write it yourself; findings are UNVALIDATED until Stage E proves them with a PoC — never present an unvalidated finding as a confirmed finding.",
    CONSOLE_DRIVEN,
    stageBlock,
    "",
    prompt,
  ].filter(Boolean).join("\n");

  if (fullPrompt.length > MAX_PROMPT_CHARS) {
    throw new Error(`assembled prompt too long (${fullPrompt.length} chars > ${MAX_PROMPT_CHARS}); shorten the prompt or drop stages`);
  }

  return new Promise((resolve, reject) => {
    // NEVER --auto, NEVER --dangerously-skip-permissions. stdin closed:
    // a headless run gets no extra input, and an open pipe can stall it.
    // --agent verdict-headless is the tool allowlist: that agent (see
    // opencode.json) disables every built-in tool and allows only the
    // verdict_* MCP tools. --dir is PIPELINE_DIR, NOT the run cwd:
    // --dir selects the project config (opencode.json, with the MCP
    // server + the agent); the run cwd holds scope.txt / stages /
    // findings and may be a temp dir for tests. PIPELINE_DIR is passed
    // in the env so the MCP server the agent connects to reads the run
    // cwd's scope/findings (test isolation; a no-op in production,
    // where cwd == PIPELINE_DIR).
    const args = ["run", fullPrompt, "--format", "json", "--model", model, "--agent", HEADLESS_AGENT, "--dir", PIPELINE_DIR];
    // 2026-11-30: no provider key or billing redirect reaches OpenCode either
    // (console-env.mjs). OpenCode runs on its own login (Zen free models).
    const child = spawn(bin, args, { cwd, env: childEnv({ ...process.env, PIPELINE_DIR: cwd }), stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => child.kill(), timeoutMs);

    let buffer = "", stderr = "", sessionId = null, costUsd = 0, usage = null;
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
        if (typeof ev.session_id === "string") sessionId = ev.session_id;
        if (typeof ev.sessionId === "string") sessionId = ev.sessionId;
        if (typeof ev.total_cost_usd === "number") costUsd = ev.total_cost_usd;
        if (ev.usage && typeof ev.usage === "object") usage = ev.usage;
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
      const text = textParts.join("");
      const durationMs = Date.now() - started;
      if (code !== 0 && !text) {
        return reject(new Error(`opencode exited (${signal || code}) with no output. ${stderr.trim()}`));
      }
      const env = extractEnvelope(text);
      let envelopeApplied = false, findingsWritten = 0;
      if (env.ok) {
        try {
          const vres = applyEnvelopeViaBackend(cwd, env.data, target || "");
          envelopeApplied = true;
          findingsWritten = vres.written || 0;
          logApproval(cwd, `ENVELOPE applied via backend validator (verdict-run): ${vres.written} written (${(vres.flipped || []).length} flipped, ${(vres.appended || []).length} appended), ${(vres.skipped_duplicate || []).length} skipped duplicate, ${(vres.rejected || []).length} rejected: ${(vres.rejected || []).map((r) => `${r.title || r.entry || "?"} (${r.reason})`).join("; ")}`);
        } catch (err) {
          logApproval(cwd, `ENVELOPE REJECTED by backend validator (verdict-run): ${err.message} — findings.json NOT written`);
        }
      } else if (text.includes("<<findings-json>>")) {
        logApproval(cwd, `ENVELOPE REJECTED (verdict-run): ${env.reason} — findings.json NOT written`);
      }
      resolve({
        text,
        isError: code !== 0,
        costUsd,
        durationMs,
        sessionId,
        usage,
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
    else if (argv[i] === "--stages") opts.stages = argv[++i].split(",");
    else if (argv[i] === "--cwd") opts.cwd = argv[++i];
    else if (argv[i] === "--dry-run") opts.dryRun = true;
    else rest.push(argv[i]);
  }
  const prompt = rest.join(" ").trim();
  if (!prompt) {
    console.error('usage: node verdict-run.mjs [--model <id>] [--target <url>] [--stages A,B,C] [--dry-run] [--cwd <dir>] "prompt"');
    process.exit(2);
  }
  let streamed = false;
  runPipeline(prompt, { ...opts, onText: (t) => { streamed = true; process.stdout.write(t); } })
    .then((r) => {
      if (!streamed && r.text) process.stdout.write(r.text);
      process.stdout.write("\n");
      console.error(`[${r.isError ? "error" : "ok"}] ${r.durationMs} ms, session ${r.sessionId}, envelope: ${r.envelopeApplied ? `${r.findingsWritten} findings written` : "none"}`);
      process.exit(r.isError ? 1 : 0);
    })
    .catch((err) => {
      console.error(err.message);
      // Scope refusal is a usage-level refusal, like run_pipeline.py: exit 2.
      process.exit(/^REFUSED:/.test(err.message) ? 2 : 1);
    });
}
