#!/usr/bin/env node
// console-run.mjs — ONE entry point for the pipeline's three headless consoles.
//   --console claude | opencode | commandcode | auto   (auto: first logged-in, in that order)
//   --model   deepseek | glm | <full model id>
// Each console runs on its saved login (console-env.mjs removes key variables from its environment),
// with the same gates: scope check, proposal, your y/N approval, MCP-only tools,
// envelope through the backend validator. This file only chooses the console and the
// model, then hands the run to claude-run.mjs, verdict-run.mjs or commandcode-run.mjs.
//
// Model availability (checked against each console's own catalog):
//   deepseek -> claude: no | opencode: opencode/deepseek-v4.1-flash-free (Zen, free)
//               commandcode: deepseek/deepseek-v4.1-flash
//   glm      -> claude: no | opencode: not in its catalog (refused)
//               commandcode: z-ai/glm-5.3-flash
//
// Usage:
//   node console-run.mjs [--console auto] [--model deepseek|glm] [--target <url>] [--stages A,B] [--dry-run] "prompt"

import path from "node:path";
import { pathToFileURL } from "node:url";
import { runClaudePipeline, findClaude } from "./claude-run.mjs";
import { runPipeline, findOpencode, DEFAULT_MODEL as OPENCODE_DEFAULT } from "./verdict-run.mjs";
import { runCommandCodePipeline, findCmd, commandCodeLoggedIn } from "./commandcode-run.mjs";

export const CONSOLES = ["claude", "opencode", "commandcode"];

const MODEL_MAP = {
  deepseek: { claude: null, opencode: "opencode/deepseek-v4.1-flash-free", commandcode: "deepseek/deepseek-v4.1-flash" },
  glm: { claude: null, opencode: null, commandcode: "z-ai/glm-5.3-flash" },
};

/** Resolve a friendly alias or pass a full model id through, per console. Throws when the console cannot serve it. */
export function resolveModel(consoleName, alias) {
  if (!alias) {
    return consoleName === "opencode" ? OPENCODE_DEFAULT : consoleName === "commandcode" ? MODEL_MAP.deepseek.commandcode : null;
  }
  const key = String(alias).toLowerCase();
  if (MODEL_MAP[key]) {
    const m = MODEL_MAP[key][consoleName];
    if (!m) throw new Error(`${key} is not available through ${consoleName}. Use --console commandcode for ${key} (it has the open-model catalog).`);
    return m;
  }
  return alias; // a full model id, used as given
}

/** The first console that is installed AND logged in (claude, then commandcode, then opencode). */
export function pickConsole() {
  if (findClaude()) return "claude";
  if (findCmd() && commandCodeLoggedIn()) return "commandcode";
  if (findOpencode()) return "opencode";
  return null;
}

export async function runConsole(prompt, { console: consoleName = "auto", model = null, target = null, stages = null, dryRun = false, timeoutMs } = {}) {
  let chosen = consoleName;
  if (chosen === "auto") chosen = pickConsole();
  if (!chosen || !CONSOLES.includes(chosen)) {
    throw new Error(`no usable console: choose one of ${CONSOLES.join(", ")} (installed and logged in).`);
  }
  const resolved = resolveModel(chosen, model);
  console.error(`[console-run] console=${chosen} model=${resolved || "(login default)"}`);
  const common = { target, stages, dryRun, timeoutMs };
  if (chosen === "claude") return runClaudePipeline(prompt, { ...common, model: resolved });
  if (chosen === "opencode") return runPipeline(prompt, { ...common, model: resolved || OPENCODE_DEFAULT });
  return runCommandCodePipeline(prompt, { ...common, model: resolved || MODEL_MAP.deepseek.commandcode });
}

// CLI entry point.
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const opts = { console: "auto", model: null, dryRun: false };
  const rest = [];
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--console") opts.console = argv[++i];
    else if (argv[i] === "--model") opts.model = argv[++i];
    else if (argv[i] === "--target") opts.target = argv[++i];
    else if (argv[i] === "--stages") opts.stages = argv[++i].split(",");
    else if (argv[i] === "--dry-run") opts.dryRun = true;
    else rest.push(argv[i]);
  }
  const prompt = rest.join(" ").trim();
  if (!prompt) {
    console.error('usage: node console-run.mjs [--console auto|claude|opencode|commandcode] [--model deepseek|glm|<id>] [--target <url>] [--stages A,B] [--dry-run] "prompt"');
    process.exit(2);
  }
  runConsole(prompt, opts)
    .then((r) => {
      if (r && r.text) process.stdout.write(r.text + "\n");
      process.exit(r && r.isError ? 1 : 0);
    })
    .catch((err) => { console.error(err.message); process.exit(1); });
}
