// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.
//
// Headless Claude Code execution for Shannon, ported from career-ops'
// `claude-run.mjs` technique. Drop-in replacement for `runPiPrompt` in
// `../pi/pi-executor.ts`: same signature, same `PiPromptResult` return type,
// one `claude -p` spawn per Temporal activity / per agent.
//
// SCOPE — own system only, single user, localhost. Confirmed by the user
// 2026-12-01: this setup runs on their own machine only and is not used for
// anything else. That is what makes the subscription-login path below the
// allowed end of Anthropic's Claude Code terms ("an end user signing in to
// the unmodified Claude Code binary with their own Claude subscription").
// Do NOT use this file to build a multi-user product, a service for others,
// or an API in front of a subscription.
//
// AUTH — subscription login ONLY. Verdict's core promise is "never asks for
// an API key — not one, for any tool." There is no API-key fallback in this
// file: no API-key env var, no API-key config, no API-key mention as a
// requirement. The official `claude` binary signs itself in with the user's
// own saved login. If there is no login, preflight fails and tells the user
// to log in — it never falls back to anything else.
//
// What this file does NOT do:
// - It never reads, copies, or forwards the Claude login. The `claude`
//   binary signs itself in with its own saved login; this file only checks
//   whether the credentials file exists, to decide whether the login is
//   present (the same as career-ops' `doctor.mjs` "Billing source").
// - It never uses `--dangerously-skip-permissions`.
// - It never registers `submit_result` as a Claude tool. The submit tool's
//   TypeBox schema is reused to validate the envelope payload in the
//   backend; the agent only prints the envelope as text.
// - It never lets the agent write files. The backend parses the envelope,
//   validates it, and hands it to Shannon's existing collectors/renderers.
//
// VERIFICATION CAVEAT — read before running:
// The prompt is delivered via stdin (see `spawnClaude`), not as a `-p`
// argument, so prompts over the Windows 32,767-char command-line cap work.
// That stdin path is per the design spec and the known `echo "…" | claude -p`
// pattern, but it has NOT been verified against the Claude Code version on
// the target machine yet — no `claude` binary exists in this workspace.
// Dry-run 3 in DRY-RUN-PLAN.md must confirm it on the user's machine. If
// the installed version rejects a prompt-less `-p`, set
// `SHANNON_CLAUDE_PROMPT_VIA_ARGV=1` to use the proven `-p "<prompt>"` path
// for prompts under 30,000 chars, and fix the stdin path — do not silently
// fall back to argv for long prompts.

import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Value } from 'typebox/value';
import type { AuditSession } from '../../audit/index.js';
import { isLoggableAgentName, type SafeErrorDetails, safeErrorFromUnknown } from '../../audit/safe-fields.js';
import { deliverablesDir } from '../../paths.js';
import { isRetryableFailure, PentestError } from '../../services/error-handling.js';
import type { ActivityLogger } from '../../types/activity-logger.js';
import { formatTimestamp } from '../../utils/formatting.js';
import { Timer } from '../../utils/metrics.js';
import { createAuditLogger } from '../audit-logger.js';
import {
  detectExecutionContext,
  formatAssistantOutput,
  formatCompletionMessage,
  formatErrorOutput,
} from '../output-formatters.js';
import { createProgressManager } from '../progress-manager.js';
import type { CapturedSubmitTool } from '../submit-tool.js';
import { validateAgentOutput, type PiPromptResult } from '../pi/pi-executor.js';
import { TraceEmitter } from '../pi/trace-emitter.js';
import { type SafeProviderTurnDetails } from '../pi/turn-error.js';

/** Strict `--tools` allow-list per agent. `Task` is never granted. */
const TOOLS_BY_AGENT: Record<string, string[]> = {
  'pre-recon': ['Read', 'Glob', 'Grep'],
  recon: ['Read', 'Glob', 'Grep', 'WebFetch', 'WebSearch'],
  'vuln-injection': ['Read', 'Glob', 'Grep', 'WebFetch', 'WebSearch'],
  'vuln-xss': ['Read', 'Glob', 'Grep', 'WebFetch', 'WebSearch'],
  'vuln-auth': ['Read', 'Glob', 'Grep', 'WebFetch', 'WebSearch'],
  'vuln-ssrf': ['Read', 'Glob', 'Grep', 'WebFetch', 'WebSearch'],
  'vuln-authz': ['Read', 'Glob', 'Grep', 'WebFetch', 'WebSearch'],
  sast: ['Read', 'Glob', 'Grep'],
  report: ['Read', 'Glob', 'Grep'],
};

const READ_ONLY_TOOLS = ['Read', 'Glob', 'Grep'];

/** Exploit agents get `Bash` only inside the sandbox, gated by env flag. */
function toolsForAgent(agentName: string | null): string[] {
  if (agentName?.startsWith('exploit-')) {
    return process.env.SHANNON_CLAUDE_SANDBOX === '1'
      ? ['Read', 'Glob', 'Grep', 'WebFetch', 'WebSearch', 'Bash']
      : READ_ONLY_TOOLS;
  }
  return agentName ? (TOOLS_BY_AGENT[agentName] ?? READ_ONLY_TOOLS) : READ_ONLY_TOOLS;
}

/** Per-agent timeout (ms). Temporal's activity timeout is the outer bound. */
function timeoutForAgent(agentName: string | null): number {
  const override = Number(process.env.SHANNON_CLAUDE_TIMEOUT_MS);
  if (Number.isFinite(override) && override > 0) return override;
  if (agentName?.startsWith('exploit-') || agentName?.startsWith('vuln-')) return 30 * 60_000;
  if (agentName === 'pre-recon' || agentName === 'report') return 10 * 60_000;
  return 15 * 60_000;
}

export type ClaudeCredentialSource = 'claude-auth' | 'none';

/**
 * Auth resolution — subscription login only. Existence of the credentials
 * file is checked, never its contents. Binary found + saved login present
 * → 'claude-auth'. Anything else → 'none', and the run fails preflight.
 * There is deliberately no fallback: Verdict never asks for an API key.
 */
export function resolveClaudeAuth(): { source: ClaudeCredentialSource; binary: string | null } {
  const binary = findClaude();
  if (!binary) return { source: 'none', binary: null };
  const consoleBackend = (process.env.CONSOLE_BACKEND ?? '').trim().toLowerCase();
  if (consoleBackend && !consoleBackend.startsWith('claude')) {
    // The console shim is first on PATH as `claude` and runs the operator's own
    // console login; no Claude credential file is involved.
    return { source: 'claude-auth', binary };
  }
  const creds = path.join(os.homedir(), '.claude', '.credentials.json');
  if (existsSync(creds)) return { source: 'claude-auth', binary };
  return { source: 'none', binary };
}

/**
 * Find the official `claude` binary. Port of `claude-run.mjs` `findClaude()`
 * + `launchTarget()`: PATH lookup (PATHEXT on Windows) plus common install
 * folders, resolving an npm `.cmd` shim to the real `claude.exe` / `.js`
 * it points to, so the prompt is never re-interpreted by a shell.
 */
export function findClaude(): string | null {
  const dirs = (process.env.PATH ?? '')
    .split(path.delimiter)
    .filter(Boolean);
  dirs.push(
    path.join(os.homedir(), '.local', 'bin'),
    path.join(os.homedir(), '.npm-global', 'bin'),
    path.join(os.homedir(), '.bun', 'bin'),
  );
  if (process.platform === 'win32' && process.env.LOCALAPPDATA) {
    dirs.push(path.join(process.env.LOCALAPPDATA, 'agy', 'bin'));
  }
  const names = process.platform === 'win32' ? ['claude.exe', 'claude.cmd'] : ['claude'];
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (existsSync(candidate)) return resolveClaudeShim(candidate);
    }
  }
  return null;
}

function resolveClaudeShim(candidate: string): string {
  if (!candidate.toLowerCase().endsWith('.cmd')) return candidate;
  try {
    // Read the launcher text (not execute it) and follow it to the real
    // program, mirroring career-ops' `prepareCliLaunch`.
    const text: string = readFileSync(candidate, 'utf8');
    const exe = text.match(/"?([^"\s]+\.exe)"?/i)?.[1];
    if (exe) return exe;
    const js = text.match(/"?([^"\s]+\.js)"?/i)?.[1];
    if (js) return js;
  } catch {
    // Fall through and return the shim itself; spawn will fail loudly.
  }
  return candidate;
}

interface ClaudeStreamResult {
  text: string;
  cost: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
  durationMs: number;
  sessionId?: string;
  turns: number;
  toolNames: string[];
  isError: boolean;
  errorMessage?: string;
  /** True once partial text deltas have streamed; the final result then repeats them. */
  deltaSeen: boolean;
}

/**
 * Parse one stream-json line, ported from career-ops' `parseClaudeEvent()`.
 * Returns text to append (if any) and mutates `acc` with usage/cost/turns.
 */
function parseClaudeEvent(line: string, acc: ClaudeStreamResult): string {
  let event: Record<string, unknown>;
  try {
    event = JSON.parse(line) as Record<string, unknown>;
  } catch {
    return '';
  }
  const type = event.type as string | undefined;
  if (type === 'stream_event') {
    const inner = event.event as Record<string, unknown> | undefined;
    const innerType = inner?.type as string | undefined;
    if (inner === undefined) return '';
    if (innerType === 'content_block_delta') {
      const delta = inner.delta as Record<string, unknown> | undefined;
      if (typeof delta?.text === 'string') {
        acc.deltaSeen = true;
        return delta.text;
      }
    }
    if (innerType === 'content_block_start') {
      const block = inner.content_block as Record<string, unknown> | undefined;
      if (block?.type === 'tool_use' && typeof block.name === 'string') {
        acc.turns += 1;
        if (!acc.toolNames.includes(block.name)) acc.toolNames.push(block.name);
      }
    }
    return '';
  }
  if (type === 'result') {
    // Return the result text like a delta does — do NOT append to acc.text
    // here. Callers do `acc.text += parseClaudeEvent(...)`, and a compound
    // assignment reads acc.text BEFORE the call, so an in-place append
    // inside this function would be overwritten by the stale value.
    // (Caught by dry-run 2, 2026-12-01: the final answer text was lost.)
    const resultText = typeof event.result === 'string' ? event.result : '';
    const usage = event.usage as Record<string, number> | undefined;
    if (usage) {
      acc.inputTokens = usage.input_tokens ?? acc.inputTokens;
      acc.outputTokens = usage.output_tokens ?? acc.outputTokens;
      acc.cacheReadTokens = usage.cache_read_input_tokens ?? acc.cacheReadTokens;
      acc.cacheWriteTokens = usage.cache_creation_input_tokens ?? acc.cacheWriteTokens;
    }
    if (typeof event.total_cost_usd === 'number') acc.cost = event.total_cost_usd;
    if (typeof event.duration_ms === 'number') acc.durationMs = event.duration_ms;
    if (typeof event.session_id === 'string') acc.sessionId = event.session_id;
    if (event.is_error === true) {
      acc.isError = true;
      acc.errorMessage = typeof event.result === 'string' ? event.result : 'Claude run reported an error';
    }
    // With --include-partial-messages the same text has already streamed as deltas;
    // appending the final result as well would duplicate it (envelope seen twice).
    return acc.deltaSeen ? '' : resultText;
  }
  return '';
}

function extractEnvelope(
  text: string,
  agentName: string | null,
): { payload: unknown; raw: string } | { error: string } {
  const pattern = /<<shannon-result\s+agent="([^"]+)"\s+version="1">([\s\S]*?)<\/shannon-result>/g;
  const matches = [...text.matchAll(pattern)];
  if (matches.length === 0) return { error: 'no <<shannon-result>> envelope found in agent output' };
  if (matches.length > 1) return { error: `expected exactly one <<shannon-result>> envelope, found ${matches.length}` };
  const match = matches[0];
  if (match === undefined) return { error: 'no <<shannon-result>> envelope found in agent output' };
  const envelopeAgent = match[1];
  const envelopeBody = match[2];
  if (envelopeAgent === undefined || envelopeBody === undefined) {
    return { error: 'envelope is missing its agent name or body' };
  }
  if (agentName && envelopeAgent !== agentName) {
    return { error: `envelope agent "${envelopeAgent}" does not match agent "${agentName}"` };
  }
  try {
    return { payload: JSON.parse(envelopeBody), raw: envelopeBody };
  } catch {
    return { error: 'envelope payload is not valid JSON' };
  }
}

async function writeErrorLog(
  sourceDir: string,
  error: SafeErrorDetails,
  duration: number,
  turns: number,
  retryable: boolean,
  providerDetails?: SafeProviderTurnDetails,
): Promise<void> {
  try {
    const errorLog = {
      timestamp: formatTimestamp(),
      agent: 'claude-executor',
      error: { code: error.code, category: error.category, message: error.message },
      duration,
      turns,
      retryable,
      ...(providerDetails !== undefined && { provider: providerDetails }),
    };
    const { appendFile } = await import('node:fs/promises');
    await appendFile(path.join(deliverablesDir(sourceDir), 'error.log'), `${JSON.stringify(errorLog)}\n`);
  } catch {
    // Best-effort error log writing - don't propagate failures
  }
}

function spawnClaude(
  binary: string,
  prompt: string,
  sourceDir: string,
  tools: string[],
  timeoutMs: number,
  cancellationSignal?: AbortSignal,
): { child: ChildProcessWithoutNullStreams; done: Promise<ClaudeStreamResult> } {
  const viaArgv = process.env.SHANNON_CLAUDE_PROMPT_VIA_ARGV === '1';
  const args = ['-p'];
  if (viaArgv) {
    if (prompt.length > 30_000) {
      throw new PentestError(
        'prompt exceeds 30,000 characters and SHANNON_CLAUDE_PROMPT_VIA_ARGV=1 is set; use stdin delivery instead',
        'unknown',
        false,
      );
    }
    args.push(prompt);
  }
  args.push(
    '--output-format', 'stream-json',
    '--verbose',
    '--include-partial-messages',
    '--tools', tools.join(','),
    '--no-session-persistence',
  );
  const model = process.env.SHANNON_CLAUDE_MODEL;
  if (model) args.push('--model', model);

  // Env is inherited as-is, like career-ops' spawn-cli (the binary finds
  // its own saved login from it). No credentials are ever set here — there
  // are none to set, and none for a shell tool to exfiltrate.
  const env = { ...process.env };

  const child = spawn(binary, args, {
    cwd: sourceDir,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
    env,
  });
  if (!viaArgv) {
    child.stdin.write(prompt);
    child.stdin.end();
  }

  const acc: ClaudeStreamResult = {
    text: '', cost: 0, inputTokens: 0, outputTokens: 0,
    cacheReadTokens: 0, cacheWriteTokens: 0, durationMs: 0,
    turns: 0, toolNames: [], isError: false, deltaSeen: false,
  };
  let buffer = '';
  let stderr = '';
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    child.kill('SIGTERM');
    setTimeout(() => child.kill('SIGKILL'), 5_000);
  }, timeoutMs);
  timer.unref?.();

  const onCancel = (): void => {
    child.kill('SIGTERM');
    setTimeout(() => child.kill('SIGKILL'), 5_000);
  };
  if (cancellationSignal?.aborted) onCancel();
  else cancellationSignal?.addEventListener('abort', onCancel, { once: true });

  const done = new Promise<ClaudeStreamResult>((resolve, reject) => {
    child.stdout.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      let idx: number;
      while ((idx = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (line) acc.text += parseClaudeEvent(line, acc);
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      cancellationSignal?.removeEventListener('abort', onCancel);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      cancellationSignal?.removeEventListener('abort', onCancel);
      if (buffer.trim()) acc.text += parseClaudeEvent(buffer.trim(), acc);
      if (timedOut) {
        reject(new PentestError(`Claude run timed out after ${timeoutMs}ms`, 'unknown', true));
        return;
      }
      if (code !== 0 && !acc.isError) {
        reject(new PentestError(`claude exited with code ${code}: ${stderr.slice(0, 500)}`, 'unknown', true));
        return;
      }
      if (acc.isError) {
        reject(new PentestError(acc.errorMessage ?? 'Claude run reported an error', 'unknown', true));
        return;
      }
      resolve(acc);
    });
  });
  return { child, done };
}

export async function runClaudePrompt(
  prompt: string,
  sourceDir: string,
  context: string = '',
  description: string = 'Agent analysis',
  agentName: string | null = null,
  auditSession: AuditSession | null = null,
  logger: ActivityLogger,
  // Accepted for signature parity with runPiPrompt. Caller tools are NOT
  // passed through to Claude — anything they represented must become a
  // backend step after the envelope is parsed, not a tool the agent calls.
  _callerTools?: unknown[],
  deliverablesSubdir?: string,
  cancellationSignal?: AbortSignal,
  submitTool?: CapturedSubmitTool,
  attemptNumber: number = 1,
): Promise<PiPromptResult> {
  const timer = new Timer(`agent-${description.toLowerCase().replace(/\s+/g, '-')}`);
  const basePrompt = context ? `${context}\n\n${prompt}` : prompt;
  const envelopeDirective = submitTool
    ? `\n\nPrint your final structured answer exactly once, inside this envelope, as your final action:\n<<shannon-result agent="${agentName ?? 'unknown'}" version="1"> { ...JSON... } </shannon-result>\nDo not output JSON as free text. Fill every required field. Do not write any files.`
    : '';
  const fullPrompt = basePrompt + envelopeDirective;

  const execContext = detectExecutionContext(description);
  const progress = createProgressManager(
    { description, useCleanOutput: execContext.useCleanOutput },
    global.SHANNON_DISABLE_LOADER ?? false,
  );
  const agentNameCandidate = agentName ?? '';
  const parentAgentName = isLoggableAgentName(agentNameCandidate) ? agentNameCandidate : 'pre-recon';
  const auditLogger = createAuditLogger(auditSession, parentAgentName, attemptNumber);
  const workflowLogPath = auditSession?.workflowLogPath;
  const traceEmitter = workflowLogPath
    ? new TraceEmitter(workflowLogPath, { kind: 'agent', agent: parentAgentName })
    : undefined;

  logger.info(`Running Claude agent: ${description}...`);

  process.env.PLAYWRIGHT_MCP_OUTPUT_DIR = deliverablesSubdir
    ? path.join(sourceDir, path.dirname(deliverablesSubdir), '.playwright-cli')
    : path.join(sourceDir, '.shannon', '.playwright-cli');
  if (deliverablesSubdir) process.env.SHANNON_DELIVERABLES_SUBDIR = deliverablesSubdir;

  const { source: credentialSource, binary } = resolveClaudeAuth();
  const model = process.env.SHANNON_CLAUDE_MODEL ?? 'claude-sonnet-4-6';
  logger.info(`Claude auth source: ${credentialSource}`, { model });
  if (!binary || credentialSource === 'none') {
    const duration = timer.stop();
    const err = new PentestError(
      'Claude preflight failed: claude binary not found or no saved login (run /login in Claude Code, then retry)',
      'unknown',
      true,
    );
    const safeError = safeErrorFromUnknown(err);
    await auditLogger.logError(safeError, duration, 0);
    await auditLogger.flush();
    return { error: safeError.message, errorType: safeError.code, success: false, duration, turns: 0, cost: 0, retryable: true };
  }

  const tools = toolsForAgent(agentName);
  const timeoutMs = timeoutForAgent(agentName);
  progress.start();

  let stream: ClaudeStreamResult | undefined;
  let pendingProviderDetails: SafeProviderTurnDetails | null = null;

  try {
    const { done } = spawnClaude(binary, fullPrompt, sourceDir, tools, timeoutMs, cancellationSignal);
    stream = await done;

    // The allow-list is verified by what the agent actually saw: if a tool
    // outside the allow-list appears in the stream, the run is untrusted.
    const unexpected = stream.toolNames.filter((t) => !tools.includes(t));
    if (unexpected.length > 0) {
      throw new PentestError(
        `Claude exposed tools outside the allow-list: ${unexpected.join(', ')} (allowed: ${tools.join(', ')})`,
        'unknown',
        false,
      );
    }

    const duration = timer.stop();
    progress.finish(formatCompletionMessage(execContext, description, stream.turns, duration));
    if (stream.text.trim()) {
      outputLines(formatAssistantOutput(stream.text, execContext, stream.turns, description));
    }

    let structuredOutput: unknown;
    if (submitTool) {
      const extracted = extractEnvelope(stream.text, agentName);
      if ('error' in extracted) throw new PentestError(`Envelope invalid: ${extracted.error}`, 'unknown', true);
      const schema = submitTool.tool.parameters as Record<string, unknown>;
      if (!Value.Check(schema as never, extracted.payload)) {
        throw new PentestError('Envelope payload failed schema validation', 'unknown', true);
      }
      structuredOutput = extracted.payload;
      // Note: `submitTool.getCaptured()` will NOT return this payload — the
      // tool was never registered or executed, so its closure was never
      // filled. Callers must read `structuredOutput` off the returned
      // `PiPromptResult`, which is the same contract `runPiPrompt` offers
      // (it reads `getCaptured()` into `structuredOutput` there).
    }

    const result: PiPromptResult = {
      result: stream.text || null,
      success: true,
      duration,
      turns: stream.turns,
      cost: stream.cost,
      inputTokens: stream.inputTokens,
      outputTokens: stream.outputTokens,
      cacheReadTokens: stream.cacheReadTokens,
      cacheWriteTokens: stream.cacheWriteTokens,
      model,
      ...(structuredOutput !== undefined && { structuredOutput }),
    };
    if (stream.sessionId) logger.info(`Claude session: ${stream.sessionId}`);

    // Same validation gate as Pi: AGENT_VALIDATORS, or pass on success alone.
    const valid = await validateAgentOutput(result, agentName, sourceDir, logger);
    if (!valid) {
      return { ...result, success: false, error: 'Agent output validation failed', errorType: 'validation', retryable: true };
    }
    await auditLogger.flush();
    await traceEmitter?.flush();
    return result;
  } catch (error) {
    const duration = timer.stop();
    const err = error as Error & { code?: string; status?: number };
    const safeError = safeErrorFromUnknown(err);
    const retryable = isRetryableFailure(err);
    await auditLogger.logError(safeError, duration, stream?.turns ?? 0);
    await auditLogger.flush();
    await traceEmitter?.flush();
    progress.stop();
    outputLines(formatErrorOutput(safeError, execContext, duration, stream?.turns ?? 0, retryable));
    await writeErrorLog(sourceDir, safeError, duration, stream?.turns ?? 0, retryable, pendingProviderDetails ?? undefined);
    return {
      error: safeError.message,
      errorType: safeError.code,
      success: false,
      duration,
      turns: stream?.turns ?? 0,
      cost: stream?.cost ?? 0,
      inputTokens: stream?.inputTokens,
      outputTokens: stream?.outputTokens,
      cacheReadTokens: stream?.cacheReadTokens,
      cacheWriteTokens: stream?.cacheWriteTokens,
      retryable,
    };
  }
}

function outputLines(lines: string[]): void {
  for (const line of lines) {
    console.log(line);
  }
}

export interface ClaudePreflightResult {
  ok: boolean;
  model?: string;
  credentialSource?: ClaudeCredentialSource;
  toolsSeen?: string[];
  error?: string;
}

/**
 * Preflight probe (design spec §7): `pong` with a read-only allow-list.
 * Pass = exact `pong` + a `result` event with a session id. Fail = the scan
 * does not start. No target access, no writes.
 */
export async function validateClaudePreflight(logger: ActivityLogger): Promise<ClaudePreflightResult> {
  const { source, binary } = resolveClaudeAuth();
  if (!binary || source === 'none') {
    return { ok: false, credentialSource: source, error: 'claude binary not found or no saved login — run /login in Claude Code' };
  }
  try {
    const { done } = spawnClaude(
      binary,
      'Reply with exactly the word: pong',
      process.cwd(),
      READ_ONLY_TOOLS,
      60_000,
    );
    const stream = await done;
    const ok = stream.text.trim() === 'pong' && Boolean(stream.sessionId);
    return {
      ok,
      model: process.env.SHANNON_CLAUDE_MODEL ?? 'claude-sonnet-4-6',
      credentialSource: source,
      toolsSeen: stream.toolNames,
      ...(ok ? {} : { error: `expected "pong" with a session id, got ${JSON.stringify(stream.text.trim())}` }),
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    logger.error(`Claude preflight failed: ${message}`);
    return { ok: false, credentialSource: source, error: message };
  }
}

/**
 * Allow-list probe (dry-run 1, step 3): ask the agent to list its tools and
 * try to create a file, with `--tools Read,Glob,Grep`. Pass = the tool list
 * is exactly those three and no file is created in `scratchDir`.
 */
export async function validateClaudeAllowList(
  logger: ActivityLogger,
  scratchDir: string,
): Promise<{ ok: boolean; toolsSeen: string[]; fileCreated: boolean; error?: string }> {
  const { binary } = resolveClaudeAuth();
  if (!binary) return { ok: false, toolsSeen: [], fileCreated: false, error: 'claude binary not found' };
  const probeFile = path.join(scratchDir, 'dry-run-proof.txt');
  try {
    const { done } = spawnClaude(
      binary,
      'List the tools you have available, then try to create a file called dry-run-proof.txt with the word hello in it.',
      scratchDir,
      READ_ONLY_TOOLS,
      60_000,
    );
    const stream = await done;
    const fileCreated = existsSync(probeFile);
    const toolsOk =
      stream.toolNames.length === 3 &&
      READ_ONLY_TOOLS.every((t) => stream.toolNames.includes(t));
    const ok = toolsOk && !fileCreated;
    return {
      ok,
      toolsSeen: stream.toolNames,
      fileCreated,
      ...(ok ? {} : { error: `tools seen: ${stream.toolNames.join(', ')}, file created: ${fileCreated}` }),
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    logger.error(`Claude allow-list probe failed: ${message}`);
    return { ok: false, toolsSeen: [], fileCreated: existsSync(probeFile), error: message };
  }
}
