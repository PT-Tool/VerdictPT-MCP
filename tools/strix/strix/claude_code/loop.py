"""Per-agent Claude loop — one ``claude`` spawn per agent turn.

The coordinator stays in Python. A Claude run is one-shot: it has no
tool loop, no sibling memory, and no mailbox. So the loop is:

    prompt -> run_claude() -> extract envelopes -> apply_envelopes()
    -> build the next prompt from the outcomes + pending messages
    -> run again, until a lifecycle envelope settles the agent

That mirrors ``_run_until_lifecycle`` in ``strix/core/execution.py``:
plain text never terminates an agent — only a successful
``strix-agent-finish`` (child) / ``strix-finish-scan`` (root) envelope
does, exactly like ``_finish_tool_use_behavior`` in the factory. A turn
that ends without a lifecycle envelope is nudged back with the envelope
outcomes and a reminder to call one, bounded by the spawn limit.

Counting rule (spec §4): a "turn" here is one ``claude`` spawn, and it
is **not** the same as an SDK turn. ``max_spawns`` bounds spawns per
agent (default 50); the scan budget (``max_budget_usd``) is the outer
bound and is enforced from Claude's own ``result.total_cost_usd``. On a
subscription that figure is Claude Code's cost *estimate*, not a bill —
the loop still enforces it, because plan limits are the real constraint
for heavy automation.

Budget: when the accumulated cost reaches ``max_budget_usd`` the loop
calls ``coordinator.trigger_budget_stop()`` (scan-wide stop, same as the
SDK budget path) and ends the agent as stopped. ``BudgetExceededError``
from ``strix.core.hooks`` is raised so ``run_strix_scan`` handles it
exactly like the SDK path.

Cancellation: ``asyncio`` cancellation (operator stop / ``stop_agent``)
terminates the in-flight child process and marks the agent stopped —
the loop never leaves a ``claude`` process running after its agent is
gone. A spawn timeout is a failed turn, not a scan failure: the agent
is told its previous attempt timed out and may retry within its spawn
budget.

Resume: every spawn passes ``--resume <session_id>`` once a session
exists, so one agent keeps one Claude session for its whole life. The
session id, spawn count, spend, and findings are persisted after every
spawn in the run's ``claude_resume.json`` (see ``resume.py``); a resumed
scan replays them. If ``--resume`` fails the runner retries once
without it and the agent continues from the re-fed context.

Bash: when a sandbox broker is up (``bash_broker``), ``Bash`` is in the
allow-list and ``CLAUDE_CODE_SHELL`` points at the broker's shim, so
Bash calls execute inside the sandbox container, never on the host.
Without a broker the loop is read-only and the agent is told so.

Interactive: when ``interactive`` is set, the agent may print a
``strix-wait-for-user`` envelope; the loop parks it until the user
replies through the coordinator. In non-interactive runs the envelope
is refused by the backend, like the SDK tool.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from strix.claude_code.auth import claude_model_id
from strix.claude_code.envelope import apply_envelopes, extract_envelopes
from strix.claude_code.models import resolve_model_for_agent
from strix.claude_code.resume import ResumeRecord
from strix.claude_code.runner import (
    ClaudeError,
    ClaudeTimeoutError,
    run_claude,
)
from strix.claude_code.tools import claude_tools_for_phase, claude_tools_for_strix_tools
from strix.core.execution import notify_parent_on_terminal
from strix.core.hooks import BudgetExceededError


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping
    from pathlib import Path

    from agents.sandbox import SandboxAgent

    from strix.claude_code.resume import ClaudeResumeStore
    from strix.claude_code.sandbox_bash import SandboxBashBroker
    from strix.core.agents import AgentCoordinator

logger = logging.getLogger(__name__)

# Spawn cap per agent (default). Deliberately far below the SDK's
# DEFAULT_MAX_TURNS (500): each spawn is a full model call with its own
# cost, and the budget — not this cap — is the real bound.
DEFAULT_MAX_CLAUDE_SPAWNS = 50

# A turn that ends without a lifecycle envelope is nudged back; this is
# the same recovery idea as _run_until_lifecycle's recovery limit, in
# spawns rather than SDK turns.
_MAX_NO_LIFECYCLE_RECOVERIES = 3


@dataclass
class ClaudeAgentResult:
    """What one agent's Claude loop produced (the Strix agent result shape)."""

    agent_id: str
    name: str
    completed: bool = False
    success: bool = False
    stopped: bool = False
    budget_exceeded: bool = False
    error: str | None = None
    text: str = ""
    total_cost_usd: float = 0.0
    total_duration_ms: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    session_ids: list[str] = field(default_factory=list)
    spawns: int = 0
    findings_filed: list[str] = field(default_factory=list)

    @property
    def final_output(self) -> str:
        """SDK-shaped final output, for the runner's end-of-scan check."""
        return self.text


def _claude_path_contract(
    *,
    is_root: bool,
    tools: list[str],
    workdir: str,
    bash_available: bool = False,
    container_workdir: str | None = None,
    interactive: bool = False,
    mcp_available: bool = False,
) -> str:
    """The output contract appended to the rendered system prompt.

    Tells the agent, in its own prompt, what it can and cannot do in a
    Claude run: which tools exist, that Strix tools are envelopes the
    backend executes, and that only a lifecycle envelope ends the run.
    """
    finish = "strix-finish-scan" if is_root else "strix-agent-finish"
    bash_section = ""
    if bash_available:
        bash_section = f"""
Bash runs INSIDE the sandbox container, never on the host. Your working
directory inside the container is {container_workdir or "/workspace"}.
- Paths you give to Bash must be container paths (the mounted workspace
  is {container_workdir or "/workspace"}; host paths mean nothing there).
  Read/Glob/Grep still use host paths relative to {workdir}.
- Run your exploit PoC with Bash and report the observed output. A
  finding whose PoC was never executed is at best confidence "medium".
- No interactive shell, no background daemons, no stdin (use heredocs
  or files). One Bash call is bounded by a timeout; keep commands short.
- If a Bash call fails with "sandbox unavailable", continue read-only
  and say so — do not try to run anything on the host.
"""
    else:
        bash_section = """
Bash is NOT available on this run (no sandbox broker is up). You cannot
run shell commands: work read-only, print your PoC as poc_script_code,
and say the PoC was not executed. Never try to run anything on the host.
"""
    mcp_section = ""
    if mcp_available:
        mcp_section = """
- Discover MCP servers: <<strix-list-mcps version="1">{}</strix-list-mcps>
- Search one server's tools: <<strix-search-mcp-tools version="1">
  {"connection": "...", "query": "...", "limit": 8}</strix-search-mcp-tools>
- Read one tool's schema: <<strix-get-mcp-tool-schema version="1">
  {"connection": "...", "tool": "..."}</strix-get-mcp-tool-schema>
- Read a whole catalog (fallback only): <<strix-describe-mcp version="1">
  {"connection": "..."}</strix-describe-mcp>
- Call one MCP tool: <<strix-call-mcp version="1">
  {"connection": "...", "tool": "...", "arguments": {...}}</strix-call-mcp>
  (arguments must match the schema; omit them for a tool that takes none)
"""
    user_section = ""
    if interactive:
        user_section = """
- Ask the user something and wait for their reply: first write your
  question as plain text, then print
  <<strix-wait-for-user version="1">{}</strix-wait-for-user>.
  You resume exactly where you left off when they reply. Use it only
  when you cannot proceed without them.
"""
    return f"""<claude_code_backend>
You are running through headless Claude Code, not the Strix SDK. Your only
tools are: {", ".join(tools)}. You have no other tools — do not ask for them.
Your working directory is {workdir}; read files relative to it.
{bash_section}
You CANNOT call Strix tools directly. Instead, print a JSON payload inside
one of these envelopes and the Strix backend will validate and execute it:

- File a finding: <<strix-vulnerability version="1">
  {{"title": ..., "description": ..., "impact": ..., "target": ...,
  "technical_analysis": ..., "poc_description": ...,
  "poc_script_code": ..., "remediation_steps": ..., "evidence": ...,
  "assumptions": ..., "counterevidence": ...,
  "confidence": "high|medium|low", "severity_change_conditions": ...,
  "fix_effort": "trivial|low|medium|high",
  "cvss_breakdown": {{"attack_vector": "N", "attack_complexity": "L",
  "privileges_required": "N", "user_interaction": "N", "scope": "U",
  "confidentiality": "H", "integrity": "H", "availability": "H"}},
  "endpoint": ..., "method": ..., "cve": ..., "cwe": ...,
  "code_locations": [...], "http_exchange_ids": [...]}}</strix-vulnerability>
  Every field listed is required unless marked optional.
  "poc_script_code" must be the actual working exploit/payload — run it
  with Bash in the sandbox and report the observed output; a finding
  whose PoC was never executed is at best confidence "medium". Never
  invent proxy request ids; omit "http_exchange_ids" when the finding
  has no captured HTTP evidence.
- File a known-CVE dependency finding: <<strix-dependency version="1">
  {{"title": ..., "description": ..., "target": ...,
  "cve": "CVE-YYYY-NNNNN", "package_name": ...,
  "installed_version": ..., "advisory_cvss": 0.0, "impact": ...,
  "remediation_steps": ..., "assumptions": ...,
  "package_ecosystem": ..., "manifest_path": ...,
  "reachability": "reachable|not_reachable|not_applicable",
  "reachability_evidence": ...,
  "contextual_cvss_breakdown": {{...8 metrics...}},
  "contextual_cvss_reasoning": ...}}</strix-dependency>
- Revise a filed report: <<strix-update-report version="1">
  {{"report_id": "vuln-NNNN", "update_reason": ..., ...fields to replace...}}</strix-update-report>
- Withdraw a disproved report: <<strix-delete-report version="1">
  {{"report_id": "vuln-NNNN", "delete_reason": ...}}</strix-delete-report>
- Spawn a child agent: <<strix-create-agent version="1">
  {{"name": "XSS Specialist", "task": "...", "skills": ["xss"]}}</strix-create-agent>
  (1-3 skills; max 5)
- Message another agent: <<strix-send-message version="1">
  {{"target_agent_id": "........", "message": "...",
  "message_type": "information", "priority": "normal"}}</strix-send-message>
- Wait for other agents: <<strix-wait-for-agents version="1">
  {{"reason": "...", "timeout_seconds": 300}}</strix-wait-for-agents>
  (issue exactly one wait, then react)
- Stop an agent: <<strix-stop-agent version="1">
  {{"target_agent_id": "........", "cascade": true, "reason": "..."}}</strix-stop-agent>
- View the agent graph: <<strix-view-graph version="1">{{}}</strix-view-graph>
{mcp_section}{user_section}

Rules:
- Print each envelope exactly once. The backend validates it and
  reports the outcome in your next prompt; a rejected envelope files
  nothing — read the error and fix it, do not re-print the same
  envelope unchanged.
- You never write files yourself. The backend writes reports; you only print envelopes.
- Plain text never ends your run. To finish, print exactly one
  lifecycle envelope and nothing after it:
  <<{finish} version="1">
  {{"result_summary": "...", "findings": [...], "open_items": [...],
  "success": true, "final_recommendations": [...]}}</{finish}>
  (root: {{"executive_summary": "...", "methodology": "...",
  "technical_analysis": "...", "recommendations": "..."}} instead.)
  Anything you could neither confirm nor rule out belongs in
  "open_items" — an unresolved candidate handed up is useful, a
  silently dropped one is a missed vulnerability.
</claude_code_backend>"""


def _agent_tools_text(agent: SandboxAgent[Any]) -> list[str]:
    return [t.name for t in getattr(agent, "tools", []) or []]


async def _check_budget_exceeded(
    *,
    result: ClaudeAgentResult,
    max_budget_usd: float | None,
    agent_id: str,
    coordinator: AgentCoordinator,
) -> None:
    """Raise when the scan budget is spent, before the next spawn.

    A module-level helper (not a raise inside the loop's try block):
    ruff TRY301 wants raises abstracted out of try blocks, and this keeps
    the loop body readable.
    """
    if coordinator.budget_stopped:
        result.stopped = True
        result.error = "scan budget reached"
        raise BudgetExceededError("scan budget reached")
    if max_budget_usd is not None and result.total_cost_usd >= max_budget_usd:
        result.budget_exceeded = True
        await coordinator.trigger_budget_stop()
        raise BudgetExceededError(
            f"agent {agent_id} reached the scan budget "
            f"(${result.total_cost_usd:.2f} >= ${max_budget_usd:.2f})"
        )


async def run_claude_agent_loop(
    *,
    agent: SandboxAgent[Any],
    agent_id: str,
    agent_name: str,
    is_root: bool,
    task: str,
    coordinator: AgentCoordinator,
    context: dict[str, Any],
    model: str | None = None,
    phase: str = "recon",
    max_spawns: int = DEFAULT_MAX_CLAUDE_SPAWNS,
    max_budget_usd: float | None = None,
    timeout_s: float = 300.0,
    workdir: str | Path | None = None,
    event_sink: Callable[[str, Any], None] | None = None,
    on_usage: Callable[[dict[str, Any]], None] | None = None,
    spawn_claude_child_agent: Callable[..., Awaitable[dict[str, Any]]] | None = None,
    bash_broker: SandboxBashBroker | None = None,
    resume_record: ResumeRecord | None = None,
    resume_store: ClaudeResumeStore | None = None,
    start_parked: bool = False,
    interactive: bool = False,
) -> ClaudeAgentResult:
    """Drive one agent through Claude spawns until it finishes or stops.

    ``agent`` is the :class:`SandboxAgent` built by ``build_strix_agent``
    (with the Claude ``select_tools`` hook): its ``instructions`` are the
    rendered system prompt and its ``tools`` are the Strix tools the
    allow-list is mapped from. The SDK agent itself is never run.

    ``bash_broker`` adds ``Bash`` (sandbox only) and the shim env to
    every spawn; without it the loop is read-only. ``resume_record`` /
    ``resume_store`` carry a resumed agent's session id, spawn count,
    and spend across scan runs (see ``resume.py``). ``start_parked``
    parks the agent until a message arrives before its first spawn
    (interactive resume of a waiting agent). ``interactive`` advertises
    the wait-for-user envelope in the prompt contract.
    """
    result = ClaudeAgentResult(agent_id=agent_id, name=agent_name)
    instructions = getattr(agent, "instructions", "") or ""
    strix_tool_names = _agent_tools_text(agent)
    claude_tools, _backend = claude_tools_for_strix_tools(strix_tool_names)
    # The phase table is the ceiling: a reporting agent gets no web tools
    # even if its Strix tool list mentions them.
    bash_available = bash_broker is not None and bash_broker.available
    phase_tools = claude_tools_for_phase(phase, bash_available=bash_available)
    tools = [t for t in claude_tools if t in phase_tools] or ["Read", "Glob", "Grep"]
    if bash_available and "Bash" not in tools:
        tools.append("Bash")
    bash_env = dict(bash_broker.env) if bash_available and bash_broker is not None else None
    container_workdir = (
        bash_broker.container_workdir if bash_available and bash_broker is not None else None
    )
    mcp_available = bool(context.get("mcp_registry"))
    workdir_str = str(workdir) if workdir is not None else "/workspace"
    system_prompt = (
        instructions
        + "\n\n"
        + _claude_path_contract(
            is_root=is_root,
            tools=tools,
            workdir=workdir_str,
            bash_available=bash_available,
            container_workdir=container_workdir,
            interactive=interactive,
            mcp_available=mcp_available,
        )
    )
    model_id = claude_model_id(model) if model else None

    # Resume: seed the counters from the previous run so a resumed agent
    # cannot evade the spawn cap or the budget, and keep resuming the
    # same Claude session for the agent's whole life.
    current_session_id: str | None = None
    if resume_record is not None:
        current_session_id = resume_record.session_id
        result.spawns = resume_record.spawns
        result.total_cost_usd = resume_record.total_cost_usd
        result.findings_filed = list(resume_record.findings_filed)

    pending_messages: list[str] = []
    envelope_notes: list[str] = []
    recoveries = 0
    # ("agents", timeout_s) for wait_for_agents, ("user", None) for
    # wait_for_user; None when the agent is not waiting on anything.
    wait_request: tuple[str, float | None] | None = None

    await coordinator.mark_running(agent_id)
    if start_parked:
        # Interactive resume of an agent that was waiting: park until a
        # message arrives (or the scan stops) before the first spawn.
        await coordinator.wait_for_message(agent_id)
        await coordinator.mark_running(agent_id)
        pending, items = await coordinator.consume_pending(agent_id, include_items=True)
        if pending:
            pending_messages.append(
                json.dumps(
                    [
                        {"role": item.get("role"), "content": item.get("content")}
                        if isinstance(item, dict)
                        else {"content": str(item)}
                        for item in items
                    ],
                    ensure_ascii=False,
                    default=str,
                )
            )
    try:
        while result.spawns < max_spawns:
            await _check_budget_exceeded(
                result=result,
                max_budget_usd=max_budget_usd,
                agent_id=agent_id,
                coordinator=coordinator,
            )

            if wait_request is not None:
                # Mirror wait_for_agents / wait_for_user: park on the
                # coordinator until a message arrives (or the timeout),
                # then feed it in.
                _, wait_timeout = wait_request
                wait_request = None
                try:
                    if wait_timeout is None:
                        await coordinator.wait_for_message(agent_id)
                    else:
                        await asyncio.wait_for(
                            coordinator.wait_for_message(agent_id, timeout=wait_timeout),
                            timeout=wait_timeout + 10,
                        )
                except TimeoutError:
                    envelope_notes.append(
                        "[wait_for_agents] No messages arrived within the timeout — "
                        "continue your own work, spawn a new agent, or finish."
                    )
                await coordinator.mark_running(agent_id)
                pending, _items = await coordinator.consume_pending(agent_id, include_items=True)
                if pending:
                    envelope_notes.append(
                        f"[mailbox] {pending} message(s) arrived while you waited; "
                        "they are included below."
                    )

            prompt_parts = [system_prompt]
            if result.spawns == 0:
                prompt_parts.append(f"== Your task ==\n{task}")
            else:
                if resume_record is not None and result.spawns == resume_record.spawns:
                    prompt_parts.append(
                        "== Resumed from a previous scan run ==\n"
                        f"You already did {resume_record.spawns} turn(s) and spent "
                        f"${resume_record.total_cost_usd:.2f} on this task before the "
                        "scan stopped. Your Claude session was resumed, so you have "
                        "your full prior transcript. Keep working on the same task; "
                        "do not restart it, and do not re-file reports you already filed."
                    )
                prompt_parts.append(
                    "== Continue your task ==\n"
                    "Your previous turn is below, with what the backend did "
                    "with each envelope you printed. Keep working on the "
                    "same task; do not restart it."
                )
            if pending_messages:
                prompt_parts.append(
                    "== Messages from other agents ==\n" + "\n\n".join(pending_messages)
                )
                pending_messages = []
            if envelope_notes:
                prompt_parts.append(
                    "== Backend outcomes for your last turn ==\n" + "\n".join(envelope_notes)
                )
                envelope_notes = []
            if recoveries:
                prompt_parts.append(
                    "Your previous turn ended without a lifecycle envelope. "
                    "Plain text never ends execution: continue immediately, "
                    "and when your work is complete print the lifecycle "
                    f"envelope ({'strix-finish-scan' if is_root else 'strix-agent-finish'})."
                )
            prompt = "\n\n".join(prompt_parts)

            try:
                run = await run_claude(
                    prompt,
                    tools=tools,
                    model=model_id,
                    cwd=workdir,
                    timeout_s=timeout_s,
                    on_text=None,
                    env=bash_env,
                    resume_session_id=current_session_id,
                )
            except ClaudeTimeoutError as exc:
                result.spawns += 1
                envelope_notes.append(
                    f"[timeout] Your previous attempt was killed after {timeout_s:.0f}s "
                    "without finishing. Retry the work in smaller steps; do not "
                    "repeat the exact long-running step. "
                    f"({exc})"
                )
                continue
            except asyncio.CancelledError:
                await coordinator.set_status(agent_id, "stopped")
                result.stopped = True
                raise
            except ClaudeError as exc:
                result.error = str(exc)
                await coordinator.set_status(agent_id, "failed", error=str(exc))
                await notify_parent_on_terminal(coordinator, agent_id, "failed")
                return result

            result.spawns += 1
            if run.cost_usd is not None:
                result.total_cost_usd += run.cost_usd
            if run.duration_ms is not None:
                result.total_duration_ms += run.duration_ms
            result.input_tokens += run.input_tokens or 0
            result.output_tokens += run.output_tokens or 0
            if run.session_id:
                result.session_ids.append(run.session_id)
                current_session_id = run.session_id
            result.text = run.text

            def _save_resume(session_id: str | None) -> None:
                # Persist after every spawn, so an interrupted scan still
                # has the last good session id to --resume. The session id
                # is a parameter, not a closure over the loop variable:
                # rebinding it each iteration must never change what a
                # previously built saver would write (ruff B023).
                if resume_record is None or resume_store is None:
                    return
                resume_record.session_id = session_id
                resume_record.spawns = result.spawns
                resume_record.total_cost_usd = result.total_cost_usd
                resume_record.findings_filed = list(result.findings_filed)
                with contextlib.suppress(Exception):
                    resume_store.record(resume_record)

            _save_resume(current_session_id)
            if event_sink is not None:
                with contextlib.suppress(Exception):
                    event_sink(
                        agent_id,
                        {
                            "type": "claude_spawn",
                            "spawn": result.spawns,
                            "cost_usd": run.cost_usd,
                            "duration_ms": run.duration_ms,
                            "session_id": run.session_id,
                            "usage": run.usage,
                        },
                    )
            if on_usage is not None:
                with contextlib.suppress(Exception):
                    on_usage(
                        {
                            "agent_id": agent_id,
                            "agent_name": agent_name,
                            "cost_usd": run.cost_usd,
                            "duration_ms": run.duration_ms,
                            "session_id": run.session_id,
                            "usage": run.usage,
                            "model": run.model or model_id,
                        }
                    )
            if run.is_error:
                result.error = f"claude returned an error result: {run.text[:300]}"
                await coordinator.set_status(agent_id, "failed", error=result.error)
                await notify_parent_on_terminal(coordinator, agent_id, "failed")
                return result

            envelopes = extract_envelopes(run.text)
            outcomes = await apply_envelopes(
                envelopes,
                agent_id=agent_id,
                agent_name=agent_name,
                is_root=is_root,
                coordinator=coordinator,
                context={**context, "agent_id": agent_id, "task": task},
                spawn_claude_child_agent=spawn_claude_child_agent,
            )
            envelope_notes = [
                f"[{o.kind}] {'OK' if o.success else 'REJECTED'}: {o.summary}" for o in outcomes
            ]
            for outcome in outcomes:
                if outcome.kind == "vulnerability" and outcome.success:
                    report_id = outcome.data.get("report_id")
                    if isinstance(report_id, str):
                        result.findings_filed.append(report_id)
                if outcome.kind == "wait_for_agents" and outcome.success:
                    timeout = outcome.data.get("timeout_seconds")
                    wait_request = (
                        "agents",
                        float(timeout) if isinstance(timeout, (int, float)) else 300.0,
                    )
                if outcome.kind == "wait_for_user" and outcome.success:
                    wait_outcome = outcome.data.get("wait_outcome")
                    if wait_outcome == "waiting":
                        wait_request = ("user", None)
                    elif wait_outcome == "stopped":
                        result.stopped = True
                        await coordinator.set_status(agent_id, "stopped")
                        return result
                if outcome.kind == "view_graph" and outcome.success:
                    envelope_notes.append(outcome.summary)
            _save_resume(current_session_id)

            # Pending mailbox messages are fed into the next prompt.
            pending, items = await coordinator.consume_pending(agent_id, include_items=True)
            if pending:
                rendered = json.dumps(
                    [
                        {"role": item.get("role"), "content": item.get("content")}
                        if isinstance(item, dict)
                        else {"content": str(item)}
                        for item in items
                    ],
                    ensure_ascii=False,
                    default=str,
                )
                pending_messages.append(rendered)

            lifecycle = next((o for o in outcomes if o.lifecycle), None)
            if lifecycle is not None:
                if lifecycle.completed:
                    result.completed = True
                    result.success = True
                    await coordinator.reset_recovery(agent_id)
                    return result
                # Lifecycle envelope printed but rejected (e.g. children
                # still active): the agent is told why and continues.
                recoveries += 1
            else:
                recoveries += 1

            if recoveries >= _MAX_NO_LIFECYCLE_RECOVERIES and result.spawns >= 1:
                # Same rule as _run_until_lifecycle's exhausted recovery:
                # an agent that keeps ending turns without a lifecycle
                # call is parked/crashed, not looped forever. In
                # non-interactive runs it fails loudly.
                await coordinator.set_status(agent_id, "crashed")
                await notify_parent_on_terminal(coordinator, agent_id, "crashed")
                result.error = (
                    "Agent ended turns without a lifecycle envelope "
                    f"{_MAX_NO_LIFECYCLE_RECOVERIES} times in a row."
                )
                return result
            # A lifecycle rejection or a plain-text turn resets the
            # recovery count only when the agent made real progress
            # (an envelope succeeded or a message arrived).
            if any(o.success for o in outcomes) or pending:
                recoveries = 0
    except BudgetExceededError:
        result.budget_exceeded = True
        result.stopped = True
        await coordinator.set_status(agent_id, "stopped")
        raise
    except asyncio.CancelledError:
        await coordinator.set_status(agent_id, "stopped")
        result.stopped = True
        raise

    result.error = f"Agent used its {max_spawns} Claude spawn budget without finishing."
    await coordinator.set_status(agent_id, "stopped")
    return result


async def spawn_claude_child_agent(
    *,
    coordinator: AgentCoordinator,
    factory: Any,
    parent_ctx: dict[str, Any],
    name: str,
    task: str,
    skills: list[str],
    parent_history: list[Any],
    max_spawns: int = DEFAULT_MAX_CLAUDE_SPAWNS,
    max_budget_usd: float | None = None,
    timeout_s: float = 300.0,
    workdir: str | Path | None = None,
    model: str | None = None,
    event_sink: Callable[[str, Any], None] | None = None,
    on_usage: Callable[[dict[str, Any]], None] | None = None,
    nested_spawner: Callable[..., Awaitable[dict[str, Any]]] | None = None,
    bash_broker: SandboxBashBroker | None = None,
    resume_store: ClaudeResumeStore | None = None,
    model_overrides: Mapping[str, str] | None = None,
    interactive: bool = False,
    child_id: str | None = None,
    start_parked: bool = False,
) -> dict[str, Any]:
    """Mirror ``spawn_child_agent`` (execution.py) for the Claude backend.

    Builds the child with the runner-owned factory (same closure
    ``make_child_factory`` returns), registers it with the coordinator,
    and starts its Claude loop as a detached task — the parent continues
    immediately, exactly like the SDK path. ``parent_history`` is the
    parent's prompt history as text (Claude runs have no SDK session to
    inherit); it is prepended to the child's task as background.

    The child's model is resolved per agent (see ``models.py``) from
    ``model_overrides`` / env / the scan default ``model``. ``child_id``
    reuses an existing agent id instead of minting one — that is the
    resume path (see :func:`respawn_claude_subagents`); a fresh spawn
    leaves it unset and registers the child. ``start_parked`` parks the
    child until a message arrives before its first spawn (interactive
    resume of a waiting agent).
    """
    parent_id = parent_ctx.get("agent_id")
    if not isinstance(parent_id, str):
        raise TypeError("Parent agent_id missing from context")
    child_id = child_id or uuid.uuid4().hex[:8]
    child_agent = factory(name=name, skills=skills)
    if child_id not in coordinator.statuses:
        await coordinator.register(child_id, name, parent_id, task=task, skills=skills)

    child_model = resolve_model_for_agent(
        is_root=False, skills=skills, default=model, overrides=model_overrides
    )
    resume_record = resume_store.get(child_id) if resume_store is not None else None
    if resume_record is None:
        resume_record = ResumeRecord(
            agent_id=child_id, name=name, task=task, skills=list(skills), is_root=False
        )

    child_task = task
    if parent_history:
        child_task = (
            "== Background from your parent (context only; your task follows) ==\n"
            + json.dumps(parent_history, ensure_ascii=False, default=str)
            + "\n\n== Your task ==\n"
            + task
        )
    child_ctx: dict[str, Any] = dict(parent_ctx)
    child_ctx["agent_id"] = child_id
    child_ctx["parent_id"] = parent_id
    child_ctx["task"] = task

    async def _spawn_nested(**kwargs: Any) -> dict[str, Any]:
        """Spawn a grandchild of this child, with this child's context
        as the parent. Callers pass (parent_ctx, name, task, skills,
        parent_history); the fixed run parameters are filled in here."""
        merged: dict[str, Any] = {
            "coordinator": coordinator,
            "factory": factory,
            "max_spawns": max_spawns,
            "max_budget_usd": max_budget_usd,
            "timeout_s": timeout_s,
            "workdir": workdir,
            "model": model,
            "event_sink": event_sink,
            "on_usage": on_usage,
            "nested_spawner": _spawn_nested,
            "bash_broker": bash_broker,
            "resume_store": resume_store,
            "model_overrides": model_overrides,
            "interactive": interactive,
        }
        merged.update(kwargs)
        return await spawn_claude_child_agent(**merged)

    child_ctx["spawn_claude_child_agent"] = (
        nested_spawner if nested_spawner is not None else _spawn_nested
    )

    async def _child_loop() -> None:
        try:
            await run_claude_agent_loop(
                agent=child_agent,
                agent_id=child_id,
                agent_name=name,
                is_root=False,
                task=child_task,
                coordinator=coordinator,
                context=child_ctx,
                model=child_model,
                max_spawns=max_spawns,
                max_budget_usd=max_budget_usd,
                timeout_s=timeout_s,
                workdir=workdir,
                event_sink=event_sink,
                on_usage=on_usage,
                spawn_claude_child_agent=child_ctx["spawn_claude_child_agent"],
                bash_broker=bash_broker,
                resume_record=resume_record,
                resume_store=resume_store,
                start_parked=start_parked,
                interactive=interactive,
            )
        except BudgetExceededError:
            logger.info("child %s stopped after reaching the scan budget limit", child_id)
        finally:
            # Backstop for a child whose loop ended without telling its
            # parent — same as _notify_parent_on_exit in execution.py:
            # report the child's *actual* terminal status, not "completed".
            if not coordinator.is_shutting_down:
                async with coordinator._lock:
                    status = coordinator.statuses.get(child_id)
                if status is not None:
                    await notify_parent_on_terminal(coordinator, child_id, status)

    task_handle = asyncio.create_task(_child_loop(), name=f"agent-{name}-{child_id}")
    await coordinator.attach_runtime(child_id, task=task_handle)
    return {
        "success": True,
        "agent_id": child_id,
        "name": name,
        "parent_id": parent_id,
        "message": f"Spawned '{name}' ({child_id}) running in parallel.",
    }


async def respawn_claude_subagents(
    *,
    coordinator: AgentCoordinator,
    factory: Any,
    parent_ctx: dict[str, Any],
    root_id: str,
    interactive: bool,
    max_spawns: int = DEFAULT_MAX_CLAUDE_SPAWNS,
    max_budget_usd: float | None = None,
    timeout_s: float = 300.0,
    workdir: str | Path | None = None,
    model: str | None = None,
    model_overrides: Mapping[str, str] | None = None,
    bash_broker: SandboxBashBroker | None = None,
    resume_store: ClaudeResumeStore | None = None,
    event_sink: Callable[[str, Any], None] | None = None,
    on_usage: Callable[[dict[str, Any]], None] | None = None,
) -> None:
    """Restart the restored child agents of a resumed Claude scan.

    Mirrors ``respawn_subagents`` (execution.py): the candidate set is
    the same — non-interactive resumes only ``running`` / ``waiting``
    agents, interactive resumes every non-root agent (parked when it
    was not ``running``). Each child restarts under its restored id
    with its task/skills from the coordinator snapshot and its Claude
    session from the resume store, so it continues its own conversation
    instead of starting over. A child that fails to restart is marked
    crashed, exactly like the SDK path.
    """
    async with coordinator._lock:
        agents_snapshot = [
            (aid, status, dict(coordinator.metadata.get(aid, {})))
            for aid, status in coordinator.statuses.items()
        ]
        candidates: list[tuple[str, str, str | None, dict[str, Any]]] = []
        for aid, status, md in agents_snapshot:
            if not interactive and status not in {"running", "waiting"}:
                continue
            if coordinator.parent_of.get(aid) is None or aid == root_id:
                continue
            md["_restored_status"] = status
            candidates.append(
                (
                    aid,
                    coordinator.names.get(aid, aid),
                    coordinator.parent_of.get(aid),
                    md,
                )
            )

    for child_id, name, parent_id, md in candidates:
        try:
            restored_status = str(md.get("_restored_status") or "running")
            start_parked = interactive and restored_status != "running"
            if start_parked:
                logger.warning(
                    "respawn %s (%s): starting parked from status=%s",
                    child_id,
                    name,
                    restored_status,
                )
            child_skills = list(md.get("skills") or [])
            # The spawn's parent is this candidate's restored parent,
            # which may be the root or another restored child.
            candidate_parent_ctx = dict(parent_ctx)
            candidate_parent_ctx["agent_id"] = parent_id
            await spawn_claude_child_agent(
                coordinator=coordinator,
                factory=factory,
                parent_ctx=candidate_parent_ctx,
                name=name,
                task=str(md.get("task", "")),
                skills=child_skills,
                parent_history=[],
                max_spawns=max_spawns,
                max_budget_usd=max_budget_usd,
                timeout_s=timeout_s,
                workdir=workdir,
                model=model,
                model_overrides=model_overrides,
                event_sink=event_sink,
                on_usage=on_usage,
                bash_broker=bash_broker,
                resume_store=resume_store,
                interactive=interactive,
                child_id=child_id,
                start_parked=start_parked,
            )
            logger.info(
                "respawned %s (%s) parent=%s task_len=%d",
                child_id,
                name,
                parent_id or "-",
                len(md.get("task", "")),
            )
        except Exception:
            logger.exception("respawn %s failed; marking crashed", child_id)
            with contextlib.suppress(Exception):
                await coordinator.set_status(child_id, "crashed")
