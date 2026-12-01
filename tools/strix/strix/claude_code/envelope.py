"""Envelope protocol — the agent prints, the Python backend writes.

A Claude run has no Strix tools: it cannot file a report, spawn a child,
message a peer, or finish the scan by calling anything. Instead it prints
a JSON payload inside a marker, and the Python coordinator parses,
validates, and executes it. Every envelope kind maps to exactly one
existing backend operation, so no validation, deduplication, or
persistence logic is re-implemented here:

- ``strix-vulnerability`` -> ``_do_create`` (reporting/tool.py: required
  fields, counterevidence/confidence rules, CVSS calculation, dedupe)
- ``strix-dependency`` -> ``_do_create_dependency`` (same file)
- ``strix-update-report`` -> ``_do_update``; ``strix-delete-report`` ->
  ``_do_delete``
- ``strix-finish-scan`` -> ``_do_finish`` (finish/tool.py)
- ``strix-agent-finish`` / ``strix-create-agent`` / ``strix-send-message``
  / ``strix-wait-for-agents`` / ``strix-stop-agent`` / ``strix-view-graph``
  -> the same coordinator calls the SDK tools make (agents_graph/tools.py)
- ``strix-list-mcps`` / ``strix-search-mcp-tools`` /
  ``strix-get-mcp-tool-schema`` / ``strix-describe-mcp`` /
  ``strix-call-mcp`` -> the run's MCP tools themselves
  (``strix.tools.mcp.agent_tools``), invoked through the very same
  ``FunctionTool`` objects the SDK agents call — same registry, same
  catalogs, same approval guard on ``call_mcp``, same timeouts. The
  envelope is only the transport; the MCP behavior is unchanged.
- ``strix-wait-for-user`` -> the ``wait_for_user`` tool, invoked the
  same way. It parks the agent (``wait_kind="user"``) until the user
  replies through the coordinator, exactly like the SDK path.

Rules, enforced here and not left to the model:

- Exactly one envelope per marker block, ``version="1"`` only, JSON
  payload only. Anything else is rejected and the agent is told why in
  its next prompt — a malformed envelope never writes a file.
- Only the first lifecycle envelope (``strix-agent-finish`` /
  ``strix-finish-scan``) in a run is acted on; a second one is rejected.
  ``finish_scan`` additionally refuses while child agents are active,
  exactly like the ``finish_scan`` tool.
- A finding is only filed through the backend validators. An envelope
  that fails validation returns the validator's errors to the agent; the
  report is not written, partially or otherwise.
- ``http_exchange_ids`` are verified against the Caido project through
  the same ``_verify_http_exchange_ids`` the reporting tool uses. The
  verification needs a run context, so a minimal shim carrying the
  runner's ``caido_client`` is built here — no new verification logic.
- A marker that is not a known envelope kind is not an envelope at all
  — it is plain text and is ignored (the agent is never told about it,
  because there is no envelope to reject). Only a *known* marker with a
  bad version or a non-JSON body is rejected with a reason.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

from strix.core.execution import notify_parent_on_terminal
from strix.report.state import get_global_report_state
from strix.skills import validate_requested_skills


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from strix.core.agents import AgentCoordinator

logger = logging.getLogger(__name__)

ENVELOPE_VERSION = "1"

# kind -> marker name. The marker is the only thing the agent must print
# exactly; the payload is JSON, so no other text in the envelope matters.
ENVELOPE_KINDS: dict[str, str] = {
    "vulnerability": "strix-vulnerability",
    "dependency": "strix-dependency",
    "update_report": "strix-update-report",
    "delete_report": "strix-delete-report",
    "agent_finish": "strix-agent-finish",
    "finish_scan": "strix-finish-scan",
    "create_agent": "strix-create-agent",
    "send_message": "strix-send-message",
    "wait_for_agents": "strix-wait-for-agents",
    "stop_agent": "strix-stop-agent",
    "view_graph": "strix-view-graph",
    "list_mcps": "strix-list-mcps",
    "search_mcp_tools": "strix-search-mcp-tools",
    "get_mcp_tool_schema": "strix-get-mcp-tool-schema",
    "describe_mcp": "strix-describe-mcp",
    "call_mcp": "strix-call-mcp",
    "wait_for_user": "strix-wait-for-user",
}

# Envelope text is capped before it goes back into the next prompt: an
# MCP result can be large, and the agent only needs the head of it.
# The full result is in the run log via the event sink, not here.
_MAX_ENVELOPE_RESULT_CHARS = 4000

# The marker pattern is built from the known envelope kinds only, so an
# agent inventing a marker (``strix-nope``) never matches at all — it is
# plain text, not an envelope. The opener closes with a single ``>`` and
# the closer is a plain ``</marker>`` (``<<strix-vulnerability
# version="1">...</strix-vulnerability>``), exactly as the prompt contract
# in loop.py and the tests write it. Note the closer has ONE ``<``: an
# earlier version of this pattern wrote ``<</`` here, which matched
# nothing at all and made extract_envelopes() return [] for every input.
_KNOWN_MARKERS = "|".join(re.escape(marker) for marker in ENVELOPE_KINDS.values())
_MARKER_RE = re.compile(
    rf'<<(?P<marker>{_KNOWN_MARKERS})(?:\s+version="(?P<version>[^"]+)")?\s*>'
    r"(?P<body>.*?)"
    r"</(?P=marker)>",
    re.DOTALL,
)


@dataclass
class Envelope:
    """One parsed envelope block from an agent's text output."""

    kind: str
    payload: dict[str, Any]
    raw: str
    valid: bool = True
    error: str | None = None


@dataclass
class EnvelopeOutcome:
    """What applying one envelope did, in the agent's own terms."""

    kind: str
    success: bool
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    # Lifecycle envelopes settle the agent; the loop stops on these.
    lifecycle: bool = False
    completed: bool = False


def extract_envelopes(text: str) -> list[Envelope]:
    """Parse every envelope block in ``text``.

    A block with a missing/unknown version, a non-JSON body, or a
    non-object payload is returned as an invalid envelope (``valid`` is
    False, ``error`` explains why) so the caller can report it back to
    the agent instead of silently dropping it. Text outside envelopes is
    ignored here — it is the agent's working notes, not an instruction.
    """
    found: list[Envelope] = []
    kind_by_marker = {marker: kind for kind, marker in ENVELOPE_KINDS.items()}
    for match in _MARKER_RE.finditer(text or ""):
        marker = match.group("marker")
        # The regex only matches known markers, so this always resolves.
        kind = kind_by_marker[marker]
        raw = match.group(0)
        if (match.group("version") or "") != ENVELOPE_VERSION:
            found.append(
                Envelope(
                    kind=kind,
                    payload={},
                    raw=raw,
                    valid=False,
                    error=f'{marker} must carry version="{ENVELOPE_VERSION}"',
                )
            )
            continue
        try:
            payload = json.loads(match.group("body"))
        except json.JSONDecodeError as exc:
            found.append(
                Envelope(
                    kind=kind,
                    payload={},
                    raw=raw,
                    valid=False,
                    error=f"{marker} body is not valid JSON: {exc}",
                )
            )
            continue
        if not isinstance(payload, dict):
            found.append(
                Envelope(
                    kind=kind,
                    payload={},
                    raw=raw,
                    valid=False,
                    error=f"{marker} payload must be a JSON object",
                )
            )
            continue
        found.append(Envelope(kind=kind, payload=payload, raw=raw))
    return found


def _proxy_ctx(context: dict[str, Any]) -> Any:
    """Minimal run context for Caido verification: the reporting tool's
    ``_verify_http_exchange_ids`` only reads ``ctx.context["caido_client"]``.

    Typed as ``Any``: this is a duck-typed stand-in for the
    ``RunContextWrapper`` the reporting tool expects, and mypy rejects the
    namespace where the wrapper is required.
    """
    return SimpleNamespace(context={"caido_client": context.get("caido_client")})


def _filed_reports_by(agent_id: str) -> list[dict[str, Any]]:
    """Vulnerability reports the agent actually filed, from report state
    (authoritative; never trust the agent's own description of them)."""
    state = get_global_report_state()
    if state is None:
        return []
    filed: list[dict[str, Any]] = []
    seen: set[str] = set()
    for report in state.get_existing_vulnerabilities():
        if report.get("agent_id") != agent_id:
            continue
        report_id = str(report.get("id") or "")
        if not report_id or report_id in seen:
            continue
        seen.add(report_id)
        filed.append(report)
    return filed


def _render_completion_report(
    *,
    agent_name: str,
    agent_id: str,
    task: str,
    success: bool,
    result_summary: str,
    findings: list[str],
    recommendations: list[str],
    open_items: list[str],
    filed_reports: list[dict[str, Any]] | None = None,
) -> str:
    """Plain structured completion report for the parent's inbox (same
    shape as agents_graph/tools.py renders for the SDK ``agent_finish``)."""
    lines = [
        f"== Completion report from {agent_name} ({agent_id}) ==",
        f"Status: {'SUCCESS' if success else 'FAILED'}",
    ]
    if task:
        lines.append(f"Task: {task}")
    lines.append("")
    lines.append("Summary:")
    lines.append(result_summary or "(none)")
    if findings:
        lines.append("")
        lines.append("Findings:")
        lines.extend(f"- {f}" for f in findings)
    lines.append("")
    lines.append("Vulnerability reports filed by this agent (authoritative; use these ids):")
    if filed_reports:
        for report in filed_reports:
            line = f"- {report.get('id')}"
            if report.get("severity"):
                line += f" [{str(report['severity']).upper()}]"
            if report.get("title"):
                line += f" {report['title']}"
            lines.append(line)
    else:
        lines.append("- (none)")
    lines.append("")
    lines.append("Open items (unresolved, need follow-up):")
    if open_items:
        lines.extend(f"- {o}" for o in open_items)
    else:
        lines.append("- (none)")
    if recommendations:
        lines.append("")
        lines.append("Recommendations:")
        lines.extend(f"- {r}" for r in recommendations)
    return "\n".join(lines)


async def _apply_vulnerability(
    payload: dict[str, Any], *, agent_id: str, agent_name: str, context: dict[str, Any]
) -> EnvelopeOutcome:
    # Lazy: the reporting tool pulls in the SDK tool stack and the
    # proxy chain (caido client); imported only when the envelope runs.
    from strix.tools.reporting.tool import (  # noqa: PLC0415
        _do_create,
        _verify_http_exchange_ids,
    )

    http_exchange_ids, http_errors, http_warning = await _verify_http_exchange_ids(
        _proxy_ctx(context), payload.get("http_exchange_ids")
    )
    if http_errors:
        return EnvelopeOutcome(
            kind="vulnerability",
            success=False,
            summary=f"vulnerability report rejected: {'; '.join(http_errors)}",
            data={"errors": http_errors},
        )
    result = await _do_create(
        title=str(payload.get("title") or ""),
        description=str(payload.get("description") or ""),
        impact=str(payload.get("impact") or ""),
        target=str(payload.get("target") or ""),
        technical_analysis=str(payload.get("technical_analysis") or ""),
        poc_description=str(payload.get("poc_description") or ""),
        poc_script_code=str(payload.get("poc_script_code") or ""),
        remediation_steps=str(payload.get("remediation_steps") or ""),
        evidence=str(payload.get("evidence") or ""),
        assumptions=str(payload.get("assumptions") or ""),
        counterevidence=str(payload.get("counterevidence") or ""),
        confidence=str(payload.get("confidence") or ""),
        confidence_rationale=payload.get("confidence_rationale"),
        severity_change_conditions=str(payload.get("severity_change_conditions") or ""),
        fix_effort=str(payload.get("fix_effort") or ""),
        cvss_breakdown=payload.get("cvss_breakdown") or {},
        endpoint=payload.get("endpoint"),
        method=payload.get("method"),
        cve=payload.get("cve"),
        cwe=payload.get("cwe"),
        code_locations=payload.get("code_locations"),
        http_exchange_ids=http_exchange_ids,
        fix_verification=payload.get("fix_verification"),
        fix_pr_body=payload.get("fix_pr_body"),
        agent_id=agent_id,
        agent_name=agent_name,
    )
    if not result.get("success"):
        errors = result.get("errors") or [result.get("error", "validation failed")]
        return EnvelopeOutcome(
            kind="vulnerability",
            success=False,
            summary=f"vulnerability report rejected: {'; '.join(str(e) for e in errors)}",
            data={"errors": [str(e) for e in errors]},
        )
    summary = (
        f"vulnerability report filed: {result.get('report_id')} "
        f"[{result.get('severity')}] {payload.get('title')}"
    )
    if http_warning:
        summary += f" (warning: {http_warning})"
    return EnvelopeOutcome(
        kind="vulnerability",
        success=True,
        summary=summary,
        data={"report_id": result.get("report_id"), "severity": result.get("severity")},
    )


async def _apply_dependency(
    payload: dict[str, Any], *, agent_id: str, agent_name: str
) -> EnvelopeOutcome:
    # Lazy: the reporting tool pulls in the SDK tool stack and the
    # proxy chain (caido client); imported only when the envelope runs.
    from strix.tools.reporting.tool import _do_create_dependency  # noqa: PLC0415

    result = await _do_create_dependency(
        title=str(payload.get("title") or ""),
        description=str(payload.get("description") or ""),
        target=str(payload.get("target") or ""),
        cve=str(payload.get("cve") or ""),
        package_name=str(payload.get("package_name") or ""),
        installed_version=str(payload.get("installed_version") or ""),
        impact=str(payload.get("impact") or ""),
        remediation_steps=str(payload.get("remediation_steps") or ""),
        assumptions=str(payload.get("assumptions") or ""),
        package_ecosystem=payload.get("package_ecosystem"),
        fixed_version=payload.get("fixed_version"),
        cwe=payload.get("cwe"),
        advisory_cvss=payload.get("advisory_cvss"),
        technical_analysis=payload.get("technical_analysis"),
        fix_effort=str(payload.get("fix_effort") or "low"),
        introduced_by=payload.get("introduced_by"),
        dependency_path=payload.get("dependency_path"),
        manifest_path=payload.get("manifest_path"),
        reachability=payload.get("reachability"),
        reachability_evidence=payload.get("reachability_evidence"),
        code_locations=payload.get("code_locations"),
        fix_verification=payload.get("fix_verification"),
        contextual_cvss_breakdown=payload.get("contextual_cvss_breakdown"),
        contextual_cvss_reasoning=payload.get("contextual_cvss_reasoning"),
        agent_id=agent_id,
        agent_name=agent_name,
    )
    if not result.get("success"):
        errors = result.get("errors") or [result.get("error", "validation failed")]
        return EnvelopeOutcome(
            kind="dependency",
            success=False,
            summary=f"dependency report rejected: {'; '.join(str(e) for e in errors)}",
            data={"errors": [str(e) for e in errors]},
        )
    return EnvelopeOutcome(
        kind="dependency",
        success=True,
        summary=(
            f"dependency report filed: {result.get('report_id')} "
            f"[{result.get('severity')}] {payload.get('title')}"
        ),
        data={"report_id": result.get("report_id"), "severity": result.get("severity")},
    )


async def _apply_update_report(
    payload: dict[str, Any], *, agent_id: str, agent_name: str, context: dict[str, Any]
) -> EnvelopeOutcome:
    # Lazy: the reporting tool pulls in the SDK tool stack and the
    # proxy chain (caido client); imported only when the envelope runs.
    from strix.tools.reporting.tool import (  # noqa: PLC0415
        _do_update,
        _verify_http_exchange_ids,
    )

    http_exchange_ids, http_errors, http_warning = await _verify_http_exchange_ids(
        _proxy_ctx(context), payload.get("http_exchange_ids")
    )
    if http_errors:
        return EnvelopeOutcome(
            kind="update_report",
            success=False,
            summary=f"report update rejected: {'; '.join(http_errors)}",
            data={"errors": http_errors},
        )
    fields = {
        name: payload.get(name)
        for name in (
            "title",
            "description",
            "impact",
            "target",
            "technical_analysis",
            "poc_description",
            "poc_script_code",
            "remediation_steps",
            "evidence",
            "assumptions",
            "counterevidence",
            "confidence",
            "confidence_rationale",
            "severity_change_conditions",
            "fix_effort",
            "cvss_breakdown",
            "endpoint",
            "method",
            "cve",
            "cwe",
            "code_locations",
            "fix_verification",
            "fix_pr_body",
            "contextual_cvss_reasoning",
        )
    }
    fields["http_exchange_ids"] = http_exchange_ids
    result = await asyncio.to_thread(
        _do_update,
        report_id=str(payload.get("report_id") or ""),
        update_reason=str(payload.get("update_reason") or ""),
        fields=fields,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    if not result.get("success"):
        errors = result.get("errors") or [result.get("error", "update failed")]
        return EnvelopeOutcome(
            kind="update_report",
            success=False,
            summary=f"report update rejected: {'; '.join(str(e) for e in errors)}",
            data={"errors": [str(e) for e in errors]},
        )
    summary = f"report {result.get('report_id')} updated"
    if http_warning:
        summary += f" (warning: {http_warning})"
    return EnvelopeOutcome(
        kind="update_report",
        success=True,
        summary=summary,
        data={"report_id": result.get("report_id")},
    )


async def _apply_delete_report(
    payload: dict[str, Any], *, agent_id: str, agent_name: str
) -> EnvelopeOutcome:
    # Lazy: the reporting tool pulls in the SDK tool stack and the
    # proxy chain (caido client); imported only when the envelope runs.
    from strix.tools.reporting.tool import _do_delete  # noqa: PLC0415

    result = await asyncio.to_thread(
        _do_delete,
        report_id=str(payload.get("report_id") or ""),
        delete_reason=str(payload.get("delete_reason") or ""),
        agent_id=agent_id,
        agent_name=agent_name,
    )
    if not result.get("success"):
        return EnvelopeOutcome(
            kind="delete_report",
            success=False,
            summary=f"report deletion rejected: {result.get('error')}",
            data={"error": str(result.get("error"))},
        )
    return EnvelopeOutcome(
        kind="delete_report",
        success=True,
        summary=f"report {result.get('report_id')} withdrawn",
        data={"report_id": result.get("report_id")},
    )


async def _apply_agent_finish(
    payload: dict[str, Any],
    *,
    agent_id: str,
    agent_name: str,
    coordinator: AgentCoordinator,
    context: dict[str, Any],
) -> EnvelopeOutcome:
    """Mirror the SDK ``agent_finish`` tool: completion report to the
    parent, then mark this agent completed. Root agents must use
    ``finish_scan`` instead."""
    parent_id = context.get("parent_id")
    if parent_id is None:
        return EnvelopeOutcome(
            kind="agent_finish",
            success=False,
            summary="agent_finish is for subagents; the root agent must use finish_scan",
        )
    success = bool(payload.get("success", True))
    filed_reports = _filed_reports_by(agent_id)
    filed_ids = [str(r.get("id")) for r in filed_reports]
    parent_notified = False
    if payload.get("report_to_parent", True) and await coordinator.claim_parent_notice(agent_id):
        report = _render_completion_report(
            agent_name=agent_name,
            agent_id=agent_id,
            task=str(context.get("task", "")),
            success=success,
            result_summary=str(payload.get("result_summary") or ""),
            findings=[str(f) for f in payload.get("findings") or []],
            recommendations=[str(r) for r in payload.get("final_recommendations") or []],
            open_items=[str(o) for o in payload.get("open_items") or []],
            filed_reports=filed_reports,
        )
        await coordinator.send(
            parent_id,
            {
                "id": f"report_{uuid.uuid4().hex[:8]}",
                "from": agent_id,
                "content": report,
                "type": "completion",
                "priority": "high",
                "filed_report_ids": filed_ids,
            },
        )
        parent_notified = True
    await coordinator.set_status(agent_id, "completed")
    if not parent_notified:
        await notify_parent_on_terminal(coordinator, agent_id, "completed")
    return EnvelopeOutcome(
        kind="agent_finish",
        success=True,
        summary=f"agent {agent_name} ({agent_id}) completed; parent notified: {parent_notified}",
        data={"agent_id": agent_id, "filed_report_ids": filed_ids},
        lifecycle=True,
        completed=True,
    )


async def _apply_finish_scan(
    payload: dict[str, Any],
    *,
    agent_id: str,
    coordinator: AgentCoordinator,
    context: dict[str, Any],
) -> EnvelopeOutcome:
    """Mirror the SDK ``finish_scan`` tool: refuse while children are
    active, otherwise persist the executive report and complete the scan."""
    if context.get("parent_id") is not None:
        return EnvelopeOutcome(
            kind="finish_scan",
            success=False,
            summary="finish_scan is for the root agent; subagents must use agent_finish",
        )
    active = await coordinator.active_agents_except(agent_id)
    if active:
        return EnvelopeOutcome(
            kind="finish_scan",
            success=False,
            summary=(
                "cannot finish scan while child agents are still active: "
                + ", ".join(a["agent_id"] for a in active)
                + ". Wrap them up first (send_message_to_agent / wait_for_agents / stop_agent)."
            ),
            data={"active_agents": [a["agent_id"] for a in active]},
        )
    # Lazy: the finish tool pulls in the SDK tool stack and the agent
    # coordinator chain; imported only when the envelope runs.
    from strix.tools.finish.tool import _do_finish  # noqa: PLC0415

    result = await asyncio.to_thread(
        _do_finish,
        parent_id=None,
        executive_summary=str(payload.get("executive_summary") or ""),
        methodology=str(payload.get("methodology") or ""),
        technical_analysis=str(payload.get("technical_analysis") or ""),
        recommendations=str(payload.get("recommendations") or ""),
        agent_graph=await coordinator.snapshot(),
    )
    if not result.get("success") or not result.get("scan_completed"):
        errors = result.get("errors") or [result.get("error", "finish failed")]
        return EnvelopeOutcome(
            kind="finish_scan",
            success=False,
            summary=f"finish_scan rejected: {'; '.join(str(e) for e in errors)}",
            data={"errors": [str(e) for e in errors]},
        )
    await coordinator.set_status(agent_id, "completed")
    return EnvelopeOutcome(
        kind="finish_scan",
        success=True,
        summary=(
            f"scan completed with {result.get('vulnerabilities_found', 0)} vulnerability report(s)"
        ),
        data={"vulnerabilities_found": result.get("vulnerabilities_found", 0)},
        lifecycle=True,
        completed=True,
    )


async def _apply_create_agent(
    payload: dict[str, Any],
    *,
    context: dict[str, Any],
) -> EnvelopeOutcome:
    spawner = context.get("spawn_claude_child_agent")
    if not callable(spawner):
        return EnvelopeOutcome(
            kind="create_agent",
            success=False,
            summary="scan runner did not provide a child-agent spawner in context",
        )
    name = str(payload.get("name") or "").strip()
    task = str(payload.get("task") or "").strip()
    skills = [str(s) for s in payload.get("skills") or []]
    if not name or not task:
        return EnvelopeOutcome(
            kind="create_agent",
            success=False,
            summary="create_agent needs a non-empty name and task",
        )
    skill_error = validate_requested_skills(skills)
    if skill_error:
        return EnvelopeOutcome(
            kind="create_agent",
            success=False,
            summary=skill_error,
        )
    try:
        result = await spawner(
            parent_ctx=context,
            name=name,
            task=task,
            skills=skills,
            parent_history=[],
        )
    except Exception as exc:
        logger.exception("create_agent envelope: child spawn failed")
        return EnvelopeOutcome(
            kind="create_agent",
            success=False,
            summary=f"child spawn failed: {exc}",
        )
    return EnvelopeOutcome(
        kind="create_agent",
        success=True,
        summary=f"spawned '{name}' ({result.get('agent_id')}) running in parallel",
        data={"agent_id": result.get("agent_id"), "name": name},
    )


async def _apply_send_message(
    payload: dict[str, Any], *, agent_id: str, coordinator: AgentCoordinator
) -> EnvelopeOutcome:
    target = str(payload.get("target_agent_id") or "")
    message = str(payload.get("message") or "")
    if target == agent_id:
        return EnvelopeOutcome(
            kind="send_message",
            success=False,
            summary=(
                "cannot send a message to yourself; use agent_finish / finish_scan to terminate"
            ),
        )
    if not target or not message:
        return EnvelopeOutcome(
            kind="send_message",
            success=False,
            summary="send_message needs target_agent_id and message",
        )
    msg_id = f"msg_{uuid.uuid4().hex[:8]}"
    delivered = await coordinator.send(
        target,
        {
            "id": msg_id,
            "from": agent_id,
            "content": message,
            "type": payload.get("message_type", "information"),
            "priority": payload.get("priority", "normal"),
        },
    )
    if not delivered:
        _, status = await coordinator.reachability(target)
        return EnvelopeOutcome(
            kind="send_message",
            success=False,
            summary=(
                f"target agent '{target}' is '{status}' and cannot be woken; "
                "its filed reports are in list_reports / get_report"
            ),
            data={"target_agent_id": target, "target_status": status},
        )
    return EnvelopeOutcome(
        kind="send_message",
        success=True,
        summary=f"message {msg_id} delivered to {target}",
        data={"message_id": msg_id, "target_agent_id": target},
    )


async def _apply_wait_for_agents(
    payload: dict[str, Any],
) -> EnvelopeOutcome:
    """Wait for a message (or the timeout), mirroring ``wait_for_agents``.

    The loop itself does the waiting — this envelope only records the
    request; the loop reads it, waits on the coordinator, and feeds the
    arrived messages into the next prompt. Returning ``lifecycle=False``
    with ``data["wait"]`` tells the loop to do that instead of spawning
    another Claude run immediately."""
    timeout_s = payload.get("timeout_seconds", 300)
    timeout_s = timeout_s if isinstance(timeout_s, (int, float)) and timeout_s > 0 else 300
    timeout_s = min(timeout_s, 301)
    return EnvelopeOutcome(
        kind="wait_for_agents",
        success=True,
        summary=f"waiting for agent messages (timeout {timeout_s:.0f}s)",
        data={
            "wait": True,
            "timeout_seconds": timeout_s,
            "reason": str(payload.get("reason") or "Waiting for messages from other agents"),
        },
    )


async def _apply_stop_agent(
    payload: dict[str, Any], *, agent_id: str, coordinator: AgentCoordinator
) -> EnvelopeOutcome:
    target = str(payload.get("target_agent_id") or "")
    if target == agent_id:
        return EnvelopeOutcome(
            kind="stop_agent",
            success=False,
            summary="cannot stop yourself; call agent_finish or finish_scan instead",
        )
    _, statuses, _, _ = await coordinator.graph_snapshot()
    if target not in statuses:
        return EnvelopeOutcome(
            kind="stop_agent",
            success=False,
            summary=f"unknown agent_id: {target}",
        )
    if statuses[target] not in ("running", "waiting", "budget_paused"):
        return EnvelopeOutcome(
            kind="stop_agent",
            success=False,
            summary=f"agent {target} is already '{statuses[target]}'",
            data={"target_agent_id": target, "current_status": statuses[target]},
        )
    cascade = bool(payload.get("cascade", True))
    if cascade:
        stopped = await coordinator.cancel_descendants_graceful(target)
    else:
        await coordinator.request_stop(target)
        stopped = [target]
    orphaned = [aid for aid in stopped if coordinator.parent_of.get(aid) not in (None, agent_id)]
    for aid in orphaned:
        await notify_parent_on_terminal(coordinator, aid, "stopped")
    return EnvelopeOutcome(
        kind="stop_agent",
        success=True,
        summary=f"stopped {target} (cascade={cascade})",
        data={"target_agent_id": target, "stopped": stopped},
    )


async def _apply_view_graph(*, agent_id: str, coordinator: AgentCoordinator) -> EnvelopeOutcome:
    parent_of, statuses, names, _ = await coordinator.graph_snapshot()
    lines: list[str] = []

    def render(aid: str, depth: int) -> None:
        marker = "  <- you" if aid == agent_id else ""
        lines.append(
            f"{'  ' * depth}- {names.get(aid, aid)} ({aid}) "
            f"[{statuses.get(aid, '?')}] {marker}".rstrip()
        )
        for child, parent in parent_of.items():
            if parent == aid:
                render(child, depth + 1)

    for root in [aid for aid, parent in parent_of.items() if parent is None]:
        render(root, 0)
    return EnvelopeOutcome(
        kind="view_graph",
        success=True,
        summary="agent graph:\n" + ("\n".join(lines) or "(no agents)"),
        data={"total": len(parent_of)},
    )


def _tool_result_text(result: Any) -> str:
    """An SDK tool's return value as text for the next prompt."""
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(result)


def _cap_result_text(text: str) -> str:
    """Cap an MCP/tool result for the next prompt; the full text stays
    in the run log via the event sink, not in the agent's context."""
    if len(text) <= _MAX_ENVELOPE_RESULT_CHARS:
        return text
    return (
        text[:_MAX_ENVELOPE_RESULT_CHARS]
        + f"\n[... truncated after {_MAX_ENVELOPE_RESULT_CHARS} characters; "
        "narrow the call and ask again for the rest]"
    )


async def _invoke_mcp_tool(tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> str:
    """Invoke one MCP ``FunctionTool`` exactly as the SDK path does.

    The envelope is only the transport: the same tool object, the same
    registry from the run context, the same approval guard (``call_mcp``
    is wrapped in ``guard_function_tool``) and the same timeouts. The
    registry is read from the context under ``mcp_registry`` — the same
    key the SDK tools use.
    """
    from agents import RunContextWrapper  # noqa: PLC0415 - SDK context shape

    from strix.tools.mcp import (  # noqa: PLC0415 - lazy, like the reporting tools
        call_mcp,
        describe_mcp,
        get_mcp_tool_schema,
        list_mcps,
        search_mcp_tools,
    )

    tools = {
        "list_mcps": list_mcps,
        "describe_mcp": describe_mcp,
        "search_mcp_tools": search_mcp_tools,
        "get_mcp_tool_schema": get_mcp_tool_schema,
        "call_mcp": call_mcp,
    }
    tool = tools[tool_name]
    raw = json.dumps(args, ensure_ascii=False, default=str)
    # The SDK's on_invoke_tool expects a ToolContext, but a hand-built
    # RunContextWrapper has no tool_name/run_config in its type (the
    # runner sets them at runtime) — cast through Any, exactly as the
    # wait_for_user envelope does. Runtime behaviour is unchanged.
    result = await tool.on_invoke_tool(cast("Any", RunContextWrapper(context=context)), raw)
    return _cap_result_text(_tool_result_text(result))


async def _apply_mcp(
    kind: str, payload: dict[str, Any], *, context: dict[str, Any]
) -> EnvelopeOutcome:
    """Dispatch an MCP envelope to the run's MCP tools.

    ``call_mcp`` arguments must be a JSON object (or omitted); a string
    that decodes to an object is accepted by the tool itself, exactly as
    on the SDK path. A missing connection/tool is a rejected envelope,
    not a guess.
    """
    connection = str(payload.get("connection") or "")
    if kind != "list_mcps" and not connection:
        return EnvelopeOutcome(
            kind=kind,
            success=False,
            summary=f"{kind} needs a non-empty 'connection' (see list_mcps)",
        )
    if kind == "list_mcps":
        args: dict[str, Any] = {}
    elif kind == "describe_mcp":
        args = {"connection": connection}
    elif kind == "search_mcp_tools":
        limit = payload.get("limit", 8)
        limit = limit if isinstance(limit, int) and 1 <= limit <= 20 else 8
        args = {"connection": connection, "query": str(payload.get("query") or ""), "limit": limit}
    elif kind == "get_mcp_tool_schema":
        tool = str(payload.get("tool") or "")
        if not tool:
            return EnvelopeOutcome(
                kind=kind,
                success=False,
                summary="get_mcp_tool_schema needs a 'tool' name",
            )
        args = {"connection": connection, "tool": tool}
    elif kind == "call_mcp":
        tool = str(payload.get("tool") or "")
        if not tool:
            return EnvelopeOutcome(
                kind=kind,
                success=False,
                summary="call_mcp needs a 'tool' name",
            )
        args = {"connection": connection, "tool": tool, "arguments": payload.get("arguments") or {}}
    else:  # pragma: no cover - dispatch only calls the kinds above.
        return EnvelopeOutcome(
            kind=kind,
            success=False,
            summary=f"unknown MCP kind {kind!r}",
        )
    try:
        result_text = await _invoke_mcp_tool(kind, args, context)
    except Exception as exc:
        logger.exception("MCP envelope %s failed", kind)
        return EnvelopeOutcome(
            kind=kind,
            success=False,
            summary=f"MCP {kind} failed in the backend: {exc}",
        )
    return EnvelopeOutcome(
        kind=kind,
        success=True,
        summary=result_text,
        data={"result": result_text},
    )


async def _apply_wait_for_user(
    *,
    context: dict[str, Any],
) -> EnvelopeOutcome:
    """Dispatch a wait-for-user envelope to the ``wait_for_user`` tool.

    The tool itself decides: not interactive -> a failure outcome; a
    message already arrived -> success without parking; otherwise it
    parks the agent (``wait_kind="user"``) and the loop waits on the
    coordinator until the user replies. The ``wait_outcome`` in ``data``
    is what the loop reads to know which of those happened.
    """
    from agents import RunConfig, RunContextWrapper  # noqa: PLC0415 - SDK context shape

    from strix.tools.wait_for_user.tool import wait_for_user  # noqa: PLC0415 - lazy

    # The tool itself refuses non-interactive runs, with this exact error.
    # Decide that here instead of invoking the tool: the SDK's tool
    # machinery needs a runner-populated context (tool_name, run_config),
    # and a hand-built wrapper fails inside it before the tool ever runs.
    if not context.get("interactive"):
        return EnvelopeOutcome(
            kind="wait_for_user",
            success=False,
            summary=(
                "wait_for_user refused: No user is attached to an autonomous run. "
                "Keep working, and call finish_scan (root) or agent_finish "
                "(subagent) when the task is done."
            ),
        )

    # Interactive: invoke the real tool. The wrapper must carry what the
    # runner normally sets on it, or the SDK's invoke path raises
    # AttributeError (tool_name, then run_config in its error handler)
    # before the tool function runs. The SDK's RunContextWrapper has no
    # tool_name/run_config attributes in its type (the runner sets them
    # at runtime), so the assignment goes through Any — the runtime
    # behaviour is unchanged, and the tests prove the invoke works.
    wrapper = cast("Any", RunContextWrapper(context=context))
    wrapper.tool_name = "wait_for_user"
    wrapper.run_config = RunConfig()
    try:
        raw = await wait_for_user.on_invoke_tool(wrapper, "{}")
    except Exception as exc:
        logger.exception("wait_for_user envelope failed")
        return EnvelopeOutcome(
            kind="wait_for_user",
            success=False,
            summary=f"wait_for_user failed: {exc}",
        )
    try:
        parsed = json.loads(_tool_result_text(raw))
    except (json.JSONDecodeError, TypeError):
        return EnvelopeOutcome(
            kind="wait_for_user",
            success=False,
            summary=f"wait_for_user returned an unreadable result: {str(raw)[:300]}",
        )
    if not isinstance(parsed, dict) or not parsed.get("success"):
        error = parsed.get("error") if isinstance(parsed, dict) else None
        return EnvelopeOutcome(
            kind="wait_for_user",
            success=False,
            summary=f"wait_for_user refused: {error or 'unknown reason'}",
        )
    outcome = str(parsed.get("wait_outcome") or "")
    summaries = {
        "waiting": "parked until the user responds",
        "message_arrived": "a user message arrived; continuing with it",
        "stopped": "the scan stopped while waiting for the user",
    }
    return EnvelopeOutcome(
        kind="wait_for_user",
        success=True,
        summary=summaries.get(outcome, f"wait_for_user: {outcome}"),
        data={"wait": outcome == "waiting", "kind": "user", "wait_outcome": outcome},
    )


def _dispatch_envelope(
    kind: str,
    envelope: Envelope,
    *,
    agent_id: str,
    agent_name: str,
    coordinator: AgentCoordinator,
    dispatch_context: dict[str, Any],
) -> Callable[[], Awaitable[EnvelopeOutcome]] | None:
    """The handler for one envelope kind, or ``None`` when unknown.

    The dispatch table is built once per envelope, outside the apply
    loop: every handler takes the envelope as a parameter instead of
    closing over the loop variable, so a later envelope can never
    rebind the one a handler was built for (ruff B023). The old table
    was built inside the loop and invoked immediately, so it was not
    a live bug — but the binding was still fragile, and this shape
    makes the fix structural instead of a noqa.
    """
    handlers: dict[str, Callable[[Envelope], Awaitable[EnvelopeOutcome]]] = {
        "vulnerability": lambda env: _apply_vulnerability(
            env.payload,
            agent_id=agent_id,
            agent_name=agent_name,
            context=dispatch_context,
        ),
        "dependency": lambda env: _apply_dependency(
            env.payload,
            agent_id=agent_id,
            agent_name=agent_name,
        ),
        "update_report": lambda env: _apply_update_report(
            env.payload,
            agent_id=agent_id,
            agent_name=agent_name,
            context=dispatch_context,
        ),
        "delete_report": lambda env: _apply_delete_report(
            env.payload,
            agent_id=agent_id,
            agent_name=agent_name,
        ),
        "agent_finish": lambda env: _apply_agent_finish(
            env.payload,
            agent_id=agent_id,
            agent_name=agent_name,
            coordinator=coordinator,
            context=dispatch_context,
        ),
        "finish_scan": lambda env: _apply_finish_scan(
            env.payload,
            agent_id=agent_id,
            coordinator=coordinator,
            context=dispatch_context,
        ),
        "create_agent": lambda env: _apply_create_agent(
            env.payload,
            context=dispatch_context,
        ),
        "send_message": lambda env: _apply_send_message(
            env.payload,
            agent_id=agent_id,
            coordinator=coordinator,
        ),
        "wait_for_agents": lambda env: _apply_wait_for_agents(
            env.payload,
        ),
        "stop_agent": lambda env: _apply_stop_agent(
            env.payload,
            agent_id=agent_id,
            coordinator=coordinator,
        ),
        # view_graph ignores the envelope: it renders the whole graph.
        "view_graph": lambda _env: _apply_view_graph(
            agent_id=agent_id,
            coordinator=coordinator,
        ),
        "list_mcps": lambda env: _apply_mcp(
            "list_mcps",
            env.payload,
            context=dispatch_context,
        ),
        "search_mcp_tools": lambda env: _apply_mcp(
            "search_mcp_tools",
            env.payload,
            context=dispatch_context,
        ),
        "get_mcp_tool_schema": lambda env: _apply_mcp(
            "get_mcp_tool_schema",
            env.payload,
            context=dispatch_context,
        ),
        "describe_mcp": lambda env: _apply_mcp(
            "describe_mcp",
            env.payload,
            context=dispatch_context,
        ),
        "call_mcp": lambda env: _apply_mcp(
            "call_mcp",
            env.payload,
            context=dispatch_context,
        ),
        "wait_for_user": lambda _env: _apply_wait_for_user(
            context=dispatch_context,
        ),
    }
    handler = handlers.get(kind)
    if handler is None:
        return None
    return lambda: handler(envelope)


async def apply_envelopes(
    envelopes: list[Envelope],
    *,
    agent_id: str,
    agent_name: str,
    is_root: bool,
    coordinator: AgentCoordinator,
    context: dict[str, Any],
    spawn_claude_child_agent: Callable[..., Awaitable[dict[str, Any]]] | None = None,
) -> list[EnvelopeOutcome]:
    """Apply parsed envelopes in order; every outcome is reported back to
    the agent in its next prompt. Invalid envelopes produce failure
    outcomes (never silent drops). Only the first lifecycle envelope is
    acted on; later ones are rejected."""
    outcomes: list[EnvelopeOutcome] = []
    lifecycle_seen = False
    dispatch_context = dict(context)
    if spawn_claude_child_agent is not None:
        dispatch_context["spawn_claude_child_agent"] = spawn_claude_child_agent

    for envelope in envelopes:
        if not envelope.valid:
            outcomes.append(
                EnvelopeOutcome(
                    kind=envelope.kind,
                    success=False,
                    summary=f"envelope rejected: {envelope.error}",
                )
            )
            continue
        if envelope.kind in ("agent_finish", "finish_scan"):
            if lifecycle_seen:
                outcomes.append(
                    EnvelopeOutcome(
                        kind=envelope.kind,
                        success=False,
                        summary=(
                            "a lifecycle envelope was already acted on this turn; "
                            "call it exactly once"
                        ),
                    )
                )
                continue
            lifecycle_seen = True
        handler = _dispatch_envelope(
            envelope.kind,
            envelope,
            agent_id=agent_id,
            agent_name=agent_name,
            coordinator=coordinator,
            dispatch_context=dispatch_context,
        )
        if handler is None:
            outcomes.append(
                EnvelopeOutcome(
                    kind=envelope.kind,
                    success=False,
                    summary=f"unknown envelope kind {envelope.kind!r}",
                )
            )
            continue
        try:
            outcomes.append(await handler())
        except Exception as exc:
            logger.exception("envelope %s failed", envelope.kind)
            outcomes.append(
                EnvelopeOutcome(
                    kind=envelope.kind,
                    success=False,
                    summary=f"envelope {envelope.kind} failed in the backend: {exc}",
                )
            )
    _ = is_root  # lifecycle kind (not root-ness) decides the finish path.
    return outcomes
