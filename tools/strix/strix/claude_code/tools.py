"""Strict ``--tools`` allow-lists for the Claude backend, per phase.

This is a *translation* of Strix tools into Claude tools, not a rename.
Several Strix tools have no Claude equivalent and must become backend
steps (envelopes executed by the Python coordinator) — they are never
silently added to ``--tools``.

The allow-list is the enforcement mechanism. A deny-list has to be
updated every time Claude Code adds a tool: the user's test on Claude
Code 2.1.173 showed ``Monitor`` (which can run shell commands) and
``DesignSync`` still visible under an allow/deny-list setup, and only
``--tools Read,Glob,Grep`` left exactly those three tools. So every
spawn passes ``--tools`` with exactly the list for its phase, and
nothing else exists for that run. ``Task`` (Claude sub-agents, which
would multiply cost without limit and bypass the coordinator graph) is
never in any list.

``Bash`` — the sandbox bridge (see ``sandbox_bash.py``)
--------------------------------------------------------
Claude's ``Bash`` executes on the host the ``claude`` process runs on,
while Strix's sandbox is a Docker container. The bridge is a broker:
``CLAUDE_CODE_SHELL`` points at a shim (``strix-sandbox-bash``) that
forwards each Bash call to a broker, which executes it inside the
container via the sandbox session — never on the host. ``Bash`` is
therefore in the allow-list **only while a broker is up and its probe
passed** (``bash_available=True``); without a sandbox, or when the
probe fails, the phase tables stay read-only and the agent is told so.
The agent is expected to execute its PoC with ``Bash`` in the sandbox
and report the observed output; a finding whose PoC was never executed
is still at best ``confidence: medium`` (the reporting tool's own rule).

MCP is wired through envelopes (see ``envelope.py``): the agent prints
``strix-list-mcps`` / ``strix-search-mcp-tools`` /
``strix-get-mcp-tool-schema`` / ``strix-describe-mcp`` /
``strix-call-mcp`` and the backend invokes the run's MCP tools — the
same ``FunctionTool`` objects, registry, catalogs, and approval guard
the SDK agents use. Nothing is dropped from the agent object anymore.

The same applies to ``Write`` / ``Edit`` / ``MultiEdit``: the agent
never writes files. It prints envelopes; the Python backend validates
and writes (``strix_runs/`` writers unchanged).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from agents.tool import Tool

# Phases, in scan order. The loop sets the phase per agent from its skills /
# task; the root starts in "recon" and moves on as its children report.
Phase = str

# --tools per phase. Order is stable so run logs are comparable.
CLAUDE_PHASE_TOOLS: dict[str, tuple[str, ...]] = {
    # Read the target, search the web. No writes, no shell.
    "recon": ("Read", "Glob", "Grep", "WebFetch", "WebSearch"),
    # Same as recon: analysis reads code and the web, and records its
    # threat model / coverage through envelopes, not tools.
    "analysis": ("Read", "Glob", "Grep", "WebFetch", "WebSearch"),
    # PoC work: read-only tools + envelope PoCs + Bash when the sandbox
    # broker is up (added by claude_tools_for_phase(bash_available=True)).
    "exploit": ("Read", "Glob", "Grep", "WebFetch", "WebSearch"),
    # Validation reads evidence and prints its verdict; it writes nothing.
    "validation": ("Read", "Glob", "Grep"),
    # Reporting reads filed reports and prints envelopes; backend writes.
    "reporting": ("Read", "Glob", "Grep"),
}

# Strix tools that must never appear in --tools, whatever the phase.
# ``Task`` is Claude's own sub-agent tool: it would spawn agents the
# coordinator cannot see, bill, or stop. ``Bash`` is NOT in this set:
# it is allowed only through the sandbox broker, gated by the
# ``bash_available`` flag on :func:`claude_tools_for_phase` — never by
# default, never on the host.
NEVER_ALLOWED_CLAUDE_TOOLS: frozenset[str] = frozenset(
    {"Task", "Monitor", "DesignSync", "Write", "Edit", "MultiEdit", "NotebookEdit"}
)

# Strix tool name -> Claude --tools entry, or None when the Strix tool
# becomes a backend / envelope step instead of a Claude tool.
_STRIX_TO_CLAUDE: dict[str, str | None] = {
    # Prompt discipline / backend state, not Claude tools.
    "think": None,
    "load_skill": None,  # skills are injected into the prompt (max 5, as today)
    "create_todo": None,
    "list_todos": None,
    "update_todo": None,
    "mark_todo_done": None,
    "mark_todo_pending": None,
    "delete_todo": None,
    "create_note": None,
    "list_notes": None,
    "get_note": None,
    "update_note": None,
    "delete_note": None,
    "register_test_object": None,
    # Backend ledger, not a Claude tool.
    "record_coverage": None,
    "update_coverage": None,
    "list_coverage": None,
    "get_threat_model": None,
    "save_threat_model": None,
    "amend_threat_model": None,
    # Web tools map directly.
    "web_search": "WebSearch",
    "web_get_contents": "WebFetch",
    # Reporting: envelope, backend writes (see envelope.py).
    "create_vulnerability_report": None,
    "create_dependency_report": None,
    "update_vulnerability_report": None,
    "delete_vulnerability_report": None,
    "list_reports": None,
    "get_report": None,
    # Proxy: backend Caido read-only API, not a Claude tool.
    "list_requests": None,
    "view_request": None,
    "repeat_request": None,
    "list_sitemap": None,
    "view_sitemap_entry": None,
    "scope_rules": None,
    # MCP: envelope steps (see envelope.py). The agent prints
    # strix-list-mcps / strix-search-mcp-tools / strix-get-mcp-tool-schema /
    # strix-describe-mcp / strix-call-mcp and the backend invokes the run's
    # MCP tools — the same FunctionTool objects the SDK agents call. No
    # MCP server is ever added to claude via --strict-mcp-config: that
    # would write bearer tokens to a config file on disk and open a
    # second connection per server, while the registry already holds the
    # authenticated session.
    "list_mcps": None,
    "search_mcp_tools": None,
    "get_mcp_tool_schema": None,
    "describe_mcp": None,
    "call_mcp": None,
    # Agent graph: envelope, coordinator executes (see envelope.py).
    "view_agent_graph": None,
    "send_message_to_agent": None,
    "wait_for_agents": None,
    "create_agent": None,
    "stop_agent": None,
    # Lifecycle: envelope, coordinator settles (see envelope.py).
    "agent_finish": None,
    "finish_scan": None,
    "finish_pr_review": None,
    "investigator_finish": None,
    "validator_finish": None,
    "reporter_finish": None,
    # Interactive: envelope (strix-wait-for-user); the backend parks the
    # agent until the user replies. Only advertised when interactive.
    "wait_for_user": None,
}

# Strix tools dropped from the *agent object* by the select_tools hook:
# the prompt must not promise a tool the Claude run cannot have. Nothing
# is dropped anymore: MCP is wired through envelopes (see envelope.py),
# and everything else stays in the agent object (so the prompt and the
# envelope contract describe it) and is translated to a backend step
# instead of a --tools entry. The set is kept so the hook still has a
# single place to drop a tool if one ever cannot be offered.
_CLAUDE_DROPPED_STRIX_TOOLS: frozenset[str] = frozenset()


def claude_tools_for_phase(phase: str, *, bash_available: bool = False) -> list[str]:
    """The ``--tools`` allow-list for a phase. Unknown phases are read-only.

    ``bash_available`` adds ``Bash`` — only when the sandbox broker is
    up and its probe passed. Without a broker, no phase includes it:
    a bare ``Bash`` would run on the host, not the sandbox.
    """
    tools = CLAUDE_PHASE_TOOLS.get(phase, CLAUDE_PHASE_TOOLS["validation"])
    result = [t for t in tools if t not in NEVER_ALLOWED_CLAUDE_TOOLS]
    if bash_available and "Bash" not in result:
        result.append("Bash")
    return result


def claude_tools_for_strix_tools(
    tools: Sequence[Tool] | Sequence[str],
) -> tuple[list[str], list[str]]:
    """Map an agent's Strix tools to ``(claude_tools, backend_tools)``.

    ``claude_tools`` is the ``--tools`` allow-list: ``Read`` / ``Glob`` /
    ``Grep`` are always present (the agent must be able to read the
    target), plus ``WebFetch`` / ``WebSearch`` when the agent has web
    tools. ``backend_tools`` names every Strix tool that becomes a
    backend / envelope step instead — a documented capability mapping,
    never a silent drop. Unknown Strix tool names are treated as backend
    steps and listed, so a new tool can never leak into ``--tools``.
    """
    names = [t.name if hasattr(t, "name") else str(t) for t in tools]
    claude: list[str] = ["Read", "Glob", "Grep"]
    backend: list[str] = []
    for name in names:
        mapped = _STRIX_TO_CLAUDE.get(name)
        if mapped is None:
            backend.append(name)
        elif mapped not in claude:
            claude.append(mapped)
    # Web tools are phase-gated by the caller (validation/reporting agents
    # get no WebFetch/WebSearch); this mapping is the per-agent ceiling.
    return claude, backend


def claude_select_tools(
    select_tools: Callable[..., Sequence[Tool]] | None = None,
) -> Callable[..., Sequence[Tool]]:
    """A ``select_tools`` hook for the Claude backend (see factory.py).

    Applies the caller's selection first, then drops the tools the Claude
    path cannot offer (currently none — MCP is wired through envelopes).
    The returned tools are what :func:`build_strix_agent` builds the
    agent with — so the agent object still carries the reporting / graph
    / lifecycle / MCP tools, which the Claude loop translates into
    envelopes instead of ``--tools`` entries. Pass the result as
    ``select_tools=`` to ``build_strix_agent`` / ``make_child_factory`` /
    ``run_strix_scan``.
    """

    def _select(*, is_root: bool, skills: list[str], tools: Sequence[Tool]) -> Sequence[Tool]:
        selected = (
            list(select_tools(is_root=is_root, skills=skills, tools=tools))
            if select_tools is not None
            else list(tools)
        )
        return [t for t in selected if t.name not in _CLAUDE_DROPPED_STRIX_TOOLS]

    return _select


def describe_tool_mapping(tools: Sequence[Tool] | Sequence[str]) -> dict[str, Any]:
    """The mapping for one agent, for the run log: what Claude gets, what
    the backend does, and what was dropped outright (currently nothing)."""
    claude, backend = claude_tools_for_strix_tools(tools)
    names = [t.name if hasattr(t, "name") else str(t) for t in tools]
    dropped = [n for n in names if n in _CLAUDE_DROPPED_STRIX_TOOLS]
    return {
        "claude_tools": claude,
        "backend_steps": backend,
        "dropped": dropped,
    }
