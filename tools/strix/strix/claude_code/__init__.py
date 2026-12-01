"""Headless Claude Code backend for Strix (own-system-only).

This package runs Strix agents through the official ``claude`` binary
(``claude -p`` with ``--output-format stream-json``), one spawn per agent
turn, with the Python :class:`~strix.core.agents.AgentCoordinator` kept as
the orchestrator. It is a port of the career-ops ``claude-run.mjs``
technique, re-implemented in Python so ``pip install strix-agent`` gains no
Node runtime dependency.

Scope — read first
------------------
Own system only, single user, localhost. Auth is the subscription login
only: the official ``claude`` binary signs itself in with the user's own
saved Claude Code login, and nothing else. Strix never reads, copies,
stores, or forwards any Claude credential, and never puts an API in front
of the subscription for other apps or users. See
:mod:`strix.claude_code.auth` and ``README.md`` in this directory.
Anything multi-user, multi-tenant, LAN/internet-exposed, or serving other
apps is out of scope for this project.

What is new here, and what is not
---------------------------------
New: binary discovery + Windows ``.cmd`` shim resolution, subprocess
spawning with the prompt delivered via stdin, stream-json parsing, the
strict ``--tools`` allow-list per phase, the envelope protocol (the agent
prints, the Python backend writes), and the per-agent Claude loop.
Also new: the sandbox Bash broker (Claude's Bash tool redirected into
the container), MCP envelopes (the run's MCP tools via the same
``FunctionTool`` objects the SDK agents call), ``--resume`` session
support with a per-agent resume store, interactive runs
(``wait_for_user`` envelope), per-agent models, and the run.json cost
sink (Claude's ``total_cost_usd`` into ``llm_usage.cost``).

Unchanged: :class:`~strix.core.agents.AgentCoordinator`, the agent graph
and mailboxes, the sandbox model, ``strix_runs/`` layout, SARIF / JSON /
CSV outputs, the evidence gate (PoC + counter-evidence + Caido request
IDs), and the existing SDK agent factory — the Claude path is added
alongside it, selectable with ``STRIX_LLM="claude-code/<model>"``, with
the SDK path as the fallback.
"""

from __future__ import annotations

from strix.claude_code.auth import (
    ClaudeAuth,
    claude_model_id,
    is_claude_code_model,
    resolve_claude_auth,
)
from strix.claude_code.envelope import EnvelopeOutcome, apply_envelopes, extract_envelopes
from strix.claude_code.loop import (
    ClaudeAgentResult,
    respawn_claude_subagents,
    run_claude_agent_loop,
    spawn_claude_child_agent,
)
from strix.claude_code.models import resolve_model_for_agent
from strix.claude_code.resume import ClaudeResumeStore, ResumeRecord, load_resume_store
from strix.claude_code.runner import (
    ClaudeNotFoundError,
    ClaudeResult,
    ClaudeTimeoutError,
    find_claude,
    preflight,
    run_claude,
)
from strix.claude_code.sandbox_bash import SandboxBashBroker, path_mappings_from_scan
from strix.claude_code.tools import (
    CLAUDE_PHASE_TOOLS,
    claude_select_tools,
    claude_tools_for_phase,
    claude_tools_for_strix_tools,
)
from strix.claude_code.usage import build_claude_usage, record_claude_usage


__all__ = [
    "CLAUDE_PHASE_TOOLS",
    "ClaudeAgentResult",
    "ClaudeAuth",
    "ClaudeNotFoundError",
    "ClaudeResult",
    "ClaudeResumeStore",
    "ClaudeTimeoutError",
    "EnvelopeOutcome",
    "ResumeRecord",
    "SandboxBashBroker",
    "apply_envelopes",
    "build_claude_usage",
    "claude_model_id",
    "claude_select_tools",
    "claude_tools_for_phase",
    "claude_tools_for_strix_tools",
    "extract_envelopes",
    "find_claude",
    "is_claude_code_model",
    "load_resume_store",
    "path_mappings_from_scan",
    "preflight",
    "record_claude_usage",
    "resolve_claude_auth",
    "resolve_model_for_agent",
    "respawn_claude_subagents",
    "run_claude",
    "run_claude_agent_loop",
    "spawn_claude_child_agent",
]
