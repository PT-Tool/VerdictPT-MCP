"""Feed Claude's usage into ``run.json`` — the run-record cost sink.

The loop reports every spawn through ``on_usage`` with Claude's own
``result`` figures (``total_cost_usd``, ``usage``, ``duration_ms``,
``session_id``, model). This module writes them into the same
``LLMUsageLedger`` the SDK path uses, so ``run.json``'s ``llm_usage``
(and the budget math that reads it, e.g. on resume) reflects the real
spend:

- Cost: ``record_observed_llm_cost`` with ``total_cost_usd``. On a
  subscription that figure is Claude Code's cost *estimate*, not a
  bill — the ledger records it as observed cost, and the run record
  says so in the same way the SDK path's observed LiteLLM costs are
  estimates. ``total_cost`` prefers observed cost over the LiteLLM
  estimate, so the Claude figure is what ``run.json`` shows.
- Tokens: a ``Usage`` built from the spawn's ``input_tokens`` /
  ``output_tokens``, recorded per agent via ``record_sdk_usage`` so
  the per-agent breakdown and token totals are real too.

Recording is best-effort and never fails a scan: with no report state
(e.g. a loop run outside ``run_strix_scan``) it is a no-op, and any
recording error is logged, not raised. Cost is recorded *before* the
token usage, because ``record_sdk_usage`` saves the run data — the save
then includes the cost from this same spawn instead of lagging one
spawn behind.
"""

from __future__ import annotations

import logging
from typing import Any


logger = logging.getLogger(__name__)


def build_claude_usage(usage: Any) -> Any | None:
    """A spawn's ``usage`` dict as an SDK ``Usage``, or ``None``.

    Defensive on purpose: the ``Usage`` shape comes from the agents
    SDK, and a spawn with no usable token counts records cost only.
    """
    if not isinstance(usage, dict):
        return None
    try:
        input_tokens = usage.get("input_tokens")
        output_tokens = usage.get("output_tokens")
        if not isinstance(input_tokens, int) and not isinstance(output_tokens, int):
            return None
        from agents.usage import Usage  # noqa: PLC0415 - SDK type, lazy like elsewhere

        total = (input_tokens or 0) + (output_tokens or 0)
        return Usage(
            requests=1,
            input_tokens=input_tokens or 0,
            output_tokens=output_tokens or 0,
            total_tokens=total,
        )
    # Best-effort conversion: a malformed usage dict must not break the
    # spawn record.
    except Exception:  # noqa: BLE001
        logger.debug("could not build Usage from Claude usage %r", usage, exc_info=True)
        return None


def record_claude_usage(
    *,
    agent_id: str,
    agent_name: str | None = None,
    cost_usd: float | None = None,
    usage: Any = None,
    model: str | None = None,
) -> None:
    """Record one Claude spawn's cost and tokens into the run record."""
    try:
        # Lazy on purpose: importing at call time (not module load) lets
        # tests monkeypatch strix.report.state.get_global_report_state.
        from strix.report.state import get_global_report_state  # noqa: PLC0415
    # Best-effort recording: if the report state is unavailable, the
    # spawn's cost simply is not recorded — never fail the scan for it.
    except Exception:  # noqa: BLE001
        logger.debug("report state unavailable; skipping Claude usage record", exc_info=True)
        return
    try:
        report_state = get_global_report_state()
    except Exception:  # noqa: BLE001
        logger.debug("report state unavailable; skipping Claude usage record", exc_info=True)
        return
    if report_state is None:
        return
    try:
        if isinstance(cost_usd, (int, float)) and not isinstance(cost_usd, bool) and cost_usd > 0:
            report_state.record_observed_llm_cost(float(cost_usd))
        usage_obj = build_claude_usage(usage)
        if usage_obj is not None:
            report_state.record_sdk_usage(
                agent_id=agent_id,
                usage=usage_obj,
                agent_name=agent_name,
                model=model,
            )
        else:
            # No token usage to record, but the cost above still needs
            # persisting (record_sdk_usage is what normally saves).
            report_state.save_run_data()
    except Exception:
        logger.exception("failed to record Claude usage for agent %s", agent_id)
