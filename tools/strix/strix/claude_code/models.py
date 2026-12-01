"""Per-agent model selection for the Claude backend.

The scan has one default model (``STRIX_LLM="claude-code/<model>"``),
but agents do different work: the root agent plans and writes the
executive report, a recon child reads code, an exploit child runs PoCs.
This module resolves the model per agent, most specific first:

1. An explicit overrides mapping passed to ``run_strix_scan``
   (``claude_model_overrides``), keyed ``"root"``, ``"child"``, or
   ``"skill:<skill>"``.
2. ``STRIX_CLAUDE_MODELS`` — the same mapping as a JSON object in the
   environment, e.g. ``{"root": "claude-code/opus", "skill:xss":
   "claude-code/sonnet"}``.
3. Single-value env vars: per skill ``STRIX_CLAUDE_MODEL_SKILL_<SKILL>``
   (skill upper-cased, non-alphanumerics become ``_``), then
   ``STRIX_CLAUDE_MODEL_ROOT`` / ``STRIX_CLAUDE_MODEL_CHILD``. The
   per-skill var is the most specific, so it wins over the role var: a
   child running the "xss" skill with ``STRIX_CLAUDE_MODEL_SKILL_XSS``
   set uses that model, not the ``STRIX_CLAUDE_MODEL_CHILD`` default.
4. The scan default.

A value is a ``claude-code/<model>`` string, a short name (``sonnet`` /
``opus`` / ``haiku``), or a full model id — all normalized through
:func:`strix.claude_code.auth.claude_model_id`, so ``"opus"`` and
``"claude-code/opus"`` mean the same thing. An empty or unparseable
override is ignored (the next source wins); a bad ``STRIX_CLAUDE_MODELS``
JSON logs a warning and is ignored, never fatal.

For skills, the *first* matching skill in the agent's skill list wins,
so ``["xss", "sqli"]`` with overrides for both uses the ``xss`` model.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import TYPE_CHECKING, Any

from strix.claude_code.auth import claude_model_id


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

logger = logging.getLogger(__name__)

_ENV_JSON = "STRIX_CLAUDE_MODELS"
_ENV_ROOT = "STRIX_CLAUDE_MODEL_ROOT"
_ENV_CHILD = "STRIX_CLAUDE_MODEL_CHILD"
_ENV_SKILL_PREFIX = "STRIX_CLAUDE_MODEL_SKILL_"


def _skill_env_name(skill: str) -> str:
    return _ENV_SKILL_PREFIX + re.sub(r"[^A-Z0-9]", "_", skill.upper())


def _normalize(value: Any) -> str | None:
    """A model override value as a ``--model`` id, or ``None`` if unusable."""
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    return claude_model_id(raw)


def _overrides_from_env() -> dict[str, str]:
    """The ``STRIX_CLAUDE_MODELS`` JSON object, or an empty mapping."""
    raw = os.environ.get(_ENV_JSON, "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("STRIX_CLAUDE_MODELS is not valid JSON; ignoring it")
        return {}
    if not isinstance(parsed, dict):
        logger.warning("STRIX_CLAUDE_MODELS must be a JSON object; ignoring it")
        return {}
    return {str(k): v for k, v in parsed.items() if isinstance(v, str)}


def resolve_model_for_agent(
    *,
    is_root: bool,
    skills: Sequence[str] | None = None,
    default: str | None = None,
    overrides: Mapping[str, str] | None = None,
) -> str | None:
    """The ``--model`` id for one agent, or ``None`` for the binary default.

    ``default`` is the scan's resolved model (a ``claude-code/<model>``
    value or a bare model id); it is normalized the same way.
    """
    skill_list = [str(s) for s in (skills or []) if str(s)]

    def _from(mapping: Mapping[str, Any] | None) -> str | None:
        if not mapping:
            return None
        if is_root:
            found = _normalize(mapping.get("root"))
            if found:
                return found
        else:
            found = _normalize(mapping.get("child"))
            if found:
                return found
        for skill in skill_list:
            found = _normalize(mapping.get(f"skill:{skill}"))
            if found:
                return found
        return None

    # 1. Explicit overrides passed to the run.
    found = _from(overrides)
    if found:
        return found
    # 2. STRIX_CLAUDE_MODELS JSON.
    found = _from(_overrides_from_env())
    if found:
        return found
    # 3. Single-value env vars, most specific first: the per-skill var
    # wins over the role var. (Explicit overrides and the JSON map keep
    # the opposite order — role first, then skill — per their own tests;
    # the env-var layer is the skill-first one.)
    for skill in skill_list:
        found = _normalize(os.environ.get(_skill_env_name(skill)))
        if found:
            return found
    if is_root:
        found = _normalize(os.environ.get(_ENV_ROOT))
        if found:
            return found
    else:
        found = _normalize(os.environ.get(_ENV_CHILD))
        if found:
            return found
    # 4. The scan default.
    return _normalize(default)
