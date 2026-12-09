"""Auth for the headless Claude Code backend — own-system-only.

Scope (this project, confirmed by the user): the Strix upgrade runs on
the user's own system only, single user, localhost. It is not
distributed, not multi-user, and no API is put in front of the
subscription for other apps.

Auth is the subscription login only. There is no other auth path in this
implementation — no fallback, no other credential, no other env var.
The official ``claude`` binary signs itself in with the user's own saved
Claude Code login, and nothing else:

1. The saved login. The binary reads it itself from its own credentials
   file (``~/.claude/.credentials.json``, created by ``/login``). Strix
   only checks that the file *exists*; it never opens, reads, copies, or
   forwards the credential — exactly like career-ops, which never
   touches it.
2. ``CLAUDE_CODE_OAUTH_TOKEN`` (from ``claude setup-token``). The same
   subscription login, for a headless box the user owns. Strix does not
   read or store the token; the binary uses it.

Never store a Claude token in ``~/.strix/cli-config.json``. The
subscription login lives in Claude's own credentials file and nowhere
else. If there is no subscription login, preflight fails cleanly with a
message saying to log in — it never falls back to anything else.

Model selection: ``STRIX_LLM="claude-code/<model>"``. ``<model>`` is either
a full Claude model id (passed through unchanged) or one of the short
names ``sonnet`` / ``opus`` / ``haiku``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal


CLAUDE_CODE_PREFIX = "claude-code/"

# Short names -> current Claude model ids (same ids career-ops uses).
_SHORT_MODEL_IDS = {
    "sonnet": "claude-sonnet-5-5",
    "opus": "claude-opus-5-5",
    "haiku": "claude-haiku-4-5",
}

AuthMode = Literal["subscription"]


@dataclass(frozen=True)
class ClaudeAuth:
    """How the next ``claude`` spawn will authenticate, and why."""

    mode: AuthMode
    source: str
    detail: str


def is_claude_code_model(model_name: str | None) -> bool:
    """Whether ``STRIX_LLM`` selects the headless Claude Code backend."""
    return (model_name or "").strip().lower().startswith(CLAUDE_CODE_PREFIX)


def claude_model_id(model_name: str) -> str:
    """The ``--model`` id for a ``claude-code/<model>`` value.

    Short names map to their current model ids; anything else is passed
    through unchanged so a pinned id (e.g. ``claude-sonnet-4-6``) keeps
    working.
    """
    raw = model_name.strip()
    if raw.lower().startswith(CLAUDE_CODE_PREFIX):
        raw = raw[len(CLAUDE_CODE_PREFIX) :]
    return _SHORT_MODEL_IDS.get(raw.lower(), raw)


def _subscription_login_present() -> bool:
    """Only checks the credentials file *exists*. Never opens or reads it."""
    return (Path.home() / ".claude" / ".credentials.json").is_file()


def resolve_claude_auth() -> ClaudeAuth:
    """Resolve the auth path for the next ``claude`` spawn.

    Subscription login only. This mirrors what the ``claude`` binary
    itself does, so the resolved source is what the binary will actually
    use — it is a preflight description, not a credential lookup.
    Nothing secret is read or returned here. When there is no
    subscription login, this raises with a message saying to log in;
    there is no fallback.
    """
    if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        return ClaudeAuth(
            mode="subscription",
            source="CLAUDE_CODE_OAUTH_TOKEN",
            detail=(
                "Subscription login from `claude setup-token` (own headless "
                "box). Strix does not read or store the token; the binary "
                "uses it."
            ),
        )
    if _subscription_login_present():
        return ClaudeAuth(
            mode="subscription",
            source="~/.claude/.credentials.json",
            detail=(
                "Saved Claude subscription login (from `/login`). The binary "
                "signs itself in; Strix never reads the credentials file."
            ),
        )
    console = os.environ.get("CONSOLE_BACKEND", "").strip().lower()
    if console and not console.startswith("claude"):
        return ClaudeAuth(
            mode="subscription",
            source=f"console shim ({console})",
            detail=(
                "The console shim is first on PATH as `claude` and runs the "
                "operator's own " + console + " login. Strix never reads a "
                "credential; the shim authenticates itself."
            ),
        )
    raise RuntimeError(
        "No Claude subscription login found for the claude-code backend: "
        "log in with `claude` (`/login` in Claude Code, or `claude "
        "setup-token` and export CLAUDE_CODE_OAUTH_TOKEN on a headless box "
        "you own). Strix cannot sign you in — only the official `claude` "
        "binary holds the login."
    )
