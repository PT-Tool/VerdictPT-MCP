"""Headless ``claude`` runner — Python port of career-ops ``claude-run.mjs``.

Launches the official, unmodified ``claude`` binary with ``-p`` and reads
its ``--output-format stream-json`` output. The binary signs itself in
with the user's own saved Claude Code login (the subscription). This
module never reads or handles a credential.

Differences from ``claude-run.mjs`` (deliberate, per the design spec):

- The prompt is delivered via **stdin** (``claude -p`` with no positional
  prompt, prompt written to stdin, stdin closed) instead of the command
  line, so prompts longer than the Windows 32,767-character command-line
  cap work. ``prompt_via="argv"`` keeps the exact ``claude-run.mjs``
  behaviour for short prompts when a caller needs it.
- A strict ``--tools`` allow-list is applied on every spawn
  (``tools`` argument). There is no way to run without one: ``tools`` is
  required. A deny-list is not used — a deny-list has to be updated every
  time Claude Code adds a tool (the ``Monitor`` / ``DesignSync`` gap in
  the user's notes), an allow-list does not.
- Sessions persist by default (``persist_session=True``): the transcript
  under ``~/.claude/projects/`` is what ``--resume`` continues, so one
  agent keeps one Claude session for its whole life, like one SDK
  session per agent. ``preflight`` opts out (``persist_session=False``)
  because a pong probe has nothing to resume. If ``--resume`` fails
  (the session is gone, or the installed Claude Code version cannot
  resume a ``-p`` run), the spawn is retried once without it and the
  agent continues from the loop's re-fed context instead.
- ``--dangerously-skip-permissions`` is never passed, and there is no
  parameter that can turn it on.
- Timeout kills the whole child process group (``start_new_session`` on
  POSIX, ``CREATE_NO_WINDOW`` + job-object-free kill on Windows), and
  ``asyncio`` cancellation terminates the child instead of orphaning it.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

logger = logging.getLogger(__name__)

# Windows CreateProcess caps a command line at 32,767 characters; keep the
# same 30,000-character guard claude-run.mjs uses for argv delivery.
_WINDOWS_ARGV_PROMPT_LIMIT = 30_000

# Where career-ops looks for CLIs beyond PATH (clis.ts): ~/.local/bin,
# ~/.npm-global/bin, ~/.bun/bin, plus the npm global bin on Windows.
_COMMON_CLAUDE_DIRS: tuple[str, ...] = (
    "~/.local/bin",
    "~/.npm-global/bin",
    "~/.bun/bin",
)


class ClaudeError(RuntimeError):
    """A headless ``claude`` run failed."""


class ClaudeNotFoundError(ClaudeError):
    """The ``claude`` binary was not found — install Claude Code and log in."""


class ClaudeTimeoutError(ClaudeError):
    """The ``claude`` run was killed at its timeout; retryable."""


@dataclass
class ClaudeResult:
    """One finished headless ``claude`` spawn, mapped from stream-json."""

    text: str
    is_error: bool = False
    cost_usd: float | None = None
    duration_ms: int | None = None
    session_id: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)
    model: str | None = None

    @property
    def input_tokens(self) -> int | None:
        value = self.usage.get("input_tokens")
        return value if isinstance(value, int) else None

    @property
    def output_tokens(self) -> int | None:
        value = self.usage.get("output_tokens")
        return value if isinstance(value, int) else None

    @property
    def total_tokens(self) -> int | None:
        if self.input_tokens is None or self.output_tokens is None:
            return None
        return self.input_tokens + self.output_tokens


def find_claude() -> str | None:
    """Find the ``claude`` binary: PATH (honouring PATHEXT on Windows), then
    the common install folders. Returns the path, or ``None``."""
    found = shutil.which("claude")
    if found:
        return found
    exts = (".exe", ".cmd", ".bat") if sys.platform == "win32" else ("",)
    for raw_dir in _COMMON_CLAUDE_DIRS:
        directory = Path(raw_dir).expanduser()
        for ext in exts:
            candidate = directory / f"claude{ext}"
            if candidate.is_file():
                return str(candidate)
    return None


_CMD_TARGET_RE = re.compile(r'"%dp0%\\([^"]+)"')


def resolve_launch_target(binary: str, args: list[str]) -> tuple[str, list[str]]:
    """Resolve a Windows npm ``.cmd`` / ``.bat`` shim to the real program.

    ``spawn`` cannot run a ``.cmd`` without a shell, and a shell would
    re-interpret the prompt text — so read the shim, find the real
    ``.exe`` / ``.js`` it points to, and run that directly (a ``.js``
    target runs under the current Python process's sibling ``node`` via
    the ``node`` on PATH, matching ``claude-run.mjs`` which uses
    ``process.execPath``; here the Node binary is located the same way).
    Non-Windows platforms and non-shim binaries pass through unchanged.
    """
    # mypy evaluates sys.platform for the current platform, so a literal
    # comparison here makes the Windows branch unreachable in its eyes;
    # go through a variable so both branches stay live.
    is_windows_shim = sys.platform == "win32" and binary.lower().endswith((".cmd", ".bat"))
    if not is_windows_shim:
        return binary, args
    try:
        shim = Path(binary).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ClaudeError(f"cannot read claude launcher {binary}: {exc}") from exc
    targets = [str(Path(binary).parent / match.group(1)) for match in _CMD_TARGET_RE.finditer(shim)]
    target = next(
        (
            t
            for t in reversed(targets)
            if t.lower().endswith((".exe", ".js", ".cjs", ".mjs")) and Path(t).is_file()
        ),
        None,
    )
    if target is None:
        raise ClaudeError(
            f"can't resolve what {binary} launches; run claude from a native install instead"
        )
    if target.lower().endswith(".exe"):
        return target, args
    node = shutil.which("node")
    if node is None:
        raise ClaudeError(f"claude shim {binary} points at {target} but no node was found")
    return node, [target, *args]


def parse_stream_json_lines(lines: list[str]) -> tuple[list[str], dict[str, Any] | None]:
    """Pure stream-json parser: ``text_delta`` chunks + the ``result`` event.

    Kept pure (no subprocess) so it is unit-testable without a binary.
    Malformed lines are skipped, as in ``claude-run.mjs`` — a truncated
    line is a transport glitch, not a finding.
    """
    text_parts: list[str] = []
    result: dict[str, Any] | None = None
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        if event.get("type") == "stream_event":
            inner = event.get("event") or {}
            delta = inner.get("delta") or {}
            if inner.get("type") == "content_block_delta" and delta.get("type") == "text_delta":
                text = delta.get("text")
                if isinstance(text, str):
                    text_parts.append(text)
        elif event.get("type") == "result":
            result = event
    return text_parts, result


_RESUME_FAILURE_HINTS: tuple[str, ...] = (
    "resume",
    "session not found",
    "unknown session",
    "session expired",
    "no session",
    "does not exist",
)


def _looks_like_resume_failure(text: str) -> bool:
    """Heuristic: does this error text blame resuming the session?

    Used only to decide whether a failed ``--resume`` spawn is worth
    one retry without it. It is a heuristic because the binary's exact
    wording varies by version; a miss just means the retry does not
    happen and the original error stands.
    """
    lowered = (text or "").lower()
    return any(hint in lowered for hint in _RESUME_FAILURE_HINTS)


async def run_claude(
    prompt: str,
    *,
    tools: list[str],
    model: str | None = None,
    cwd: str | Path | None = None,
    timeout_s: float = 300.0,
    prompt_via: Literal["stdin", "argv"] = "stdin",
    on_text: Callable[[str], Awaitable[None] | None] | None = None,
    env: dict[str, str] | None = None,
    resume_session_id: str | None = None,
    persist_session: bool = True,
) -> ClaudeResult:
    """Run one prompt through headless Claude Code and return its result.

    This is the spawn primitive; :func:`_run_claude_once` does the work.
    When ``resume_session_id`` is set and the spawn fails because the
    session cannot be resumed, it is retried exactly once without it —
    the agent then continues from the loop's re-fed context.

    See :func:`_run_claude_once` for the arguments.
    """
    try:
        result = await _run_claude_once(
            prompt,
            tools=tools,
            model=model,
            cwd=cwd,
            timeout_s=timeout_s,
            prompt_via=prompt_via,
            on_text=on_text,
            env=env,
            resume_session_id=resume_session_id,
            persist_session=persist_session,
        )
    except ClaudeError as exc:
        if resume_session_id and _looks_like_resume_failure(str(exc)):
            logger.warning(
                "claude --resume %s failed (%s); retrying once without resume",
                resume_session_id,
                exc,
            )
            return await _run_claude_once(
                prompt,
                tools=tools,
                model=model,
                cwd=cwd,
                timeout_s=timeout_s,
                prompt_via=prompt_via,
                on_text=on_text,
                env=env,
                resume_session_id=None,
                persist_session=persist_session,
            )
        raise
    if resume_session_id and result.is_error and _looks_like_resume_failure(result.text):
        logger.warning(
            "claude --resume %s returned an error result (%s); retrying once without resume",
            resume_session_id,
            result.text[:200],
        )
        return await _run_claude_once(
            prompt,
            tools=tools,
            model=model,
            cwd=cwd,
            timeout_s=timeout_s,
            prompt_via=prompt_via,
            on_text=on_text,
            env=env,
            resume_session_id=None,
            persist_session=persist_session,
        )
    return result


def _build_claude_args(
    prompt: str,
    *,
    tools: list[str],
    model: str | None = None,
    prompt_via: Literal["stdin", "argv"] = "stdin",
    resume_session_id: str | None = None,
    persist_session: bool = True,
) -> list[str]:
    """The ``claude`` argv for one spawn. On ``prompt_via="argv"`` the
    prompt is argument 1 (after ``-p``); on stdin delivery it is not an
    argument at all. Rejects an over-long argv prompt on Windows,
    exactly like ``claude-run.mjs``."""
    if (
        prompt_via == "argv"
        and sys.platform == "win32"
        and len(prompt) > _WINDOWS_ARGV_PROMPT_LIMIT
    ):
        raise ValueError(
            f"prompt is {len(prompt)} characters, over the Windows command-line "
            "limit — deliver it via stdin (prompt_via='stdin')"
        )
    args = ["-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages"]
    if prompt_via == "argv":
        args.insert(1, prompt)
    args.extend(["--tools", ",".join(tools)])
    if model:
        args.extend(["--model", model])
    if resume_session_id:
        args.extend(["--resume", resume_session_id])
    if not persist_session:
        args.append("--no-session-persistence")
    return args


async def _read_claude_stream(
    stdout: asyncio.StreamReader,
    stderr: asyncio.StreamReader,
    on_text: Callable[[str], Awaitable[None] | None] | None,
) -> tuple[list[str], str]:
    """Read a spawn's stdout lines and stderr tail; stream text deltas out.

    Module-level (not nested in ``_run_claude_once``): the spawn function
    already has too many statements, and the reader only needs the two
    streams plus the callback.
    """
    lines: list[str] = []
    stderr_parts: list[str] = []
    buffer = ""

    async def _drain_stderr() -> None:
        while True:
            chunk = await stderr.read(4096)
            if not chunk:
                return
            stderr_parts.append(chunk.decode("utf-8", errors="replace"))

    stderr_task = asyncio.create_task(_drain_stderr())
    try:
        while True:
            chunk = await stdout.read(65536)
            if not chunk:
                break
            buffer += chunk.decode("utf-8", errors="replace")
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                lines.append(line)
                # Stream text out as it arrives, like claude-run.mjs.
                try:
                    event = json.loads(line.strip()) if line.strip() else None
                except json.JSONDecodeError:
                    event = None
                if isinstance(event, dict) and event.get("type") == "stream_event":
                    inner = event.get("event") or {}
                    delta = inner.get("delta") or {}
                    if (
                        inner.get("type") == "content_block_delta"
                        and delta.get("type") == "text_delta"
                        and isinstance(delta.get("text"), str)
                        and on_text is not None
                    ):
                        maybe_awaitable = on_text(delta["text"])
                        # inspect, not asyncio: asyncio has no isawaitable
                        # attribute (AttributeError at runtime when the
                        # callback returns an awaitable).
                        if inspect.isawaitable(maybe_awaitable):
                            await maybe_awaitable
        if buffer.strip():
            lines.append(buffer)
    finally:
        await stderr_task
    stderr_text = "".join(stderr_parts)[-4000:]
    return lines, stderr_text


async def _run_claude_once(
    prompt: str,
    *,
    tools: list[str],
    model: str | None = None,
    cwd: str | Path | None = None,
    timeout_s: float = 300.0,
    prompt_via: Literal["stdin", "argv"] = "stdin",
    on_text: Callable[[str], Awaitable[None] | None] | None = None,
    env: dict[str, str] | None = None,
    resume_session_id: str | None = None,
    persist_session: bool = True,
) -> ClaudeResult:
    """One ``claude`` spawn. See :func:`run_claude` for the contract.

    Args:
        prompt: The full prompt (system instructions + task + contract).
            Delivered via stdin by default; see ``prompt_via``.
        tools: Strict ``--tools`` allow-list (required, never empty).
            These are the *only* tools that exist for the run.
        model: ``--model`` id, or ``None`` for the binary's default.
        cwd: Working directory for the child (the scan workspace on the
            host). ``Read`` / ``Glob`` / ``Grep`` are confined to it by
            the prompt contract; ``Bash`` runs inside the sandbox
            container through the broker (see ``sandbox_bash.py``).
        timeout_s: Kill the child after this many seconds.
        prompt_via: ``"stdin"`` (default) writes the prompt to the
            child's stdin and closes it; ``"argv"`` passes it with ``-p``
            like ``claude-run.mjs`` and rejects prompts over 30,000 chars
            on Windows.
        on_text: Called with each streamed ``text_delta`` chunk.
        env: Extra environment for the child, merged over ``os.environ``
            (which is inherited, so the binary finds its own login).
        resume_session_id: ``--resume`` this Claude session, continuing
            its transcript. ``None`` starts a fresh session.
        persist_session: When False, pass ``--no-session-persistence``
            (preflight only — a resumed session must have been persisted).

    Raises:
        ClaudeNotFoundError: no ``claude`` binary.
        ClaudeTimeoutError: killed at ``timeout_s`` (retryable).
        ClaudeError: the child exited without a ``result`` event.
    """
    if not tools:
        raise ValueError("run_claude requires a non-empty --tools allow-list")
    binary = find_claude()
    if binary is None:
        raise ClaudeNotFoundError("claude not found on PATH — install Claude Code and log in first")
    args = _build_claude_args(
        prompt,
        tools=tools,
        model=model,
        prompt_via=prompt_via,
        resume_session_id=resume_session_id,
        persist_session=persist_session,
    )
    command, argv = resolve_launch_target(binary, args)

    child_env = dict(os.environ)
    if env:
        child_env.update(env)

    kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd is not None else None,
        "env": child_env,
        "stdin": asyncio.subprocess.PIPE,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True

    try:
        proc = await asyncio.create_subprocess_exec(command, *argv, **kwargs)
    except OSError as exc:
        raise ClaudeError(f"could not start claude ({command}): {exc}") from exc

    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    # Narrowed once here: the nested readers below cannot see the assert's
    # narrowing, so they use these locals instead of proc.stdin/stdout/stderr.
    stdin = proc.stdin
    stdout = proc.stdout
    stderr = proc.stderr

    async def _feed_stdin() -> None:
        # stdin closed: the prompt is the whole input, and an open pipe can
        # stall a headless run (same reason career-ops closes stdin).
        if prompt_via == "stdin":
            stdin.write(prompt.encode("utf-8"))
        await stdin.drain()
        stdin.close()

    try:
        _, (lines, stderr_text) = await asyncio.wait_for(
            asyncio.gather(_feed_stdin(), _read_claude_stream(stdout, stderr, on_text)),
            timeout=timeout_s,
        )
        await proc.wait()
    except TimeoutError:
        _kill_process_group(proc)
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(proc.wait(), timeout=10)
        raise ClaudeTimeoutError(
            f"claude run killed after {timeout_s:.0f}s without finishing"
        ) from None
    except asyncio.CancelledError:
        _kill_process_group(proc)
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(proc.wait(), timeout=10)
        raise

    _text_parts, result_event = parse_stream_json_lines(lines)
    if result_event is None:
        raise ClaudeError(
            f"claude exited ({proc.returncode}) without a result event. {stderr_text.strip()}"
        )
    usage = result_event.get("usage")
    return ClaudeResult(
        text="".join(_text_parts) or str(result_event.get("result") or ""),
        is_error=bool(result_event.get("is_error")),
        cost_usd=_as_float(result_event.get("total_cost_usd")),
        duration_ms=_as_int(result_event.get("duration_ms")),
        session_id=_as_str(result_event.get("session_id")),
        usage=usage if isinstance(usage, dict) else {},
        model=_as_str(result_event.get("model")),
    )


def _kill_process_group(proc: asyncio.subprocess.Process) -> None:
    """Terminate the child and, on POSIX, its process group (no orphans)."""
    try:
        if sys.platform == "win32":
            proc.terminate()
        elif proc.pid is not None:
            os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        logger.debug("claude child already gone when killing", exc_info=True)


def _as_float(value: Any) -> float | None:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _as_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _as_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


async def preflight(
    *,
    tools: list[str] | None = None,
    timeout_s: float = 60.0,
    cwd: str | Path | None = None,
) -> ClaudeResult:
    """Preflight probe: ``claude`` answers ``pong`` under the read-only
    allow-list. Run before any scan work; fail fast when the binary is
    missing, not logged in, or the allow-list is broken. The probe never
    persists a session (``persist_session=False``)."""
    result = await run_claude(
        "Reply with exactly the word: pong",
        tools=list(tools) if tools else ["Read", "Glob", "Grep"],
        timeout_s=timeout_s,
        cwd=cwd,
        persist_session=False,
    )
    if result.is_error or result.text.strip() != "pong":
        raise ClaudeError(
            f"claude preflight failed: expected exactly 'pong', got "
            f"{result.text.strip()!r} (is_error={result.is_error})"
        )
    return result
