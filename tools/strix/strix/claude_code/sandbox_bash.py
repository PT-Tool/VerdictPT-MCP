"""Sandbox Bash broker — Claude's Bash tool, redirected into the container.

Why this exists: Claude Code's Bash tool runs the shell named by
``CLAUDE_CODE_SHELL`` (then ``$SHELL``, then a bash/zsh fallback) on the
host the ``claude`` process runs on. Strix's sandbox is a Docker
container, so a bare ``Bash`` in ``--tools`` would execute on the host
and break the sandbox model. The broker closes that gap:

1. The broker writes a copy of :mod:`strix.claude_code.sandbox_bash_shim`
   (named ``strix-sandbox-bash``, so the path contains ``bash``) into a
   run-private directory and points ``CLAUDE_CODE_SHELL`` at it for every
   ``claude`` spawn. The shim is the *only* shell Claude can reach: the
   shim directory is prepended to the spawn's ``PATH`` as well, and
   ``SHELL`` is set to the shim.
2. The shim never executes anything. It forwards the invocation (argv,
   cwd, a best-effort stdin snapshot, an env allow-list) to the broker
   over a local socket and returns the broker's stdout/stderr/exit code.
3. The broker — the only process that runs commands — executes them via
   the scan's sandbox session (``session.exec``), i.e. inside the
   container, never on the host. It translates the host working directory
   and host paths into container paths, enforces the action-approval
   guard (the same ``exec_command`` check the SDK shell tools go
   through), a per-command timeout, a concurrency bound, and an output
   cap.

Security properties, stated plainly:

- The broker never runs anything on the host. The only host-side code
  that runs is the shim, which only forwards bytes to the socket.
- The socket lives in a ``0700`` run-private directory (Unix socket on
  POSIX; loopback TCP with a per-run random token on Windows). Only the
  user running the scan can connect; the token stops other local
  processes on Windows.
- A command the agent runs inside the container is still a command the
  agent chose — the container is the boundary, exactly as it is for the
  SDK's ``exec_command``. Nothing here widens what the container can do.
- ``Bash`` is only added to ``--tools`` while a broker is up *and* its
  probe passed. If the sandbox is down, or the probe fails, the scan
  continues read-only and the agent is told so.

Limits (also in README.md):

- No interactive shell (no TTY through the broker; ``bash -i`` is
  rejected by the shim). Long-running commands are bounded by the
  per-command timeout; background daemons are not supported — the exec
  waits for the command to exit.
- Stdin is best-effort: only bytes already waiting when the shim starts
  are forwarded (Claude Code's Bash tool does not provide stdin), via a
  temporary file in the container.
- The container's bash is non-login: ``-l`` / ``--login`` flags are
  accepted and ignored, and login-shell profiles are not read.
- Env inside the container is an allow-list (``TERM``, ``LANG``,
  ``LC_*``); the container's own ``PATH``/``HOME`` are used, never the
  host's.
- Host paths outside the mounted workspace have no meaning in the
  container: the broker translates paths under the mounted workdir and
  leaves anything else unchanged, and tells the agent when it fell back
  to the container workdir.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import io
import json
import logging
import os
import secrets
import shlex
import shutil
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

logger = logging.getLogger(__name__)

# Per-command timeout for one Bash call inside the container.
DEFAULT_BASH_TIMEOUT_S = 120.0
_MAX_BASH_TIMEOUT_S = 600.0
# Output cap per stream, so one chatty command cannot flood the agent.
MAX_BASH_OUTPUT_BYTES = 256 * 1024
# Concurrent container execs from Bash calls (the session has its own
# concurrency limits too; this keeps Bash from monopolising it).
MAX_CONCURRENT_BASH = 4
# One request line, including a base64 stdin snapshot (capped at 64 KiB).
_MAX_REQUEST_BYTES = 512 * 1024

_SHIM_SOURCE_NAME = "sandbox_bash_shim.py"
SHIM_NAME = "strix-sandbox-bash"
_SHIM_DIR_NAME = "claude-shim"
_SOCKET_NAME = "bash.sock"

# Env vars the shim forwards into the container, allow-list only.
FORWARDED_ENV_VARS: tuple[str, ...] = ("TERM", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES")

# Exit codes the shim/broker use (GNU timeout's 124 for a timeout, 127
# for "cannot run this at all", mirroring the shell's own conventions).
EXIT_TIMEOUT = 124
EXIT_UNAVAILABLE = 127


@dataclass
class BashResult:
    """One container-side Bash execution, as the shim reports it."""

    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    timed_out: bool = False
    note: str | None = None

    def to_response(self) -> dict[str, Any]:
        return {
            "stdout": self.stdout,
            "stderr": self.stderr,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "note": self.note,
        }


@dataclass
class BashRequest:
    """One parsed shim request (validated; see :func:`validate_bash_request`)."""

    command: str | None = None
    extra_args: list[str] = field(default_factory=list)
    argv: list[str] = field(default_factory=list)
    cwd: str = ""
    stdin_bytes: bytes | None = None
    env: dict[str, str] = field(default_factory=dict)
    timeout_s: float = DEFAULT_BASH_TIMEOUT_S

    def __post_init__(self) -> None:
        # Defense in depth: no construction path may smuggle an unclamped
        # timeout into an exec. validate_bash_request clamps first; this
        # catches direct constructions (broker.execute, probes).
        self.timeout_s = min(max(float(self.timeout_s), 1.0), _MAX_BASH_TIMEOUT_S)


def translate_host_path(path: str, mappings: Sequence[tuple[str, str]]) -> str:
    """Map a host path into the container via the longest matching prefix.

    ``mappings`` is ``(host_prefix, container_prefix)`` pairs, e.g. the
    mounted workdir ``/home/user/repo`` -> ``/workspace``. Absolute host
    paths under a mapping are rewritten; anything else is returned
    unchanged (it has no meaning in the container, and the caller notes
    the fallback instead of guessing).
    """
    if not path or not Path(path).is_absolute():
        return path
    normalized = os.path.normpath(path)
    best: tuple[str, str] | None = None
    for host_prefix, container_prefix in mappings:
        host = os.path.normpath(host_prefix)
        if (
            os.path.normcase(normalized) == os.path.normcase(host)
            or os.path.normcase(normalized).startswith(os.path.normcase(host) + os.sep)
        ) and (best is None or len(host) > len(os.path.normpath(best[0]))):
            best = (host, container_prefix)
    if best is None:
        return path
    host, container_prefix = best
    rest = normalized[len(host) :].lstrip(os.sep)
    return f"{container_prefix.rstrip('/')}/{rest}" if rest else container_prefix


def translate_argv_paths(argv: Sequence[str], mappings: Sequence[tuple[str, str]]) -> list[str]:
    """Translate absolute host paths inside an argv, element by element."""
    return [translate_host_path(arg, mappings) for arg in argv]


def forwarded_env(env: Mapping[str, str]) -> dict[str, str]:
    """The env allow-list for the container, re-applied broker-side."""
    return {name: env[name] for name in FORWARDED_ENV_VARS if env.get(name)}


def build_container_command(
    *,
    command: str | None,
    extra_args: Sequence[str],
    argv: Sequence[str],
    container_cwd: str,
    env: Mapping[str, str],
    stdin_path: str | None = None,
) -> list[str]:
    """Build the container-side argv for one Bash invocation.

    Everything runs through one container ``bash -c``: the ``cd`` to the
    container workdir is prepended (harmless when the command cds
    itself), ``env`` sets the allow-listed variables, and a ``-c``
    command keeps its ``$0``/positional parameters. Non-``-c`` invocations
    (``bash script.sh``) become ``exec bash <args>`` inside that shell.
    """
    if command is not None:
        inner = command
        tail = ["strix-sandbox-bash", *extra_args]
    elif argv:
        inner = "exec bash " + shlex.join([str(a) for a in argv])
        tail = []
    else:
        inner = "exec bash"
        tail = []
    inner = f"cd {shlex.quote(container_cwd)} && {inner}"
    if stdin_path:
        inner += f" < {shlex.quote(stdin_path)}"
    prefix: list[str] = ["env", *(f"{k}={v}" for k, v in sorted(env.items()))] if env else []
    return [*prefix, "bash", "-c", inner, *tail]


def _require_str_list(value: Any, name: str) -> list[str]:
    """A request field as a list of strings; raises ``ValueError`` if not."""
    if not isinstance(value, list) or not all(isinstance(a, str) for a in value):
        raise ValueError(f"bash request {name!r} must be a list of strings")
    return list(value)


def _decode_bash_stdin(stdin_b64: Any) -> bytes | None:
    """A base64 stdin snapshot as bytes; raises ``ValueError`` if malformed."""
    if stdin_b64 is None:
        return None
    if not isinstance(stdin_b64, str):
        # ValueError is the validation-error contract; the tests pin it.
        raise ValueError("bash request 'stdin_b64' must be a base64 string or null")  # noqa: TRY004
    try:
        stdin_bytes = base64.b64decode(stdin_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("bash request 'stdin_b64' is not valid base64") from exc
    if len(stdin_bytes) > 64 * 1024:
        raise ValueError("bash request stdin exceeds 64 KiB")
    return stdin_bytes


def _validate_bash_env(env: Any) -> dict[str, str]:
    """A request env object, re-filtered to the allow-list; raises
    ``ValueError`` if it is not an object of strings."""
    raw_env = env or {}
    if not isinstance(raw_env, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in raw_env.items()
    ):
        raise ValueError("bash request 'env' must be an object of strings")
    return forwarded_env(raw_env)


def _clamp_bash_timeout(raw_timeout: Any) -> float:
    """A request timeout in seconds, clamped to [1, 600].

    A missing timeout defaults to 120s, but an explicit 0 is a value,
    not a missing one: it clamps to the 1s minimum instead of silently
    becoming the default. (``raw.get("timeout_s") or DEFAULT`` treated
    0 as missing, so a 0s timeout became 120s.)
    """
    if raw_timeout is None:
        return DEFAULT_BASH_TIMEOUT_S
    try:
        timeout_s = float(raw_timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("bash request 'timeout_s' must be a number") from exc
    return min(max(timeout_s, 1.0), _MAX_BASH_TIMEOUT_S)


def validate_bash_request(raw: Any) -> BashRequest:
    """Validate one shim request object; raises ``ValueError`` if malformed."""
    if not isinstance(raw, dict):
        # ValueError is the validation-error contract; the tests pin it.
        raise ValueError("bash request must be a JSON object")  # noqa: TRY004
    command = raw.get("command")
    if command is not None and not isinstance(command, str):
        raise ValueError("bash request 'command' must be a string or null")
    extra_args = _require_str_list(raw.get("extra_args") or [], "extra_args")
    argv = _require_str_list(raw.get("argv") or [], "argv")
    if command is None and not argv:
        raise ValueError("bash request has neither a -c command nor argv")
    cwd = raw.get("cwd") or ""
    if not isinstance(cwd, str):
        # ValueError is the validation-error contract for malformed requests.
        raise ValueError("bash request 'cwd' must be a string")  # noqa: TRY004
    return BashRequest(
        command=command,
        extra_args=extra_args,
        argv=argv,
        cwd=cwd,
        stdin_bytes=_decode_bash_stdin(raw.get("stdin_b64")),
        env=_validate_bash_env(raw.get("env")),
        timeout_s=_clamp_bash_timeout(raw.get("timeout_s")),
    )


def path_mappings_from_scan(
    scan_config: Mapping[str, Any],
    local_sources: Sequence[Mapping[str, Any]] | None,
) -> list[tuple[str, str]]:
    """Host -> container path mappings for the broker.

    The mounted workdir (``workspace_mount``) lands at
    ``/workspace/<workspace_subdir>``; each local source lands at
    ``/workspace/<its workspace_subdir>``. See
    ``strix.runtime.session_manager.create_or_reuse``.
    """
    mappings: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(host: str | None, subdir: str | None) -> None:
        if not host:
            return
        host_norm = os.path.normpath(str(host))
        if host_norm in seen:
            return
        seen.add(host_norm)
        container = f"/workspace/{subdir}" if subdir else "/workspace"
        mappings.append((host_norm, container))

    _add(scan_config.get("workspace_mount"), scan_config.get("workspace_subdir"))
    for source in local_sources or []:
        _add(source.get("source_path"), source.get("workspace_subdir"))
    return mappings


def _decode_output(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    return str(value) if value is not None else ""


def _cap_output(text: str) -> tuple[str, str | None]:
    """Cap one stream; returns (text, truncation note or None)."""
    if len(text.encode("utf-8", errors="replace")) <= MAX_BASH_OUTPUT_BYTES:
        return text, None
    encoded = text.encode("utf-8", errors="replace")[:MAX_BASH_OUTPUT_BYTES]
    capped = encoded.decode("utf-8", errors="ignore")
    return capped, f"output truncated at {MAX_BASH_OUTPUT_BYTES} bytes"


def _as_exit_code(value: Any) -> int:
    """An exec result's exit code as an int; unknown becomes 1."""
    if isinstance(value, bool):
        return 1
    if isinstance(value, int):
        return value
    return 1


class SandboxBashBroker:
    """Serves shim requests by executing them in the sandbox container.

    One broker per scan, created after the sandbox is up and stopped in
    the scan's ``finally``. It holds the sandbox session (never a raw
    container id — the session is the only path into the container) and
    the run context (for the action-approval check).
    """

    def __init__(
        self,
        *,
        session: Any,
        context: dict[str, Any],
        state_dir: str | Path,
        host_workdir: str,
        container_workdir: str,
        path_mappings: Sequence[tuple[str, str]] | None = None,
        timeout_s: float = DEFAULT_BASH_TIMEOUT_S,
    ) -> None:
        self._session = session
        self._context = context
        self._state_dir = Path(state_dir)
        self._shim_dir = self._state_dir / _SHIM_DIR_NAME
        self._host_workdir = host_workdir
        self._container_workdir = container_workdir
        self._mappings = list(path_mappings or [])
        self._timeout_s = timeout_s
        self._server: asyncio.AbstractServer | None = None
        self._sock_addr: str | None = None
        self._token: str | None = None
        self._shim_path: Path | None = None
        self._probed: bool | None = None
        self._semaphore = asyncio.Semaphore(MAX_CONCURRENT_BASH)

    @property
    def shim_path(self) -> Path | None:
        return self._shim_path

    @property
    def container_workdir(self) -> str:
        """The container-side working directory Bash commands run in."""
        return self._container_workdir

    @property
    def available(self) -> bool:
        """True only after :meth:`start` and a passing :meth:`probe`."""
        return self._server is not None and self._probed is True

    @property
    def env(self) -> dict[str, str]:
        """Environment for ``claude`` spawns: the shim is the only shell."""
        if self._shim_path is None or self._sock_addr is None:
            raise RuntimeError("sandbox bash broker is not started")
        shim_dir = str(self._shim_dir)
        path = os.environ.get("PATH", "")
        merged_path = shim_dir + os.pathsep + path if path else shim_dir
        result = {
            "CLAUDE_CODE_SHELL": str(self._shim_path),
            "SHELL": str(self._shim_path),
            "STRIX_SANDBOX_BASH_SOCK": self._sock_addr,
            "STRIX_SANDBOX_BASH_TIMEOUT": str(self._timeout_s),
            "PATH": merged_path,
        }
        if self._token is not None:
            result["STRIX_SANDBOX_BASH_TOKEN"] = self._token
        return result

    async def start(self) -> None:
        """Start the broker server and write the shim. Does not probe."""
        if self._server is not None:
            return
        self._shim_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            self._shim_dir.chmod(0o700)
        source = Path(__file__).with_name(_SHIM_SOURCE_NAME).read_text(encoding="utf-8")
        if sys.platform == "win32":
            # A .cmd wrapper: the picker needs a path containing "bash",
            # and Windows cannot execute a shebang script directly.
            shim_py = self._shim_dir / f"{SHIM_NAME}.py"
            shim_py.write_text(source, encoding="utf-8")
            shim_cmd = self._shim_dir / f"{SHIM_NAME}.cmd"
            shim_cmd.write_text(
                f'@echo off\r\npython "%~dp0{SHIM_NAME}.py" %*\r\n',
                encoding="utf-8",
            )
            self._shim_path = shim_cmd
            self._token = secrets.token_hex(16)
            self._server = await asyncio.start_server(self._handle_connection, "127.0.0.1", 0)
            port = self._server.sockets[0].getsockname()[1] if self._server.sockets else 0
            self._sock_addr = f"127.0.0.1:{port}"
        else:
            self._shim_path = self._shim_dir / SHIM_NAME
            self._shim_path.write_text(source, encoding="utf-8")
            self._shim_path.chmod(0o700)
            sock_path = self._shim_dir / _SOCKET_NAME
            if sock_path.exists():
                sock_path.unlink()
            self._server = await asyncio.start_unix_server(
                self._handle_connection, path=str(sock_path)
            )
            sock_path.chmod(0o600)
            self._sock_addr = str(sock_path)
        logger.info("sandbox bash broker up (shim=%s)", self._shim_path)

    async def probe(self) -> bool:
        """Verify the container exec path end to end (no ``claude`` needed)."""
        if self._server is None:
            return False
        try:
            result = await self.execute(
                command="echo strix-bash-probe-ok",
                cwd=self._host_workdir,
                timeout_s=min(self._timeout_s, 30.0),
            )
        except Exception:
            logger.exception("sandbox bash probe failed")
            self._probed = False
            return False
        ok = result.exit_code == 0 and result.stdout.strip() == "strix-bash-probe-ok"
        self._probed = ok
        if not ok:
            logger.warning(
                "sandbox bash probe failed (exit=%s, stdout=%r, stderr=%r); "
                "Bash will not be offered this scan",
                result.exit_code,
                result.stdout[:200],
                result.stderr[:200],
            )
        return ok

    async def stop(self) -> None:
        """Stop the server and remove the shim directory (best effort)."""
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None
        with contextlib.suppress(Exception):
            shutil.rmtree(self._shim_dir, ignore_errors=True)
        self._shim_path = None
        self._sock_addr = None

    async def execute(
        self,
        *,
        command: str | None = None,
        argv: Sequence[str] | None = None,
        extra_args: Sequence[str] | None = None,
        cwd: str | None = None,
        stdin_bytes: bytes | None = None,
        env: Mapping[str, str] | None = None,
        timeout_s: float | None = None,
    ) -> BashResult:
        """Execute one Bash invocation inside the container.

        This is the broker's core: approval check, path translation,
        container exec, output caps. The socket handler validates the
        wire form and calls this; :meth:`probe` calls it directly.
        """
        request = BashRequest(
            command=command,
            extra_args=list(extra_args or []),
            argv=list(argv or []),
            cwd=cwd or self._host_workdir,
            stdin_bytes=stdin_bytes,
            env=forwarded_env(env or {}),
            timeout_s=timeout_s if timeout_s is not None else self._timeout_s,
        )
        return await self._execute(request)

    async def _execute(self, request: BashRequest) -> BashResult:
        command_display = (
            request.command if request.command is not None else "bash " + shlex.join(request.argv)
        )
        # The same approval gate the SDK's exec_command goes through.
        # Fail closed: a guard error means the command does not run.
        try:
            from agents import RunContextWrapper  # noqa: PLC0415 - SDK context shape

            # Lazy with the SDK import above: the approval check runs
            # only when a Bash call arrives, not at module load.
            from strix.core.action_approvals import check_action  # noqa: PLC0415

            blocked = await check_action(
                RunContextWrapper(context=self._context),
                "exec_command",
                {"command": command_display, "shell": "bash"},
            )
        except Exception:
            logger.exception("sandbox bash: approval check failed; refusing to run")
            return BashResult(
                stdout="",
                stderr="strix sandbox bash: the approval check failed, so the command was not run",
                exit_code=1,
                note="approval check error (fail-closed)",
            )
        if blocked is not None:
            return BashResult(
                stdout="",
                stderr=str(blocked),
                exit_code=1,
                note="blocked by action approval",
            )

        container_cwd = translate_host_path(request.cwd, self._mappings)
        note: str | None = None
        if not Path(request.cwd).is_absolute() or container_cwd == request.cwd:
            # Nothing matched (or the cwd was relative): it has no meaning
            # in the container, so fall back to the container workdir and
            # say so instead of guessing.
            container_cwd = self._container_workdir
            note = (
                f"working directory {request.cwd!r} is not inside the mounted "
                f"workspace; running in {self._container_workdir} instead"
            )
        stdin_path: str | None = None
        if request.stdin_bytes:
            stdin_path = f"{self._container_workdir}/.strix-stdin-{uuid.uuid4().hex[:8]}"
            try:
                await self._session.write(Path(stdin_path), io.BytesIO(request.stdin_bytes))
            except Exception:
                logger.exception("sandbox bash: could not stage stdin in the container")
                return BashResult(
                    stdout="",
                    stderr="strix sandbox bash: could not stage stdin in the container",
                    exit_code=EXIT_UNAVAILABLE,
                )
        container_argv = build_container_command(
            command=request.command,
            extra_args=translate_argv_paths(request.extra_args, self._mappings),
            argv=translate_argv_paths(request.argv, self._mappings),
            container_cwd=container_cwd,
            env=request.env,
            stdin_path=stdin_path,
        )
        try:
            async with self._semaphore:
                result = await self._session.exec(*container_argv, timeout=request.timeout_s)
        except TimeoutError:
            return BashResult(
                stdout="",
                stderr=f"strix sandbox bash: command timed out after {request.timeout_s:.0f}s",
                exit_code=EXIT_TIMEOUT,
                timed_out=True,
                note=note,
            )
        except Exception as exc:
            logger.exception("sandbox bash: container exec failed")
            return BashResult(
                stdout="",
                stderr=f"strix sandbox bash: the sandbox is unavailable: {exc}",
                exit_code=EXIT_UNAVAILABLE,
                note=note,
            )
        finally:
            if stdin_path:
                with contextlib.suppress(Exception):
                    await self._session.rm(Path(stdin_path))
        stdout, stdout_note = _cap_output(_decode_output(getattr(result, "stdout", "")))
        stderr, stderr_note = _cap_output(_decode_output(getattr(result, "stderr", "")))
        notes = [n for n in (note, stdout_note, stderr_note) if n]
        return BashResult(
            stdout=stdout,
            stderr=stderr,
            exit_code=_as_exit_code(getattr(result, "exit_code", None)),
            note="; ".join(notes) if notes else None,
        )

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=30.0)
            if not raw or len(raw) > _MAX_REQUEST_BYTES:
                return
            try:
                payload = json.loads(raw.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                await self._send_response(
                    writer,
                    BashResult(
                        stdout="",
                        stderr="strix sandbox bash: malformed request",
                        exit_code=EXIT_UNAVAILABLE,
                    ),
                )
                return
            if self._token is not None and payload.get("token") != self._token:
                await self._send_response(
                    writer,
                    BashResult(
                        stdout="",
                        stderr="strix sandbox bash: bad broker token",
                        exit_code=EXIT_UNAVAILABLE,
                    ),
                )
                return
            try:
                request = validate_bash_request(payload)
            except ValueError as exc:
                await self._send_response(
                    writer,
                    BashResult(stdout="", stderr=f"strix sandbox bash: {exc}", exit_code=2),
                )
                return
            result = await self._execute(request)
            await self._send_response(writer, result)
        except (TimeoutError, OSError):
            logger.debug("sandbox bash: shim connection ended early", exc_info=True)
        except Exception:
            logger.exception("sandbox bash: broker handler failed")
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    async def _send_response(self, writer: asyncio.StreamWriter, result: BashResult) -> None:
        writer.write((json.dumps(result.to_response()) + "\n").encode("utf-8"))
        await writer.drain()
