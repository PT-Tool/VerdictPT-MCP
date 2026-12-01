#!/usr/bin/env python3
"""Shim that stands in for ``bash`` in a headless ``claude`` spawn.

Claude Code's Bash tool runs the shell named by ``CLAUDE_CODE_SHELL``
(then ``$SHELL``, then a bash/zsh fallback). The Strix broker points
``CLAUDE_CODE_SHELL`` at a copy of this file, so every Bash call the
agent makes arrives here instead of a host shell.

This script NEVER executes anything itself. It only forwards the
command (argv, cwd, a best-effort stdin snapshot, and an env allow-list
selection) to the Strix sandbox-bash broker over a local socket, prints
the broker's stdout/stderr, and exits with the broker's exit code.
The broker is the only thing that runs the command, and it runs it
inside the scan's Docker sandbox container — never on the host.

Protocol (one JSON object per line over the socket):
    request:  {"argv": [...], "cwd": "...", "stdin_b64": str | null,
               "env": {...}, "timeout_s": float, "token": str | null}
    response: {"stdout": str, "stderr": str, "exit_code": int,
               "timed_out": bool, "note": str | null}

The socket address comes from ``STRIX_SANDBOX_BASH_SOCK`` (a Unix socket
path on POSIX, ``127.0.0.1:PORT`` on Windows); the token, when the broker
uses one, comes from ``STRIX_SANDBOX_BASH_TOKEN``. The timeout comes from
``STRIX_SANDBOX_BASH_TIMEOUT`` (seconds, default 120).

Stdlib only, so it runs anywhere Python 3 runs. It must stay that way:
the broker copies this file into the run directory and points
``CLAUDE_CODE_SHELL`` at the copy.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import sys
from pathlib import Path
from typing import Any


# The broker caps each stream; the response line is bounded well above that.
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_STDIN_BYTES = 64 * 1024
_DEFAULT_TIMEOUT_S = 120.0

# Env vars forwarded to the container, allow-list only. The container's
# own PATH/HOME are used, never the host's — host paths must not leak
# into the sandbox, and the container image defines its own tools.
_FORWARDED_ENV = ("TERM", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES")


def parse_shim_argv(argv: list[str]) -> dict[str, object]:
    """Split a shell invocation into the command to run in the container.

    Claude Code invokes the shell as ``<shell> -c <command>`` (possibly
    with ``-l`` / ``--login`` first, and possibly with extra arguments
    after the command string, which become ``$0``, ``$1``, ... for it).
    Anything else is passed to the container's bash verbatim.

    Returns ``{"command": str | None, "extra_args": [...], "argv": [...]}``.
    Raises ``ValueError`` on an empty or interactive invocation.
    """
    args = list(argv)
    login = False
    while args and args[0] in ("-l", "--login"):
        args.pop(0)
        login = True
    if not args:
        raise ValueError("no command given (empty bash invocation)")
    if args[0] in ("-i", "--interactive"):
        raise ValueError(
            "interactive bash is not supported in the sandbox; run a single command instead"
        )
    if "-c" in args:
        index = args.index("-c")
        if index + 1 >= len(args):
            raise ValueError("bash -c given with no command string")
        return {
            "command": args[index + 1],
            "extra_args": args[index + 2 :],
            "argv": [],
            "login": login,
        }
    return {"command": None, "extra_args": [], "argv": args, "login": login}


def _read_available_stdin() -> str | None:
    """Best-effort stdin snapshot: bytes already waiting, else nothing.

    Claude Code's Bash tool does not provide stdin, so this is normally
    empty. It must never block: a pipe the caller keeps open would hang
    the shim. On POSIX, ``select`` with a zero timeout reads only what
    is already buffered; on Windows, stdin is not forwarded at all.
    """
    try:
        import select  # noqa: PLC0415 - stdlib, POSIX-only use

        ready, _, _ = select.select([sys.stdin], [], [], 0)
        if not ready:
            return None
        data = sys.stdin.buffer.read(_MAX_STDIN_BYTES)
    except Exception:  # noqa: BLE001 - best-effort stdin snapshot; failure means no stdin.
        return None
    if not data:
        return None
    return base64.b64encode(data).decode("ascii")


def _connect(sock_addr: str, timeout_s: float) -> socket.socket:
    """Connect to the broker: Unix socket for a path, loopback TCP else."""
    sock = socket.socket(
        socket.AF_UNIX if (sock_addr.startswith("/") or os.sep in sock_addr) else socket.AF_INET,
        socket.SOCK_STREAM,
    )
    sock.settimeout(timeout_s + 10.0)
    if sock.family == socket.AF_UNIX:
        sock.connect(sock_addr)
    else:
        host, _, port = sock_addr.rpartition(":")
        sock.connect((host or "127.0.0.1", int(port)))
    return sock


def _read_broker_response(sock: socket.socket) -> dict[str, Any]:
    """Read one JSON response line from the broker.

    Raises ``OSError`` when the connection fails and ``ValueError``
    when the reply is unreadable — the caller reports both on stderr
    and exits 127, exactly as before.
    """
    chunks: list[bytes] = []
    received = 0
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
        received += len(chunk)
        if received > _MAX_RESPONSE_BYTES or b"\n" in chunk:
            break
    try:
        response = json.loads(b"".join(chunks).decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"broker sent an unreadable reply: {exc}") from exc
    if not isinstance(response, dict):
        # A protocol error, and the caller catches ValueError.
        raise ValueError("broker sent an unreadable reply")  # noqa: TRY004
    return response


def _exchange_with_broker(
    sock_addr: str, request: dict[str, Any], timeout_s: float
) -> dict[str, Any] | None:
    """Send one request to the broker and return its reply, or None.

    Connection and protocol failures are reported on stderr here; the
    caller maps None to exit code 127. Extracted from ``main`` so the
    entry point stays under the return-statement limit.
    """
    try:
        sock = _connect(sock_addr, timeout_s)
    except OSError as exc:
        sys.stderr.write(f"strix sandbox bash: cannot reach the sandbox broker: {exc}\n")
        return None
    try:
        sock.sendall((json.dumps(request) + "\n").encode("utf-8"))
        return _read_broker_response(sock)
    except OSError as exc:
        sys.stderr.write(f"strix sandbox bash: broker connection failed: {exc}\n")
        return None
    except ValueError as exc:
        sys.stderr.write(f"strix sandbox bash: {exc}\n")
        return None
    finally:
        sock.close()


def main(argv: list[str]) -> int:
    try:
        parsed = parse_shim_argv(argv)
    except ValueError as exc:
        sys.stderr.write(f"strix sandbox bash: {exc}\n")
        return 2
    sock_addr = os.environ.get("STRIX_SANDBOX_BASH_SOCK", "")
    if not sock_addr:
        sys.stderr.write(
            "strix sandbox bash: broker address is not set "
            "(STRIX_SANDBOX_BASH_SOCK); the sandbox is not up\n"
        )
        return 127
    try:
        timeout_s = float(os.environ.get("STRIX_SANDBOX_BASH_TIMEOUT", _DEFAULT_TIMEOUT_S))
    except ValueError:
        timeout_s = _DEFAULT_TIMEOUT_S
    env = {name: value for name in _FORWARDED_ENV if (value := os.environ.get(name)) is not None}
    request = {
        "argv": parsed["argv"],
        "command": parsed["command"],
        "extra_args": parsed["extra_args"],
        "cwd": str(Path.cwd()),
        "stdin_b64": _read_available_stdin(),
        "env": env,
        "timeout_s": timeout_s,
        "token": os.environ.get("STRIX_SANDBOX_BASH_TOKEN") or None,
    }
    response = _exchange_with_broker(sock_addr, request, timeout_s)
    if response is None:
        return 127
    stdout = response.get("stdout") or ""
    stderr = response.get("stderr") or ""
    note = response.get("note")
    if stdout:
        sys.stdout.buffer.write(stdout.encode("utf-8", errors="replace"))
        sys.stdout.buffer.flush()
    if note:
        sys.stderr.write(f"[strix sandbox-bash] {note}\n")
    if stderr:
        sys.stderr.buffer.write(stderr.encode("utf-8", errors="replace"))
        sys.stderr.buffer.flush()
    try:
        return int(response.get("exit_code", 127))
    except (TypeError, ValueError):
        return 127


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
