"""Shared degraded-condition recorder (P5, 2026-11-29).

Every module that catches an exception and carries on must say so. This writes
the same record format the server uses (runs/degraded.json, a list of
{"ts", "reason"} rows, deduplicated by reason), so the server's degraded status
sees failures from every module. It never raises.

A corrupt degraded.json is never silently overwritten (H2): the unreadable file
is moved aside to degraded.json.corrupt-<stamp> with its bytes intact, and the
move itself is recorded as a degraded row.
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

PIPELINE_DIR = Path(os.environ.get(
    "PIPELINE_DIR", str(Path.home() / "tools" / "verdict")))
DEGRADED_FILE = PIPELINE_DIR / "runs" / "degraded.json"


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def read_rows() -> list:
    """Current degraded rows. Read-only: a missing or unreadable file reads
    as [] and nothing is moved or written."""
    try:
        loaded = json.loads(DEGRADED_FILE.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, list) else []
    except Exception:
        return []


def _load_for_write():
    """(rows, corruption_reason). A corrupt file is preserved, never dropped."""
    if not DEGRADED_FILE.exists():
        return [], None
    try:
        loaded = json.loads(DEGRADED_FILE.read_text(encoding="utf-8"))
        if isinstance(loaded, list):
            return loaded, None
        raise ValueError("top level is not a list")
    except Exception as exc:
        kept = DEGRADED_FILE.with_name(
            DEGRADED_FILE.name + ".corrupt-" + _stamp())
        try:
            DEGRADED_FILE.replace(kept)
            where = kept.name
        except OSError:
            where = "NOT KEPT (move failed)"
        return [], ("runs/degraded.json unreadable (%s) -- original bytes "
                    "kept at %s" % (type(exc).__name__, where))


def note(component: str, exc=None, detail: str = "") -> None:
    """Record that `component` hit an error it recovered from. Never raises.

    A missing file is NOT a degraded condition: optional state files are
    legitimately absent (no session yet, shared creds replaced by per-target
    files). Only corrupt, unreadable or write-failed state is recorded."""
    if isinstance(exc, FileNotFoundError):
        return
    try:
        reason = "%s: %s%s" % (component,
                               ("%s" % exc) if exc is not None else "failed",
                               (" (%s)" % detail) if detail else "")
        DEGRADED_FILE.parent.mkdir(parents=True, exist_ok=True)
        rows, corruption = _load_for_write()
        rows = list(rows)
        now = datetime.now(timezone.utc).isoformat()
        for r in [corruption, reason]:
            if r and not any(isinstance(x, dict) and x.get("reason") == r
                             for x in rows):
                rows.append({"ts": now, "reason": r})
        DEGRADED_FILE.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    except Exception as _write_exc:
        # Recording must never take the caller down, but a failed record is never
        # silent either (MEDIUM 11): keep a fallback line and say so on stderr.
        _line = json.dumps({"ts": datetime.now(timezone.utc).isoformat(),
                            "component": component, "detail": detail,
                            "error": str(_write_exc)})
        try:
            DEGRADED_FILE.parent.mkdir(parents=True, exist_ok=True)
            with open(DEGRADED_FILE.with_name("degraded.fallback.log"), "a",
                      encoding="utf-8") as _fh:
                _fh.write(_line + "\n")
        except Exception:
            pass
        import sys as _sys
        _sys.stderr.write("verdict: degraded record not written: %s\n" % _line)
