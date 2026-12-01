"""Resume state for Claude Code scans — one record per agent.

A Claude agent's conversation lives in a Claude Code session (a
transcript under ``~/.claude/projects/``), addressed by the ``session_id``
the ``result`` event returns. This module persists, per agent, the
session id to ``--resume`` plus the bookkeeping a resumed agent needs
to continue where it left off (spawn count, spend so far, findings
filed, its task and skills). It is the Claude equivalent of the SDK
path's ``agents.json`` + ``agents.db``: the coordinator snapshot
restores the graph, this file restores the Claude sessions.

The file lives in the run's state dir (``runtime_state_dir(run_dir)``)
as ``claude_resume.json`` and is rewritten after every spawn, so a
scan interrupted mid-turn still has the last good session id. Writes
are atomic (temp file + replace), like the coordinator snapshot.

What resume does, and what it does not:

- On a resumed scan, each agent's first spawn passes
  ``--resume <session_id>`` (see :mod:`strix.claude_code.runner`), so
  the model gets its full prior transcript — tool calls, reasoning,
  and all — not just the summary the loop re-feeds. Later spawns keep
  resuming the same session, so one agent has one Claude session for
  its whole life, like one SDK session per agent.
- If ``--resume`` fails (the session is gone, or the installed Claude
  Code version cannot resume a ``-p`` run), the runner retries the
  spawn once without it. The agent then continues from the loop's
  re-fed context (task, envelope outcomes, mailbox) — coherent, but
  without the transcript. That fallback is the reason the loop re-feeds
  context every turn instead of trusting the session alone.
- Spawn and cost counters carry over, so a resumed agent cannot evade
  the spawn cap or the budget by being resumed.
- A record is only as good as its last spawn: an agent that never
  finished a spawn has no session id, and resumes fresh with its task.
  A scan from before this file existed resumes the same way.
"""

from __future__ import annotations

import json
import logging
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

RESUME_FILENAME = "claude_resume.json"
RESUME_VERSION = 1


@dataclass
class ResumeRecord:
    """One agent's resumable Claude state."""

    agent_id: str
    name: str = ""
    task: str = ""
    skills: list[str] = field(default_factory=list)
    is_root: bool = False
    phase: str = "recon"
    session_id: str | None = None
    spawns: int = 0
    total_cost_usd: float = 0.0
    findings_filed: list[str] = field(default_factory=list)
    updated_at: str = ""

    def touch(self) -> None:
        self.updated_at = datetime.now(UTC).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, agent_id: str, raw: Any) -> ResumeRecord:
        data = raw if isinstance(raw, dict) else {}
        skills = data.get("skills") or []
        findings = data.get("findings_filed") or []
        return cls(
            agent_id=agent_id,
            name=str(data.get("name") or ""),
            task=str(data.get("task") or ""),
            skills=[str(s) for s in skills if isinstance(s, str)],
            is_root=bool(data.get("is_root", False)),
            phase=str(data.get("phase") or "recon"),
            session_id=str(data["session_id"]) if data.get("session_id") else None,
            spawns=int(data.get("spawns") or 0),
            total_cost_usd=float(data.get("total_cost_usd") or 0.0),
            findings_filed=[str(f) for f in findings if isinstance(f, str)],
            updated_at=str(data.get("updated_at") or ""),
        )


class ClaudeResumeStore:
    """Atomic JSON store for per-agent resume records."""

    def __init__(self, state_dir: str | Path) -> None:
        self._path = Path(state_dir) / RESUME_FILENAME
        self._records: dict[str, ResumeRecord] = {}

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> dict[str, ResumeRecord]:
        """Read the store from disk (empty when absent or unreadable)."""
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            if self._path.exists():
                logger.warning("claude resume state unreadable (%s); starting fresh", exc)
            self._records = {}
            return self._records
        agents = raw.get("agents") if isinstance(raw, dict) else None
        records: dict[str, ResumeRecord] = {}
        if isinstance(agents, dict):
            for agent_id, data in agents.items():
                if isinstance(agent_id, str) and agent_id:
                    records[agent_id] = ResumeRecord.from_dict(agent_id, data)
        self._records = records
        return self._records

    def get(self, agent_id: str) -> ResumeRecord | None:
        return self._records.get(agent_id)

    def record(self, record: ResumeRecord) -> None:
        """Update one agent's record in memory and persist the store."""
        record.touch()
        self._records[record.agent_id] = record
        self.save()

    def save(self) -> None:
        """Write the store atomically (temp file + replace)."""
        payload = {
            "version": RESUME_VERSION,
            "agents": {aid: rec.to_dict() for aid, rec in self._records.items()},
        }
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(self._path.parent),
                prefix=f".{self._path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp.write(json.dumps(payload, ensure_ascii=False, default=str))
                tmp_path = Path(tmp.name)
            tmp_path.replace(self._path)
        except Exception:
            logger.exception("claude resume state could not be saved to %s", self._path)


def load_resume_store(state_dir: str | Path) -> ClaudeResumeStore:
    """Open the resume store for a run dir's state dir, loading it."""
    store = ClaudeResumeStore(state_dir)
    store.load()
    return store
