#!/usr/bin/env python3
"""
Unified MCP server for Verdict, the human-in-the-loop pentest pipeline.

One MCP server that wraps ALL tools behind ONE MCP tool per pipeline
stage (22 tools: verdict_status, get_findings, add/remove_scope_target,
redamon_recon, redamon_recon_status, deepeye_scan, pentagi_sweep,
shannon_whitebox, strix_validate, import_validated_findings,
redamon_triage, redamon_fixpr, triage_findings, draft_fixpr,
hexstrike_tool, deterministic_probe, generate_report, mark_stage_done,
mark_stage_na, plus maintenance tools disk_status and
prune_build_cache), so a console connects to a single MCP entry and the AI
drives everything through it.
The server NEVER asks any tool for an API key: it auto-detects the
connected console (Claude Code / OpenCode / Command Code / Antigravity)
from the MCP initialize clientInfo (parent process as fallback,
"unknown" when neither identifies it) and accepts any of them with no
extra config and no model-specific code path -- the console's own
login/session is the brain (career-ops pattern). It starts and serves
all tools with zero keys configured and no console/model present; a
disconnect/reconnect needs no restart.

Human-in-the-loop is enforced twice:
  1. OpenCode is configured (opencode.json / AGENTS.md) to ASK before
     calling any MCP tool.
  2. This server itself refuses to execute anything destructive unless the
     caller passes approved=True. A call with approved=False (the default)
     returns a PROPOSAL only -- what would run, exact command, scope -- and
     logs it to approvals.log. Nothing runs until a human has read the
     proposal and the caller re-issues the call with approved=True.

  3. Stage order is enforced in code (2026-11-27): stages run
     A→B→C→D→E→F→G→R and a stage may execute only when every earlier
     stage is done or na (stages_state.json). The console asked for
     this after it skipped Stage C and jumped to Stage E on the DVWA
     run -- a doc rule in AGENTS.md alone does not bind a running
     session. The PROPOSAL path (approved=False) is never blocked;
     only execution is gated. Console-driven stages (C sweep, E
     validation, F/G manual work) are recorded done with
     mark_stage_done, and a stage that cannot apply is recorded N/A
     with mark_stage_na and a reason -- both human-approved, proposal
     first. A scope replace starts a new run, so it resets the stage
     state to all-pending for the new target.

Other rules enforced here:
  * Scope check: the target must appear in ~/tools/verdict/scope.txt
    before anything runs. Empty scope file = nothing runs. The trainer
    adds a target from OpenCode chat with the add_scope_target MCP tool
    (proposal first, approved=true to write it) — never add a target
    the trainer did not name. REPLACE RULE (2026-11-27): scope.txt holds
    ONLY the current target. Adding a new target REMOVES every existing
    entry first, so a stale TryHackMe IP (which may later belong to
    someone else's lab) never lingers. remove_scope_target clears one
    entry when a lab ends with no replacement.
  * One tool stack at a time: a lock file (~/tools/verdict/.running)
    is held while a stage executes; a second stage call is refused.
    Each stage stops its own Docker stack before returning.
  * Findings: every stage appends to ~/tools/verdict/findings.json.
    PoC status is "unvalidated" until the console proves it with a
    deterministic PoC and import_validated_findings records it.
  * CLI-ONLY, NO UI (2026-11-27): no tool is driven through a web UI.
    Every stage runs through the tool's own CLI/API. The console is the
    only brain; tools run deterministically.
  * NO per-tool model, NO shared model endpoint (decided 2026-11-27):
    the AI console (OpenCode / Claude Code / Command Code) is the ONLY
    brain. Tools run deterministic CLI/API modes only; nothing in this
    server points any tool at Ollama or any other model, and no dummy
    or local key exists in any tool config. The old setup.env model
    wiring (STRIX_LLM, LLM_API_KEY, LLM_API_BASE, SHANNON_AI_MODEL,
    SHANNON_AI_API_KEY, PENTAGI_PROVIDER, PENTAGI_API_TOKEN) was
    removed outright -- setup.env no longer exists and this server
    loads no model env file. Tools that cannot run without a model
    (Strix, Shannon, PentAGI) return honest `unavailable_no_model`
    instead of a fake run; validation of unvalidated candidates is
    done by the console driving deterministic tools (nuclei, sqlmap,
    dalfox, Chrome) and recording the proof with
    import_validated_findings. See shared-endpoint.md and ports.json.
  * No invented model names: never use deepseek-r1-distill-llama-70b
    (retired by Groq 2 Oct 2025). Groq is not used in this pipeline.

Transport: stdio by default (what OpenCode's local MCP uses).
  python server.py                 # stdio (for OpenCode)
  python server.py --http          # streamable HTTP on 127.0.0.1:8899
Use the HexStrike venv python -- it has the `mcp` package installed:
  ~/tools/hexstrike-ai/hexstrike_env/bin/python server.py
"""

import argparse
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
import ssl
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# Target credentials (2026-11-28): generic auth for tools that hit an
# authenticated surface. Values never leave target_credentials.py.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import target_credentials as _creds

# ---------------------------------------------------------------- paths
HOME = Path.home()
PIPELINE_DIR = Path(os.environ.get(
    "PIPELINE_DIR", str(HOME / "tools" / "verdict")))
TOOLS_DIR = HOME / "tools"
FINDINGS_FILE = PIPELINE_DIR / "findings.json"
APPROVALS_LOG = PIPELINE_DIR / "approvals.log"
SCOPE_FILE = PIPELINE_DIR / "scope.txt"
LOCK_FILE = PIPELINE_DIR / ".running"
PORTS_FILE = PIPELINE_DIR / "ports.json"

# Stage gate (2026-11-27): stages run in order and a stage may execute
# only when every earlier stage is done or na. R is the report stage
# (generate_report), after G (redamon_fixpr). See load_stage_state /
# stage_gate below. The gate is checked on the approved=true path of
# every executing tool, AFTER the scope check and AFTER the proposal
# check, so scope and human-approval refusals still take precedence
# and proposals are never blocked.
STAGES = ["A", "B", "C", "D", "E", "F", "G", "R"]
STAGE_NAMES = {
    "A": "redamon_recon (recon)",
    "B": "deepeye_scan (vuln discovery)",
    "C": "pentagi_sweep (generalist sweep, console-driven)",
    "D": "shannon_whitebox (white-box, console-driven)",
    "E": "strix_validate / import_validated_findings (validation, console-driven)",
    "F": "redamon_triage (triage/dedupe)",
    "G": "redamon_fixpr (fix-PR)",
    "R": "generate_report (report)",
}
STAGE_STATE_FILE = PIPELINE_DIR / "stages_state.json"


def _load_ports():
    """Single source of truth for tool ports (ports.json). Falls back to
    the setup-time defaults if the registry is missing. DISTINCT port
    per tool (decided 2026-11-27): no port number is shared by two
    tools -- HexStrike MCP keeps 8888, RedAmon capture-proxy is 8889;
    RedAmon postgres keeps 5432, PentAGI postgres is 5433."""
    defaults = {
        "redamon_webapp": 3000, "redamon_agent": 8090,
        "redamon_postgres": 5432, "redamon_neo4j_bolt": 7687,
        "recon_orchestrator": 8010, "capture_proxy": 8889,
        "pentagi_ui_api": 8443, "pentagi_postgres": 5433,
        "hexstrike_mcp": 8888,
        "unified_mcp_http": 8899,
    }
    try:
        data = json.loads(PORTS_FILE.read_text(encoding="utf-8"))
        for k, v in data.get("ports", {}).items():
            if isinstance(v, dict) and v.get("port") is not None:
                defaults[k] = int(v["port"])
            elif isinstance(v, int):
                defaults[k] = v
    except Exception:
        pass
    return defaults


PORTS = _load_ports()

# NOTE (2026-11-27, decided): there is NO setup.env and this server loads
# no model env file. setup.env used to carry the per-tool model wiring
# (STRIX_LLM, LLM_API_KEY, LLM_API_BASE, SHANNON_AI_MODEL,
# SHANNON_AI_API_KEY, PENTAGI_PROVIDER, PENTAGI_API_TOKEN). The user
# decided to strip ALL per-tool model / Ollama wiring: the console is
# the only brain, tools run deterministic CLI/API modes. The PentAGI API
# token (an admin credential, not a model key) lives in
# .pentagi-token.env (0600) for pentagi_json.py; the MCP does not use it.
HEXSTRIKE_DIR = TOOLS_DIR / "hexstrike-ai"
HEXSTRIKE_VENV_PY = HEXSTRIKE_DIR / "hexstrike_env" / "bin" / "python"
HEXSTRIKE_SERVER_URL = f"http://127.0.0.1:{PORTS['hexstrike_mcp']}"

# PentAGI serves TLS with a self-signed cert on loopback only.
_SSL_CTX = ssl._create_unverified_context()
DEEP_EYE_DIR = TOOLS_DIR / "deep-eye"
DEEP_EYE_PY = DEEP_EYE_DIR / ".deep-venv" / "bin" / "python"
DEEP_EYE_SCRIPT = DEEP_EYE_DIR / "deep_eye.py"
DEEP_EYE_CONFIG = DEEP_EYE_DIR / "config" / "config.yaml"
STRIX_BIN = HOME / ".strix" / "bin" / "strix"
NODE22_BIN = HOME / ".local" / "node22" / "bin"
PENTAGI_DIR = TOOLS_DIR / "pentagi"
PENTAGI_API = f"https://127.0.0.1:{PORTS['pentagi_ui_api']}"  # TLS only on :8443
REDAMON_DIR = TOOLS_DIR / "redamon"
REDAMON_READY_MARKER = PIPELINE_DIR / "redamon-ready.txt"
REPORT_DIR = PIPELINE_DIR / "reports"
REPORT_GEN = PIPELINE_DIR / "report" / "generate_report.py"

# ---------------------------------------------------------------- RedAmon API
# Self-healing recon (2026-11-27): the MCP drives RedAmon's API directly --
# no web UI, no human in the loop for scan steps. Stored admin creds live in
# .redamon-admin.env (0600). If login 401s, the MCP resets the admin password
# to the stored value with redamon-reset-admin.mjs (direct DB write via
# bcryptjs + Prisma -- the normal create-admin path refuses short passwords
# under RedAmon's policy) and retries login ONCE. It never asks the user for
# a password and never asks them to touch the web UI.
REDAMON_ADMIN_ENV = PIPELINE_DIR / ".redamon-admin.env"
REDAMON_RESET_SCRIPT = PIPELINE_DIR / "redamon-reset-admin.mjs"
REDAMON_API = f"http://127.0.0.1:{PORTS['redamon_webapp']}"
REDAMON_RECON_POLL_SECONDS = 60
REDAMON_RECON_TIMEOUT_SECONDS = 1500  # 25 min; longer runs continue via redamon_recon_status

_findings_lock = threading.Lock()

# ---------------------------------------------------------------- helpers
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def log_approval(stage, tool, target, command, decision, note=""):
    """Append one JSON line to approvals.log. decision: PROPOSED/APPROVED/DENIED."""
    entry = {
        "ts": _now(), "stage": stage, "tool": tool, "target": target,
        "command": command, "decision": decision, "note": note,
    }
    with open(APPROVALS_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry


def load_scope():
    """Approved targets, one per line in scope.txt. Comments (#) ignored."""
    if not SCOPE_FILE.exists():
        return []
    out = []
    for line in SCOPE_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def write_scope(entries):
    """Rewrite scope.txt keeping its comment header, replacing all target
    lines with `entries`. REPLACE rule (2026-11-27): scope holds only the
    current target -- when a new target comes, the old one is removed,
    never left behind (a stale TryHackMe IP may later belong to someone
    else's lab)."""
    header = []
    if SCOPE_FILE.exists():
        for line in SCOPE_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("#") or not line.strip():
                header.append(line)
    text = "\n".join(header + [str(e) for e in entries])
    SCOPE_FILE.write_text(text + "\n" if text else "", encoding="utf-8")
    return list(entries)


def _host_of(target: str) -> str:
    t = target.strip().lower()
    t = re.sub(r"^https?://", "", t)
    t = t.split("/")[0].split(":")[0]
    return t


def target_in_scope(target: str):
    """True if target's host is covered by an entry in scope.txt."""
    scope = load_scope()
    if not scope:
        return False, "scope.txt is empty -- add the target first via the add_scope_target MCP tool (trainer names it in OpenCode chat, approves the proposal)"
    host = _host_of(target)
    for entry in scope:
        e = entry.lower().strip()
        if host == e or host.endswith("." + e) or e in target.lower():
            return True, f"target {host} covered by scope entry '{entry}'"
    return False, f"target {host} is NOT in scope.txt -- add it first via the add_scope_target MCP tool (trainer names it in OpenCode chat, approves the proposal)"


def _same_target(a: str, b: str) -> bool:
    """Same target by host (scheme/port/path-insensitive).

    findings.json mixes bare IPs ("203.0.113.10") and URLs
    ("http://192.0.2.82"), so compare hosts, not raw strings.
    """
    ha, hb = _host_of(a), _host_of(b)
    return bool(ha) and ha == hb


def load_findings():
    if not FINDINGS_FILE.exists():
        return {"version": 1, "target": "", "scope": [],
                "findings": [], "runs": []}
    try:
        return json.loads(FINDINGS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"version": 1, "target": "", "scope": [],
                "findings": [], "runs": []}


def save_findings(data):
    with _findings_lock:
        tmp = FINDINGS_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(FINDINGS_FILE)


# ---------------------------------------------------------------- stage gate
def _stage_state_target():
    """The run the stage state belongs to: the single scope entry, or ''
    when scope is empty or holds several entries."""
    scope = load_scope()
    return scope[0] if len(scope) == 1 else ""


def _default_stage_state(target):
    return {"version": 1, "target": target,
            "stages": {s: {"status": "pending", "ts": None, "how": None,
                           "reason": None} for s in STAGES}}


def load_stage_state():
    """Load stages_state.json. A missing file, an unreadable file, or a
    file whose target no longer matches the current scope (a scope
    replace starts a new run) yields an all-pending state for the
    current target. Never raises; the returned dict is always usable."""
    target = _stage_state_target()
    try:
        data = json.loads(STAGE_STATE_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("target") != target:
            raise ValueError("stale or mismatched stage state")
        stages = data.get("stages")
        if not isinstance(stages, dict):
            raise ValueError("stage state has no stages dict")
        for s in STAGES:
            entry = stages.get(s)
            if (not isinstance(entry, dict)
                    or entry.get("status") not in ("pending", "done", "na")):
                stages[s] = {"status": "pending", "ts": None, "how": None,
                             "reason": None}
        data["stages"] = stages
        return data
    except Exception:
        return _default_stage_state(target)


def save_stage_state(data):
    tmp = STAGE_STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(STAGE_STATE_FILE)


def _reset_stage_state(target):
    """All stages pending for a (new) target -- called when scope is
    replaced or emptied, so a new run never inherits the old run's
    done stages."""
    data = _default_stage_state(target)
    save_stage_state(data)
    return data


def set_stage_status(stage, status, how=None, reason=None):
    """Record one stage as done/na, with an audit trail. Returns the
    state dict."""
    data = load_stage_state()
    data["stages"][stage] = {"status": status, "ts": _now(),
                             "how": how, "reason": reason}
    save_stage_state(data)
    return data


def stage_gate(stage):
    """Stage-order gate (2026-11-27): stage X may execute only when every
    earlier stage is done or na. Returns (ok, missing, state)."""
    data = load_stage_state()
    idx = STAGES.index(stage)
    missing = [s for s in STAGES[:idx]
               if data["stages"][s]["status"] not in ("done", "na")]
    return (not missing), missing, data


def stage_gate_refusal(stage, tool, missing, state, target=""):
    """Standard refusal for an out-of-order execution attempt. Names the
    missing stage(s) and what to run first."""
    nxt = missing[0]
    return {
        "status": "refused", "stage": stage, "tool": tool, "target": target,
        "reason": ("Stage %s cannot execute yet: stage(s) %s are still "
                   "pending. Stages run in order A→B→C→D→E→F→G→R -- run "
                   "stage %s first (or mark it N/A with mark_stage_na "
                   "and a reason, human-approved), then re-run this "
                   "stage." % (stage, ", ".join(missing), nxt)),
        "missing_stages": missing,
        "next_stage": nxt,
        "stage_state": {s: state["stages"][s]["status"] for s in STAGES},
        "note": "Only EXECUTION is gated -- proposals (approved=false) "
                "are never blocked. The scope gate and human-approval "
                "gate still take precedence.",
    }


def _check_stage_gate(stage, tool, target, command):
    """Gate check for the approved=true path. Returns None when the stage
    may execute, else the refusal dict (and logs a DENIED entry so the
    attempt is on the record)."""
    ok, missing, state = stage_gate(stage)
    if ok:
        return None
    log_approval(stage, tool, target, command, "DENIED",
                 "stage gate: missing stage(s) " + ", ".join(missing))
    return stage_gate_refusal(stage, tool, missing, state, target)


def _run_started_at():
    """Epoch seconds when the current run started: the mtime of scope.txt
    (a scope replace resets the stage state, so the scope mtime is the
    run start). 0 when scope.txt is missing."""
    try:
        return SCOPE_FILE.stat().st_mtime
    except Exception:
        return 0.0


def _approved_calls_after(when, tools):
    """Approved MCP calls (from approvals.log) for `tools` at/after the
    epoch `when`. Used as evidence that console-work stages (D/F/G)
    actually ran -- their work happens in the console and leaves no
    tool output of its own."""
    out = []
    try:
        lines = APPROVALS_LOG.read_text(encoding="utf-8").splitlines()
    except Exception:
        return out
    for line in lines:
        try:
            e = json.loads(line)
        except Exception:
            continue
        if e.get("decision") != "APPROVED" or e.get("tool") not in tools:
            continue
        try:
            ts = datetime.fromisoformat(str(e.get("ts", ""))).timestamp()
        except Exception:
            continue
        if ts >= when:
            out.append(e)
    return out


def _stage_evidence(stage, target):
    """Evidence that stage `stage` actually did work for `target`.

    Existence only -- never a quality judgement (F-13: the old gate
    trusted a human-approved mark call with no check at all).
    Tool-output stages need a run/finding record for the target;
    console-work stages (D/F/G) are evidenced by the human-approved
    invocation of the stage's tool after the current run started
    (their work happens in the console and leaves no tool output);
    R needs the report file. An `unavailable_no_model` run alone is
    NOT evidence for C/D/E -- it only records that the tool could not
    run; the console-driven work (sweep runs, probe runs, validated
    findings) is what counts. Returns (has_evidence, detail, hint) --
    the hint names the stage's first step when evidence is missing."""
    target = target or _stage_state_target() or ""
    data = load_findings()
    findings = data.get("findings", [])
    runs = data.get("runs", [])

    def _tgt(v):
        return bool(target) and _same_target(str(v or ""), target)

    def _runs(stages=(), tools=()):
        return [r for r in runs
                if _tgt(r.get("target", ""))
                and (r.get("stage") in stages or r.get("tool") in tools)]

    def _finds(pred):
        return [f for f in findings if _tgt(f.get("target", "")) and pred(f)]

    started = _run_started_at()
    if stage == "A":
        hit = _runs(stages=("A",)) or _finds(
            lambda f: str(f.get("stage", "")).upper() == "A")
        return (bool(hit), "%d A run(s)/finding(s) for %s"
                % (len(hit), target) if hit else
                "no Stage A run or finding for %s" % target,
                "Run Stage A (redamon_recon, approved=true) first.")
    if stage == "B":
        hit = (_runs(stages=("B",)) or _finds(
            lambda f: str(f.get("stage", "")).upper() == "B"
            or f.get("tool") == "deepeye_scan"))
        return (bool(hit), "%d B run(s)/finding(s) for %s"
                % (len(hit), target) if hit else
                "no Stage B run or finding for %s" % target,
                "Run Stage B (deepeye_scan, approved=true) first.")
    if stage == "C":
        # The console-driven sweep leaves hexstrike_tool runs, probe
        # runs (stage C), or stage-C findings. A pentagi_sweep
        # unavailable_no_model run alone is not a sweep.
        hit = (_runs(tools=("hexstrike_tool", "deterministic_probe"))
               or _runs(stages=("C",))
               or _finds(lambda f: str(f.get("stage", "")).upper() == "C"))
        return (bool(hit), "%d C sweep record(s) for %s"
                % (len(hit), target) if hit else
                "no Stage C sweep record (hexstrike_tool / probe run, or "
                "stage-C finding) for %s -- a pentagi_sweep "
                "unavailable_no_model alone is not a sweep" % target,
                "Run the console-driven sweep (hexstrike_tool / "
                "deterministic_probe, approved=true) first.")
    if stage == "D":
        hit = (_finds(lambda f: str(f.get("stage", "")).upper() == "D")
               or _runs(stages=("D",))
               or _approved_calls_after(started, {"shannon_whitebox"}))
        return (bool(hit), "Stage D white-box record exists for %s"
                % target if hit else
                "no Stage D record (white-box finding, probe run, or "
                "approved shannon_whitebox call) for %s" % target,
                "Do the white-box review, or mark D N/A with a reason "
                "when no source + staging URL exist.")
    if stage == "E":
        validated = _finds(
            lambda f: str(f.get("poc_status", "")).lower() == "validated")
        attempted = _finds(
            lambda f: int(f.get("validation_attempts", 0) or 0) > 0)
        imported = [r for r in _runs(stages=("V",),
                                     tools=("import_validated_findings",))
                    if re.search(r"imported [1-9]\d* validated",
                                 str(r.get("summary", "")))]
        probed = _runs(stages=("E",))
        hit = validated or attempted or imported or probed
        return (bool(hit),
                "%d validated finding(s), %d validation attempt(s) for %s"
                % (len(validated), len(attempted) + len(imported)
                   + len(probed), target) if hit else
                "no Stage E evidence for %s: no validated finding, no "
                "validation attempt, no import, no probe run" % target,
                "Validate at least one candidate with a deterministic "
                "PoC and record it with import_validated_findings "
                "(approved=true), or record a validation attempt.")
    if stage == "F":
        hit = (_runs(stages=("F",))
               or _approved_calls_after(started, {"redamon_triage",
                                                  "triage_findings"}))
        return (bool(hit), "Stage F triage record exists for %s"
                % target if hit else
                "no Stage F record (run, or approved redamon_triage / "
                "triage_findings call in this run) for %s" % target,
                "Run triage_findings (approved=true) or the manual "
                "redamon_triage path first.")
    if stage == "G":
        hit = (_runs(stages=("G",))
               or _approved_calls_after(started, {"redamon_fixpr",
                                                  "draft_fixpr"}))
        return (bool(hit), "Stage G fix-PR record exists for %s"
                % target if hit else
                "no Stage G record (run, or approved redamon_fixpr / "
                "draft_fixpr call in this run) for %s" % target,
                "Run draft_fixpr (approved=true) or the manual "
                "redamon_fixpr path first.")
    if stage == "R":
        safe = re.sub(r"[^A-Za-z0-9]+", "_", target).strip("_")
        reports = ([p for p in REPORT_DIR.glob("report_%s*.html" % safe)]
                   if REPORT_DIR.exists() and safe else [])
        fresh = [p for p in reports
                 if p.stat().st_mtime >= started]
        hit = fresh or _runs(stages=("R",))
        return (bool(hit), "report file exists for %s"
                % target if hit else
                "no report file in reports/ for %s" % target,
                "Generate the report with generate_report "
                "(approved=true) first.")
    return False, "unknown stage %r" % stage, ""


def append_run(stage, tool, target, command, status, summary, output_path=""):
    data = load_findings()
    data.setdefault("runs", []).append({
        "ts": _now(), "stage": stage, "tool": tool, "target": target,
        "command": command, "status": status, "summary": summary,
        "output_path": output_path,
    })
    save_findings(data)


def append_findings(entries):
    """entries: list of finding dicts. PoC status must be set by caller."""
    data = load_findings()
    data.setdefault("findings", []).extend(entries)
    save_findings(data)
    return len(data["findings"])


# ------------------------------------------- enforced envelope (F-12)
VALID_ENVELOPE_SEVERITIES = ["critical", "high", "medium", "low", "info"]
VALID_ENVELOPE_POC = ["unvalidated", "validated", "inconclusive",
                      "failed_to_validate"]


def _envelope_entry_evidence(entry):
    """Evidence check for one envelope entry (an unvalidated candidate):
    needs a title and some evidence (evidence text, url, or poc
    commands/output). Returns (ok, reason)."""
    if not isinstance(entry, dict):
        return False, "not an object"
    title = str(entry.get("title", "") or entry.get("finding", "")).strip()
    if not title:
        return False, "missing title"
    poc = entry.get("poc") or {}
    has = bool(str(entry.get("evidence", "")).strip()
               or str(entry.get("url", "")).strip()
               or (isinstance(poc, dict)
                   and (poc.get("commands") or poc.get("output"))))
    if not has:
        return False, ("no evidence (evidence, url, or poc "
                       "commands/output required)")
    return True, ""


def apply_envelope_payload(payload, target=""):
    """Backend envelope validator (F-12). `payload` is the parsed
    <<findings-json>> envelope: {"findings": [...]}. The backend
    writes findings.json; the agent only prints. Rules:
    - malformed envelope (not a dict, no 'findings' list) -> the WHOLE
      payload is rejected, nothing is written.
    - entries for a target not in scope are rejected, never written.
    - poc_status=validated entries go through
      _process_validated_entries (nested poc {commands, output} +
      evidence required, dedupe via _find_match); entries without
      evidence are rejected, never written.
    - unvalidated entries are appended as candidates unless they
      duplicate an existing entry (same identity via _find_match) --
      those are skipped, never duplicated.
    - confidence/rationale, when present and valid, are recorded.
    Returns {ok, malformed, reason, written, flipped, appended,
    skipped_duplicate, rejected}. `written` counts findings.json rows
    changed (flipped + appended)."""
    if not isinstance(payload, dict) or not isinstance(
            payload.get("findings"), list):
        return {"ok": False, "malformed": True,
                "reason": "envelope must be an object with a 'findings' "
                          "list -- nothing was written",
                "written": 0, "flipped": [], "appended": [],
                "skipped_duplicate": [], "rejected": []}
    entries = payload["findings"]
    if not entries:
        return {"ok": False, "malformed": True,
                "reason": "envelope has an empty 'findings' list -- "
                          "nothing was written",
                "written": 0, "flipped": [], "appended": [],
                "skipped_duplicate": [], "rejected": []}
    data = load_findings()
    findings = data.setdefault("findings", [])
    validated_entries, unvalidated = [], []
    rejected = []
    for e in entries:
        if not isinstance(e, dict):
            rejected.append({"entry": str(e)[:100], "reason": "not an object"})
            continue
        etarget = str(e.get("target", "") or target or "").strip()
        ok_scope, why = target_in_scope(etarget)
        if not ok_scope:
            rejected.append({"title": str(e.get("title", "") or
                                        e.get("finding", ""))[:100],
                             "reason": "target not in scope: %s" % why})
            continue
        poc_status = str(e.get("poc_status", "unvalidated")).lower()
        if poc_status not in VALID_ENVELOPE_POC:
            rejected.append({"title": str(e.get("title", "") or
                                        e.get("finding", ""))[:100],
                             "reason": "poc_status must be one of %s"
                                       % ", ".join(VALID_ENVELOPE_POC)})
            continue
        e = dict(e)
        e["target"] = etarget
        if poc_status == "validated":
            validated_entries.append(e)
        else:
            unvalidated.append(e)
    flipped, val_new, unval_new, skipped = [], [], [], []
    if validated_entries:
        # All validated entries share the caller's target for the
        # import (they were scope-checked individually above).
        m, a, r = _process_validated_entries(
            validated_entries, target or validated_entries[0]["target"],
            findings)
        flipped, val_new = m, a
        rejected.extend(r)
    for e in unvalidated:
        ok_e, why_e = _envelope_entry_evidence(e)
        title = str(e.get("title", "") or e.get("finding", "")).strip()
        if not ok_e:
            rejected.append({"title": title or "(no title)",
                             "reason": why_e})
            continue
        hit = _find_match(
            findings, title, target=e["target"],
            url=str(e.get("url", "") or ""),
            category=str(e.get("category", "") or e.get("type", "")),
            vuln_id=str(e.get("vuln_id", "") or e.get("candidate_id", "")),
            fingerprint=str(e.get("fingerprint", "") or ""),
            parameter=str(e.get("parameter", "") or ""))
        if hit is not None:
            skipped.append(title)
            continue
        poc = e.get("poc") if isinstance(e.get("poc"), dict) else {}
        new_entry = {
            "stage": str(e.get("stage", "") or "").upper() or "V",
            "tool": str(e.get("tool", "") or "console"),
            "target": e["target"],
            "finding": title,
            "severity": (str(e.get("severity", "unknown")).lower()
                         or "unknown"),
            "cve_cwe": str(e.get("cve_cwe", "") or ""),
            "cve": str(e.get("cve", "")), "cwe": str(e.get("cwe", "")),
            "poc_status": str(e.get("poc_status", "unvalidated")).lower(),
            "evidence": str(e.get("evidence", "") or ""),
        }
        if poc:
            new_entry["poc"] = {
                "commands": [str(c) for c in (poc.get("commands") or [])],
                "output": str(poc.get("output", "") or "")}
            if poc.get("notes"):
                new_entry["poc"]["notes"] = str(poc.get("notes"))
        conf = str(e.get("confidence", "")).strip().lower()
        rat = str(e.get("rationale", "")).strip()
        if conf in ("high", "medium", "low"):
            new_entry["confidence"] = conf
        if rat:
            new_entry["rationale"] = rat
        for field in ("url", "parameter", "payload", "category",
                      "surface", "fingerprint"):
            if e.get(field):
                new_entry[field] = str(e.get(field))
        if e.get("type") and not e.get("category"):
            new_entry["category"] = str(e.get("type"))
        findings.append(new_entry)
        unval_new.append(title)
    appended = val_new + unval_new
    written = len(flipped) + len(appended)
    if written:
        save_findings(data)
        # Keep the summary shape the Stage E evidence check recognises:
        # "imported N validated" when any validated entry was written.
        n_validated = len(flipped) + len(val_new)
        summary = ("imported %d validated (%d matched, %d new), "
                   "%d unvalidated appended, %d skipped duplicate, "
                   "%d rejected" % (n_validated, len(flipped),
                                    len(val_new), len(unval_new),
                                    len(skipped), len(rejected)))
        append_run("V", "apply_envelope", target or "", "envelope",
                   "ok", summary, "")
    return {"ok": True, "malformed": False, "reason": "",
            "written": written, "flipped": flipped,
            "appended": appended, "skipped_duplicate": skipped,
            "rejected": rejected}


def _norm_url(target: str) -> str:
    """Deep Eye (and most web tools) require a URL scheme. A bare IP/host
    makes Deep Eye exit immediately with 0 candidates (2026-11-27 run 1:
    target '192.0.2.111' failed in ~2s, deep_eye.py:173 rejects
    scheme-less URLs). Normalise once, here, and say so in the proposal
    -- never silently scan a different target."""
    t = (target or "").strip()
    if t and "://" not in t:
        return "http://" + t
    return t


def _norm_title(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def mark_strix_validated(reports, run_name, target):
    """Match Strix validated reports to findings.json entries by title.
    Matched entries flip to poc_status=validated with PoC evidence.
    Reports with no match are appended as NEW validated findings (Strix
    proved something the earlier stages did not list). Returns
    (matched_titles, appended_titles). Only this function (and the MCP)
    writes findings.json -- the envelope rule still holds."""
    data = load_findings()
    findings = data.setdefault("findings", [])
    matched, appended = [], []

    def _cand_keys(f):
        # Deep Eye findings: `finding` is the literal string "finding";
        # the real description is in `evidence`. Match a Strix title
        # against any of title / evidence / finding.
        keys = set()
        for field in ("title", "evidence", "finding"):
            v = _norm_title(f.get(field, ""))
            if v and v != "finding":
                keys.add(v)
                keys.add(v[:60])
        return keys

    for rep in reports:
        title = rep.get("title", "")
        key = _norm_title(title)
        hit = None
        for f in findings:
            if key and key in _cand_keys(f):
                hit = f
                break
        if hit is None and key:
            for f in findings:
                if key[:60] in _cand_keys(f):
                    hit = f
                    break
        evidence = (f"Strix run {run_name}: "
                    f"vulnerabilities/{rep.get('id')}.md -- "
                    f"{(rep.get('evidence') or '')[:500]}")
        if hit is not None:
            hit["poc_status"] = "validated"
            # Keep the original Deep Eye evidence; Strix proof goes in
            # its own field (overwriting evidence would lose the
            # description the match was made on).
            hit["strix_evidence"] = evidence
            hit["validated_by"] = "strix"
            hit["strix_report_id"] = rep.get("id", "")
            hit["strix_run"] = run_name
            hit["validation_attempts"] = int(hit.get("validation_attempts", 0)) + 1
            hit.pop("validation_error", None)
            matched.append(title)
        else:
            findings.append({
                "stage": "E", "tool": "strix", "target": target,
                "finding": title,
                "severity": (rep.get("severity") or "unknown").lower(),
                "cve": "", "cwe": rep.get("cwe", ""),
                "poc_status": "validated",
                "evidence": evidence,
                "validated_by": "strix",
                "strix_report_id": rep.get("id", ""),
                "strix_run": run_name,
                "validation_attempts": 1,
            })
            appended.append(title)
    save_findings(data)
    return matched, appended


def import_strix_run(run_dir, target):
    """Read a Strix run's artifacts (strix_runs/<run-name>/run.json +
    vulnerabilities.json) and mark its proven findings validated.
    Returns dict(validated=[titles], matched=n, appended=n, reason=str).
    Never invents a validation: no artifacts, or an empty
    vulnerabilities.json, means 0 validated and an explicit reason."""
    run_dir = Path(run_dir)
    run_json = run_dir / "run.json"
    vuln_json = run_dir / "vulnerabilities.json"
    if not vuln_json.exists():
        return {"validated": [], "matched": 0, "appended": 0,
                "reason": f"no {vuln_json} -- Strix exited before writing "
                          "vulnerability output (check output_tail for the "
                          "preflight error)."}
    try:
        reports = json.loads(vuln_json.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"validated": [], "matched": 0, "appended": 0,
                "reason": f"vulnerabilities.json unreadable: {exc}"}
    if not isinstance(reports, list):
        return {"validated": [], "matched": 0, "appended": 0,
                "reason": "vulnerabilities.json is not a list -- unexpected format."}
    status = ""
    try:
        status = json.loads(run_json.read_text(encoding="utf-8")).get("status", "")
    except Exception:
        pass
    matched, appended = mark_strix_validated(reports, run_dir.name, target)
    return {"validated": matched + appended, "matched": len(matched),
            "appended": len(appended),
            "reason": f"Strix run status={status or 'unknown'}; "
                      f"{len(reports)} proven finding(s) in vulnerabilities.json."}


def acquire_lock(stage, tool):
    if LOCK_FILE.exists():
        try:
            info = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
            pid = info.get("pid")
            if pid and Path(f"/proc/{pid}").exists():
                return False, (f"another stage is running: {info.get('stage')} "
                               f"({info.get('tool')}, pid {pid}). "
                               "One tool stack at a time -- wait for it, "
                               "then retry.")
        except Exception:
            pass
    LOCK_FILE.write_text(json.dumps(
        {"stage": stage, "tool": tool, "pid": os.getpid(), "ts": _now()}),
        encoding="utf-8")
    return True, ""


def release_lock():
    try:
        LOCK_FILE.unlink()
    except FileNotFoundError:
        pass


def run_cmd(cmd, timeout, cwd=None, env_extra=None):
    """Run a shell command, capture output tail. Returns dict."""
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    try:
        proc = subprocess.run(
            cmd, shell=True, cwd=cwd, env=env, timeout=timeout,
            capture_output=True, text=True, errors="replace")
        out = (proc.stdout or "")[-4000:] + ("\n[stderr tail]\n" +
              (proc.stderr or "")[-2000:] if proc.stderr else "")
        return {"exit_code": proc.returncode, "output": out,
                "ok": proc.returncode == 0}
    except subprocess.TimeoutExpired as exc:
        return {"exit_code": -1, "ok": False,
                "output": f"TIMEOUT after {timeout}s. Partial output:\n"
                          f"{(exc.stdout or b'').decode(errors='replace')[-2000:]}"}


def proposal(stage, tool, target, command, note):
    """approved=False path: return the proposal, log it, run nothing."""
    log_approval(stage, tool, target, command, "PROPOSED", note)
    return {
        "status": "proposal_only",
        "stage": stage, "tool": tool, "target": target,
        "command": command,
        "note": note + " HUMAN ACTION REQUIRED: read this proposal, then "
                       "re-issue the same call with approved=true to run it. "
                       "Nothing has been executed.",
        "approval_logged_to": str(APPROVALS_LOG),
    }


def redamon_ready():
    """RedAmon core is ready when the marker file exists: images built and
    services verified Up. NOTE: the admin account is a separate step --
    create it once at setup (redamon_admin_setup.sh); the MCP resets
    its password directly in the DB when login 401s (see
    _redamon_reset_admin). Never run ./redamon.sh create-admin with
    the short pipeline password -- RedAmon's policy refuses it."""
    if REDAMON_READY_MARKER.exists():
        return True, "ready (marker present)"
    images = run_cmd("docker images --format '{{.Repository}}'",
                     timeout=30).get("output", "")
    have = {"redamon-webapp", "redamon-agent"} <= set(images.split())
    if not have:
        return False, ("RedAmon images incomplete -- install still running "
                       "or interrupted. See ~/tools/redamon-install-2.log")
    return False, ("RedAmon images exist but install has no DONE marker "
                   "(re-run started 08:43 UTC after VM poweroff, log ends "
                   "mid-build, no process running). Do NOT re-run the "
                   "install yourself -- ask the install agent/operator to "
                   "finish it, then create "
                   "~/tools/verdict/redamon-ready.txt")


def _redamon_admin_creds():
    """Read the stored RedAmon admin creds (0600 file). Returns dict or {}.
    The values are never logged or printed."""
    creds = {}
    try:
        for line in REDAMON_ADMIN_ENV.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                creds[k.strip()] = v.strip()
    except Exception:
        pass
    return creds


def _redamon_http(opener, method, path, body=None):
    """One RedAmon API call. Returns (status, parsed-json-or-{}). The request
    body is never logged (it can carry the admin password)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        REDAMON_API + path, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {})
    try:
        with opener.open(req, timeout=30) as resp:
            raw = resp.read().decode(errors="replace")
            try:
                return resp.status, json.loads(raw) if raw.strip() else {}
            except Exception:
                return resp.status, {"_raw": raw[:500]}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode(errors="replace")
            return exc.code, json.loads(raw) if raw.strip() else {}
        except Exception:
            return exc.code, {}
    except Exception as exc:
        return 0, {"_error": str(exc)[:300]}


def _redamon_login():
    """Log in with the stored admin creds. Returns (opener, status); the
    opener carries the session cookie for subsequent calls."""
    creds = _redamon_admin_creds()
    if not creds.get("ADMIN_EMAIL") or not creds.get("ADMIN_PASSWORD"):
        return None, 0
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar))
    status, _ = _redamon_http(opener, "POST", "/api/auth/login", {
        "email": creds["ADMIN_EMAIL"], "password": creds["ADMIN_PASSWORD"]})
    return (opener, status) if status == 200 else (None, status)


def _redamon_reset_admin():
    """Reset the RedAmon admin password to the stored value via the direct-DB
    script. Creds travel by docker cp into a 0600 file inside the container
    (never on a command line -- `docker compose exec` has no --env-file).
    Returns True only when the script reports exactly 1 row updated."""
    if not REDAMON_RESET_SCRIPT.exists():
        return False
    creds = _redamon_admin_creds()
    if not creds.get("ADMIN_EMAIL") or not creds.get("ADMIN_PASSWORD"):
        return False
    env_file = PIPELINE_DIR / ".redamon-reset.env"
    try:
        env_file.write_text(
            "ADMIN_EMAIL=%s\nADMIN_PASSWORD=%s\n" % (
                creds["ADMIN_EMAIL"], creds["ADMIN_PASSWORD"]),
            encoding="utf-8")
        os.chmod(env_file, 0o600)
        res = run_cmd(
            "docker cp " + str(env_file) +
            " redamon-webapp:/app/scripts/.redamon-reset.env"
            " && docker cp " + str(REDAMON_RESET_SCRIPT) +
            " redamon-webapp:/app/scripts/redamon-reset-admin.mjs"
            " && docker compose exec -T webapp node scripts/redamon-reset-admin.mjs"
            " && docker compose exec -T webapp rm -f scripts/redamon-reset-admin.mjs scripts/.redamon-reset.env",
            timeout=120, cwd=str(REDAMON_DIR))
        return re.search(r'"updated":\s*1\b', res.get("output", "")) is not None
    finally:
        try:
            env_file.unlink()
        except FileNotFoundError:
            pass


def _redamon_api_login_with_heal():
    """Login, self-healing once on 401: reset the admin from the stored creds
    and retry. Returns (opener, status, healed_bool). Never asks the user
    for a password or the web UI."""
    opener, status = _redamon_login()
    if status == 200:
        return opener, status, False
    if status == 401 and _redamon_reset_admin():
        opener, status = _redamon_login()
        return opener, status, True
    return None, status, False


def _redamon_create_project(opener, target):
    """Create the pipeline project for the target. IP targets use IP mode
    (targetIps); domains use single-domain mode (targetDomain). The LLM soft
    guardrail is skipped (targetGuardrailEnabled=false): no model is wired
    and the hard guardrail still applies server-side. Returns
    (project_id, status, error)."""
    host = _host_of(target)
    is_ip = re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) is not None
    name = ("verdict-" + host + "-" +
            datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"))
    body = {"name": name, "targetGuardrailEnabled": False}
    if is_ip:
        body.update({"ipMode": True, "targetIps": [host]})
    else:
        body.update({"targetDomain": host})
    status, data = _redamon_http(opener, "POST", "/api/projects", body)
    if status not in (200, 201):
        return None, status, str(data.get("error", data))[:300]
    pid = data.get("id") or (data.get("project") or {}).get("id")
    if not pid:
        return None, status, "project created but no id in response: %s" % (
            sorted(str(k) for k in data.keys())[:10])
    return pid, status, ""


def _redamon_queue_recon(opener, project_id):
    """Enqueue a full_recon job for the project. Returns (job_id, status, error)."""
    status, data = _redamon_http(
        opener, "POST", "/api/projects/" + project_id + "/queue",
        {"kind": "full_recon", "payload": {}})
    if status not in (200, 201):
        return None, status, str(data.get("error", data))[:300]
    return data.get("id"), status, ""


def _redamon_recon_state(opener, project_id):
    """Poll the orchestrator status for a project. Returns (status, data)."""
    return _redamon_http(opener, "GET", "/api/recon/" + project_id + "/status")


def _redamon_import_triage(opener, project_id, target):
    """Fetch triage findings for the project and append new ones to
    findings.json as UNVALIDATED candidates. Returns (imported, total)."""
    status, data = _redamon_http(
        opener, "GET", "/api/triage/findings?projectId=" + project_id)
    if status != 200:
        return 0, 0
    items = data.get("findings", []) if isinstance(data, dict) else []
    existing = load_findings()
    seen = {_norm_title(f.get("finding", "")) + "|" + _host_of(f.get("target", ""))
            for f in existing.get("findings", [])}
    new = []
    for item in items:
        if not isinstance(item, dict):
            continue
        title = (item.get("title") or item.get("name") or
                 item.get("summary") or item.get("finding") or "")
        if not title:
            continue
        key = _norm_title(title) + "|" + _host_of(target)
        if key in seen:
            continue
        seen.add(key)
        new.append({
            "stage": "A", "tool": "redamon_recon", "target": target,
            "finding": title,
            "severity": str(item.get("severity") or "info").lower(),
            "cve": item.get("cve") or "", "cwe": item.get("cwe") or "",
            "poc_status": "unvalidated",
            "evidence": str(item.get("description") or
                            item.get("evidence") or "")[:500],
        })
    if new:
        append_findings(new)
    return len(new), len(items)


def _redamon_running_project(opener, target):
    """Best-effort guard: if a project already exists for this target with
    an ACTIVE recon (starting/running/paused), return its (id, state);
    otherwise return (None, ''). Prevents a second full recon being queued
    against the same target while one is running."""
    host = _host_of(target)
    status, data = _redamon_http(opener, "GET", "/api/projects")
    if status != 200:
        return None, ""
    items = data if isinstance(data, list) else (
        data.get("projects", []) if isinstance(data, dict) else [])
    for proj in items:
        if not isinstance(proj, dict):
            continue
        ips = [str(i).lower() for i in (proj.get("targetIps") or [])]
        dom = (proj.get("targetDomain") or "").lower()
        if host not in ips and host != dom:
            continue
        pid = proj.get("id")
        if not pid:
            continue
        st, state = _redamon_recon_state(opener, pid)
        cur = str((state or {}).get("status", "")).lower()
        if st == 200 and cur in ("starting", "running", "paused"):
            return pid, cur
    return None, ""


def _redamon_run_recon(target, poll_seconds=REDAMON_RECON_TIMEOUT_SECONDS):
    """Full self-healing recon flow (no UI): login (heal once on 401) ->
    create project -> queue full_recon -> poll -> import triage findings.
    Returns a dict with ok/step/details. Never raises for API failures."""
    opener, status, healed = _redamon_api_login_with_heal()
    if opener is None:
        return {"ok": False, "step": "login", "status": status,
                "healed": healed,
                "reason": "RedAmon admin login failed (HTTP %s)%s. The "
                          "stored creds in .redamon-admin.env were %s; no "
                          "password was asked for and the web UI was not "
                          "used." % (status,
                                     " after one auto-reset" if healed else "",
                                     "auto-reset once" if healed else "used as-is")}
    existing_id, existing_state = _redamon_running_project(opener, target)
    if existing_id:
        return {"ok": False, "step": "already_running",
                "project_id": existing_id, "recon_status": existing_state,
                "reason": "A recon is already %s for this target in project "
                          "%s; follow it with redamon_recon_status instead "
                          "of starting a second one." % (existing_state,
                                                         existing_id)}
    project_id, status, err = _redamon_create_project(opener, target)
    if not project_id:
        return {"ok": False, "step": "create_project", "status": status,
                "reason": err}
    job_id, status, err = _redamon_queue_recon(opener, project_id)
    if not job_id:
        return {"ok": False, "step": "queue_recon", "status": status,
                "project_id": project_id, "reason": err}
    deadline = time.time() + poll_seconds
    last = {}
    while time.time() < deadline:
        status, last = _redamon_recon_state(opener, project_id)
        state = str((last or {}).get("status", "")).lower()
        if state in ("completed", "error"):
            break
        if status != 200:
            break
        time.sleep(REDAMON_RECON_POLL_SECONDS)
    state = str((last or {}).get("status", "")).lower()
    if state == "completed":
        imported, total = _redamon_import_triage(opener, project_id, target)
        return {"ok": True, "step": "done", "project_id": project_id,
                "job_id": job_id, "recon_status": state,
                "phase": last.get("current_phase"),
                "imported": imported, "triage_total": total, "healed": healed}
    if state == "error":
        return {"ok": False, "step": "recon", "project_id": project_id,
                "job_id": job_id, "recon_status": state,
                "reason": str(last.get("error") or "recon ended in error")[:300]}
    return {"ok": False, "step": "poll_timeout", "project_id": project_id,
            "job_id": job_id, "recon_status": state or "unknown",
            "phase": last.get("current_phase"),
            "reason": "Recon still %s after %ds; check again with "
                      "redamon_recon_status." % (state or "unknown", poll_seconds)}


# ------------------------------------------- console auto-detection
# (Addendum 1, 2026-11-28): the MCP never asks any tool for an API key.
# It auto-detects the connected console from the MCP initialize
# clientInfo and accepts any console with no extra config and no
# model-specific code path. Detection never fails a call: when
# clientInfo is absent it falls back to the parent process name, then
# to a non-secret env marker, then to "unknown".
_CONSOLE_STATE = {"detected": "unknown", "client_name": "",
                  "client_version": "", "source": "none", "seen": []}
_CONSOLE_LOG = PIPELINE_DIR / "mcp-server.log"


def _server_log(msg):
    """Append one line to the MCP server log. Never raises."""
    try:
        with open(_CONSOLE_LOG, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (_now(), msg))
    except Exception:
        pass


def _console_id_from_name(name):
    """Map an MCP client name to a console id. Unknown names stay
    'unknown' -- never refused."""
    n = (name or "").strip().lower()
    if "claude" in n:
        return "claude-code"
    if "opencode" in n or n == "opencode":
        return "opencode"
    if "command-code" in n or "command code" in n or "cmdc" in n or "commandcode" in n:
        return "command-code"
    if "antigravity" in n:
        return "antigravity"
    return "unknown"


def _record_client():
    """Record which console is talking to the MCP, from the current
    request's clientInfo (via mcp.get_context()), the parent process
    name, or a non-secret env marker. Never raises, never blocks.
    The detected console is reported by verdict_status and logged."""
    global _CONSOLE_STATE
    detected, name, version, source = "unknown", "", "", "none"
    try:
        ctx = mcp.get_context()
        params = getattr(getattr(ctx, "session", None), "client_params", None)
        info = getattr(params, "clientInfo", None) if params else None
        if info is not None:
            name = str(getattr(info, "name", "") or "")
            version = str(getattr(info, "version", "") or "")
            if name:
                detected = _console_id_from_name(name)
                source = "clientInfo"
    except Exception:
        pass
    if detected == "unknown":
        try:
            ppid = os.getppid()
            comm = Path("/proc/%d/comm" % ppid).read_text(
                encoding="utf-8").strip()
            if comm:
                detected = _console_id_from_name(comm)
                if detected != "unknown":
                    name, source = comm, "parent-process"
        except Exception:
            pass
    if detected == "unknown" and os.environ.get("CLAUDECODE"):
        # Non-secret boolean marker Claude Code sets in its own env.
        # (The credential itself is never read, copied, or forwarded.)
        detected, source = "claude-code", "env"
    if detected != _CONSOLE_STATE["detected"] or name != _CONSOLE_STATE["client_name"]:
        _CONSOLE_STATE.update({"detected": detected, "client_name": name,
                               "client_version": version, "source": source})
        _server_log("console detected: %s (client=%s %s via %s)"
                    % (detected, name, version, source))
    # Record every distinct console ever seen, including the initial
    # "unknown" (a fresh server that only ever saw an unidentified
    # client still reports consoles_seen=["unknown"]).
    if detected not in _CONSOLE_STATE["seen"]:
        _CONSOLE_STATE["seen"].append(detected)
    return _CONSOLE_STATE["detected"]


# ---------------------------------------------------------------- MCP tools
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("verdict", host="127.0.0.1", port=PORTS["unified_mcp_http"])


@mcp.tool()
def verdict_status() -> dict:
    """Read-only. Pipeline stage readiness, disk/RAM, findings count, scope."""
    _record_client()
    disk = run_cmd("df -h / | tail -1", timeout=15).get("output", "")
    ram = run_cmd("free -h | head -2", timeout=15).get("output", "")
    dinfo = _disk_info()
    data = load_findings()
    ready, redamon_note = redamon_ready()
    _sg_state = load_stage_state()
    return {
        "status": "ok",
        "stage_gate": {
            "target": _sg_state["target"],
            "stages": {s: _sg_state["stages"][s]["status"]
                       for s in STAGES},
            "next_pending": next(
                (s for s in STAGES
                 if _sg_state["stages"][s]["status"] == "pending"), None),
            "note": ("Stages run A→B→C→D→E→F→G→R. Execution is refused "
                     "while an earlier stage is pending; proposals "
                     "(approved=false) are never blocked."),
        },
        "stages": {
            "A redamon_recon": "not ready -- RedAmon install incomplete (see redamon_note)"
                                 if not ready else "live",
            "B deepeye_scan": "live" if DEEP_EYE_PY.exists() else "missing",
            "C pentagi_sweep": "CONSOLE-DRIVEN (PentAGI needs an LLM provider; none configured by decision 2026-11-27 -- the console IS the LLM: hexstrike_tool sweep + deterministic_probe + runner stage prompts; pentagi_sweep returns unavailable_no_model with the console-driven alternative, never a fake ok)",
            "D shannon_whitebox": "CONSOLE-DRIVEN (Shannon needs model credentials; none configured by decision -- the console reads source directly + deterministic_probe; N/A with reason when no source + staging URL, not blocked)",
            "E strix_validate": ("CONSOLE-DRIVEN (Strix needs STRIX_LLM; no per-tool model by decision 2026-11-27 -- the console validates via deterministic_probe + import_validated_findings; the sandbox image being present is irrelevant to the console-driven path)") if STRIX_BIN.exists() else "missing",
            "F redamon_triage": "not ready -- RedAmon install incomplete (see redamon_note)"
                                 if not ready else "CONSOLE-DRIVEN (triage_findings: console triage/dedupe via get_findings + import; RedAmon CypherFix graph path manual -- see redamon_triage)",
            "G redamon_fixpr": "not ready -- RedAmon install incomplete (see redamon_note)"
                                if not ready else "CONSOLE-DRIVEN (draft_fixpr: fix-PR draft via MCP; the actual PR still needs human review + GitHub; RedAmon CodeFix path manual -- see redamon_fixpr)",
            "hexstrike_tool": "live (via HexStrike server :%d)" % PORTS["hexstrike_mcp"],
            "deterministic_probe": "live (scoped HTTP probe -- the headless console's curl replacement for C/D/E)",
            "triage_findings": "live (console triage/dedupe analysis + verdicts, Stage F)",
            "draft_fixpr": "live (fix-PR draft writer, Stage G)",
            "disk_status": "live (read-only box disk + Docker usage, incl. build-cache size; no approval needed)",
            "prune_build_cache": "live (human-approved build-cache prune only -- never images/containers/volumes; maintenance, not a stage)",
        },
        "model_wiring": "REMOVED 2026-11-27 -- no per-tool model, no setup.env; console is the only brain",
        "ports_registry": ("present" if PORTS_FILE.exists() else "MISSING -- run verify_setup.sh"),
        "ports": PORTS,
        "findings_count": len(data.get("findings", [])),
        "runs_count": len(data.get("runs", [])),
        "scope_entries": load_scope(),
        "redamon_note": redamon_note,
        "detected_console": _CONSOLE_STATE["detected"],
        "console_client": {"name": _CONSOLE_STATE["client_name"],
                           "version": _CONSOLE_STATE["client_version"],
                           "via": _CONSOLE_STATE["source"]},
        "consoles_seen": _CONSOLE_STATE["seen"],
        "no_per_tool_key": ("This MCP never asks any tool for an API key: "
                            "the console's own login/session is the brain "
                            "(career-ops pattern). Auto-detected consoles: "
                            "claude-code, opencode, command-code, antigravity "
                            "(anything else is recorded as unknown, never "
                            "refused). The server starts and serves all tools "
                            "with zero keys configured and no console/model "
                            "present; a disconnect/reconnect needs no restart."),
        "disk": disk.strip(), "ram": ram.strip(),
        "disk_status": {"free_gb": dinfo["disk"]["free_gb"],
                        "use_pct": dinfo["disk"]["use_pct"],
                        "build_cache_gb": dinfo["docker"]["build_cache_gb"],
                        "verdict": dinfo["verdict"]},
        "human_in_the_loop": "ALL executing tools require approved=true. "
                             "Read-only tools (verdict_status, get_findings, "
                             "disk_status) need no approval.",
    }


@mcp.tool()
def get_findings(severity: str = "", poc_status: str = "") -> dict:
    """Read-only. Return findings from findings.json, optionally filtered."""
    _record_client()
    data = load_findings()
    findings = data.get("findings", [])
    if severity:
        findings = [f for f in findings
                    if f.get("severity", "").lower() == severity.lower()]
    if poc_status:
        findings = [f for f in findings
                    if f.get("poc_status", "").lower() == poc_status.lower()]
    return {"status": "ok", "count": len(findings), "findings": findings,
            "note": "poc_status=unvalidated means NO PoC has proven it yet. "
                    "A finding becomes validated only through "
                    "import_validated_findings (console-driven PoC, "
                    "human-approved). Strix cannot validate without a model "
                    "(see strix_validate)."}


# ---------------------------------------------------------------- disk guard
# Maintenance, NOT a pipeline stage: no stage gate, no scope check.
# A cron (pentest-disk-auto-prune, every 30 min) auto-prunes the build
# cache when / reaches 95%; these two tools let the console do the
# same check / prune itself through the MCP. Plain
# `docker builder prune -f` (no -a) frees 0B on this box (verified
# 2026-11-28: the cache is referenced by existing images) -- -a is
# the working form. Images, containers and volumes are NEVER deleted.
def _parse_size_gb(text):
    """Parse a docker size string ('86.72GB', '221.1MB', '0B') to a
    float number of GB, matching docker's own display. Unparseable
    input is 0.0, never an exception."""
    t = (text or "").strip().upper()
    try:
        if t.endswith("GB"):
            return round(float(t[:-2]), 3)
        if t.endswith("MB"):
            return round(float(t[:-2]) / 1024, 3)
        if t.endswith("KB"):
            return round(float(t[:-2]) / (1024 * 1024), 4)
        if t.endswith("B"):
            return 0.0
    except ValueError:
        return 0.0
    return 0.0


def _disk_info():
    """Live disk + Docker usage. Never raises: on any failure the
    affected numbers stay 0 and the verdict is derived from whatever
    disk data was read. Verdict: ok <90%, watch 90-94%, critical
    >=95% (the auto-prune cron fires at 95%)."""
    import shutil
    disk = {"mount": "/", "total_gb": 0.0, "used_gb": 0.0,
            "free_gb": 0.0, "use_pct": 0}
    try:
        total, used, free = shutil.disk_usage("/")
        # Use% must match `df /` exactly: df computes it from
        # (total - available) -- reserved blocks count as used -- and
        # rounds UP (verified 2026-11-28 across all mounts: df shows
        # 78% where used/total is 77.27%). Ceiling integer division.
        pct = (((total - free) * 100 + total - 1) // total
               if total else 0)
        disk = {"mount": "/", "total_gb": round(total / (1024 ** 3), 2),
                "used_gb": round(used / (1024 ** 3), 2),
                "free_gb": round(free / (1024 ** 3), 2),
                "use_pct": pct}
    except Exception:
        pass
    docker = {"build_cache_gb": 0.0, "build_cache": "0B",
              "images_total": 0, "images_size_gb": 0.0,
              "images_reclaimable_gb": 0.0,
              "containers_total": 0, "containers_running": 0,
              "volumes_total": 0, "volumes_size_gb": 0.0}
    try:
        out = run_cmd("docker system df --format '{{json .}}'",
                      timeout=30).get("output", "")
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            kind = row.get("Type", "")
            if kind == "Images":
                docker["images_total"] = int(row.get("TotalCount") or 0)
                docker["images_size_gb"] = _parse_size_gb(
                    row.get("Size", "0B"))
                docker["images_reclaimable_gb"] = _parse_size_gb(
                    (row.get("Reclaimable", "0B") or "0B").split()[0])
            elif kind == "Containers":
                docker["containers_total"] = int(row.get("TotalCount") or 0)
                docker["containers_running"] = int(row.get("Active") or 0)
            elif kind == "Local Volumes":
                docker["volumes_total"] = int(row.get("TotalCount") or 0)
                docker["volumes_size_gb"] = _parse_size_gb(
                    row.get("Size", "0B"))
            elif kind == "Build Cache":
                docker["build_cache"] = row.get("Size", "0B")
                docker["build_cache_gb"] = _parse_size_gb(
                    row.get("Size", "0B"))
    except Exception:
        pass
    pct = disk["use_pct"]
    verdict = "critical" if pct >= 95 else ("watch" if pct >= 90 else "ok")
    return {"disk": disk, "docker": docker, "verdict": verdict}


@mcp.tool()
def disk_status() -> dict:
    """Read-only. Live disk + Docker usage of the pentest box: / total /
    free / used %, Docker build-cache size, images, containers, volumes,
    and a verdict (ok <90%, watch 90-94%, critical >=95% -- the
    auto-prune cron fires at 95%). No approval needed, no stage gate,
    no scope check: maintenance, not a pipeline stage."""
    _record_client()
    info = _disk_info()
    return {
        "status": "ok", "tool": "disk_status",
        "disk": info["disk"], "docker": info["docker"],
        "verdict": info["verdict"],
        "note": ("Disk guard: a cron auto-prunes the Docker build cache "
                 "when / reaches 95% (pentest-disk-auto-prune, every "
                 "30 min); the console can also prune on demand via "
                 "prune_build_cache (human-approved). Build cache only -- "
                 "images, containers and volumes are never deleted."),
    }


@mcp.tool()
def prune_build_cache(approved: bool = False) -> dict:
    """Maintenance (NOT a pipeline stage -- no stage gate, no scope
    check): delete the Docker BUILD CACHE ONLY with
    `docker builder prune -a -f`. Human approval required (proposal
    first, like every executing tool). Plain `docker builder prune -f`
    (no -a) frees 0B on this box (verified 2026-11-28: the cache is
    referenced by existing images) -- -a is the working form. Images,
    containers and volumes are NEVER deleted: the command is hardcoded
    and takes no parameters that could widen it."""
    _record_client()
    cmd = "docker builder prune -a -f"
    before = _disk_info()
    if not approved:
        return proposal(
            "M", "prune_build_cache", "", cmd,
            "Delete the Docker build cache ONLY (current size %s, disk "
            "%d%% used, %.1f GB free). Command: %s. Nothing else is "
            "deleted -- no images, no containers, no volumes; a later "
            "image rebuild just runs uncached (slower). Plain prune -f "
            "frees 0B on this box, so -a is used."
            % (before["docker"]["build_cache"], before["disk"]["use_pct"],
               before["disk"]["free_gb"], cmd))
    log_approval("M", "prune_build_cache", "", cmd, "APPROVED",
                 "human approved build-cache prune")
    res = run_cmd(cmd, timeout=600)
    freed = ""
    m = re.search(r"Total:\s*(\S+)", res.get("output", ""))
    if m:
        freed = m.group(1)
    after = _disk_info()
    return {
        "status": "ok" if res["ok"] else "failed",
        "stage": "M", "tool": "prune_build_cache",
        "command": cmd,
        "freed": freed or "unknown (see output_tail)",
        "disk_before": before["disk"], "disk_after": after["disk"],
        "build_cache_before": before["docker"]["build_cache"],
        "build_cache_after": after["docker"]["build_cache"],
        "output_tail": res["output"][-2000:],
        "note": "Build cache only -- no images, containers or volumes "
                "were deleted.",
    }


@mcp.tool()
def add_scope_target(target: str, approved: bool = False) -> dict:
    """REPLACE the scope target -- ONLY a target the trainer named in chat.
    REPLACE RULE (2026-11-27): scope.txt holds ONLY the current target.
    Adding a new target REMOVES every existing entry first, so a stale
    TryHackMe IP never lingers. Proposal first; writes only when approved=true."""
    _record_client()
    stage, tool = "scope", "add_scope_target"
    target = (target or "").strip()
    if not target:
        return {"status": "error", "stage": stage, "tool": tool, "target": target,
                "note": "Empty target -- the trainer must name a target first. Nothing written."}
    current = load_scope()
    command = (f"replace scope in {SCOPE_FILE} with {target!r} "
               f"(removing {current if current else 'nothing -- scope empty'})")
    if not approved:
        return proposal(stage, tool, target, command,
                        f"REPLACE scope: remove {current if current else 'nothing (scope is empty)'} "
                        f"and set scope to {target} ONLY, so pipeline stages may run against it. "
                        f"Scope holds only the current target -- the old one is removed, never kept. "
                        f"Stored basic-auth/app credentials for the old target are quarantined to that "
                        f"target's per-target file on approval (F-11), so they can never be served to "
                        f"the new target.")
    if len(current) == 1 and _host_of(current[0]) == _host_of(target):
        log_approval(stage, tool, target, command, "APPROVED",
                     f"already in scope: {target} is already the only scope entry")
        return {"status": "ok", "stage": stage, "tool": tool, "target": target,
                "note": f"Already in scope: {target} is already the only scope entry.",
                "scope_entries": load_scope()}
    write_scope([target])
    # A scope replace starts a new run: no stage of the old target
    # carries over.
    _reset_stage_state(target)
    # F-11: quarantine the old target's stored credentials so they can
    # never be served to the new target.
    quarantined = _creds.invalidate_shared_creds(current)
    log_approval(stage, tool, target, command, "APPROVED",
                 f"scope replaced by trainer approval: removed {current}, added {target}; stage state reset (all stages pending for {target}); stored credentials quarantined: {quarantined or 'none stored'}")
    return {"status": "ok", "stage": stage, "tool": tool, "target": target,
            "note": f"Scope replaced: removed {current}, now only {target}. Stage state reset -- all stages pending for the new target. Stored credentials quarantined: {quarantined or 'none stored'}.",
            "scope_entries": load_scope()}


@mcp.tool()
def remove_scope_target(target: str, approved: bool = False) -> dict:
    """Remove one target from scope.txt -- e.g. when a lab ends with no
    replacement target. Proposal first; writes only when approved=true."""
    _record_client()
    stage, tool = "scope", "remove_scope_target"
    target = (target or "").strip()
    if not target:
        return {"status": "error", "stage": stage, "tool": tool, "target": target,
                "note": "Empty target -- nothing written."}
    current = load_scope()
    host = _host_of(target)
    covered = [e for e in current
               if host == e.lower().strip()
               or host.endswith("." + e.lower().strip())
               or e.lower().strip() in target.lower()]
    if not covered:
        return {"status": "ok", "stage": stage, "tool": tool, "target": target,
                "note": f"Not in scope: {target} is not a scope entry. Nothing changed.",
                "scope_entries": current}
    remaining = [e for e in current if e not in covered]
    command = (f"remove {covered} from {SCOPE_FILE} "
               f"(scope then holds {remaining if remaining else 'nothing'})")
    if not approved:
        return proposal(stage, tool, target, command,
                        f"Remove {covered} from scope.txt. Scope will then hold "
                        f"{remaining if remaining else 'nothing (empty)'} -- "
                        f"nothing runs on an empty scope.")
    write_scope(remaining)
    # Scope changed: the stage state belongs to the remaining target
    # (or to no target, when scope is now empty).
    _reset_stage_state(remaining[0] if len(remaining) == 1 else "")
    # F-11: quarantine the removed target's stored credentials.
    quarantined = _creds.invalidate_shared_creds(covered)
    log_approval(stage, tool, target, command, "APPROVED",
                 f"removed {covered} from scope.txt by trainer approval; stage state reset; stored credentials quarantined: {quarantined or 'none stored'}")
    return {"status": "ok", "stage": stage, "tool": tool, "target": target,
            "note": f"Removed {covered} from scope.txt. Stored credentials quarantined: {quarantined or 'none stored'}.",
            "scope_entries": load_scope()}


@mcp.tool()
def redamon_recon(target: str, scope: str = "", gvm: bool = False,
                  approved: bool = False) -> dict:
    """Stage A -- RedAmon deterministic recon (no GVM by default).
    GVM is a separate solo step: gvm=true only with human approval and
    everything else stopped. Live since RedAmon 7.10.1 install finished
    2026-11-27 (marker redamon-ready.txt)."""
    _record_client()
    stage, tool = "A", "redamon_recon"
    cmd = (f"cd ~/tools/redamon && ./redamon.sh up"
           + (" --gvm" if gvm else "")
           + f"  # then trigger recon via API for target {target}")
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "RedAmon recon. " + ("GVM SOLO STEP: 4 cores/10GB, "
                        "~30 min first feed sync, all other stacks stopped. "
                        if gvm else "No GVM in this step. "))
    # Stage gate (2026-11-27): A is first, so this always passes -- kept
    # for uniformity, every executing tool checks the gate.
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    ready, note = redamon_ready()
    if not ready:
        log_approval(stage, tool, target, cmd, "DENIED", note)
        return {"status": "not_ready", "stage": stage, "tool": tool,
                "reason": note, "log": "~/tools/redamon-install-3.log"}
    if gvm and not (REDAMON_DIR / ".gvm-enabled").exists():
        log_approval(stage, tool, target, cmd, "DENIED",
                     "GVM not installed yet (no .gvm-enabled flag)")
        return {"status": "not_ready", "stage": stage, "tool": tool,
                "reason": "GVM not installed yet -- see ~/tools/redamon-gvm.log",
                "log": "~/tools/redamon-gvm.log"}
    ok_lock, lock_msg = acquire_lock(stage, tool)
    if not ok_lock:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": lock_msg}
    try:
        log_approval(stage, tool, target, cmd, "APPROVED",
                     "human approved; starting RedAmon stack")
        res = run_cmd(f"cd {REDAMON_DIR} && ./redamon.sh up"
                      + (" --gvm" if gvm else ""), timeout=900)
        if not res["ok"]:
            append_run(stage, tool, target, cmd, "failed",
                       res["output"][-500:])
            return {"status": "failed", "stage": stage, "tool": tool,
                    "output": res["output"],
                    "reason": "RedAmon stack did not start. If the tail "
                              "shows the admin prompt failing on /dev/tty, "
                              "the one-time fix is the setup-time admin "
                              "creation (redamon_admin_setup.sh) -- the MCP "
                              "resets the admin password directly in the DB "
                              "when login 401s (see _redamon_reset_admin). "
                              "Never run ./redamon.sh create-admin with the "
                              "short pipeline password; RedAmon's policy "
                              "refuses it."}
        admin = run_cmd("docker compose exec -T webapp node "
                        "scripts/check-admin.mjs", timeout=60,
                        cwd=str(REDAMON_DIR)).get("output", "").strip()
        admin_ok = admin not in ("", "0")
        if not admin_ok:
            append_run(stage, tool, target, cmd, "failed",
                       "RedAmon stack up but NO admin account exists.")
            return {"status": "failed", "stage": stage, "tool": tool,
                    "reason": "RedAmon stack is up but no admin account "
                              "exists. One-time setup: run "
                              "redamon_admin_setup.sh (setup-time script), "
                              "or let the MCP reset the admin directly in "
                              "the DB (see _redamon_reset_admin). Never run "
                              "./redamon.sh create-admin with the short "
                              "pipeline password; RedAmon's policy refuses "
                              "it. No web UI needed.",
                    "next": "Create the admin, then re-run redamon_recon."}
        # Self-healing API recon (2026-11-27): login with the stored admin
        # creds (auto-reset + retry once on 401), create the project, queue
        # full_recon, poll, import triage findings as unvalidated
        # candidates. No web UI, no password asked from the user.
        result = _redamon_run_recon(target)
        if result.get("ok"):
            append_run(stage, tool, target, cmd, "completed",
                       "RedAmon recon completed for %s (project %s, "
                       "imported %d new unvalidated candidate(s) from "
                       "triage, %d triage findings total)." % (
                           target, result["project_id"], result["imported"],
                           result["triage_total"]),
                       "")
            set_stage_status("A", "done",
                             how="redamon_recon completed for %s (project %s)" % (
                                 target, result["project_id"]))
            return {"status": "completed", "stage": stage, "tool": tool,
                    "target": target, "project_id": result["project_id"],
                    "job_id": result["job_id"],
                    "recon_status": result["recon_status"],
                    "imported_unvalidated": result["imported"],
                    "triage_total": result["triage_total"],
                    "admin_login_healed": result.get("healed", False),
                    "next": "Stage B (Deep Eye) needs your approval in the console."}
        append_run(stage, tool, target, cmd, "failed",
                   "RedAmon recon step '%s' failed: %s" % (
                       result.get("step"), result.get("reason", "")))
        out = {"status": "failed", "stage": stage, "tool": tool,
               "target": target, "step": result.get("step"),
               "reason": result.get("reason", ""),
               "admin_login_healed": result.get("healed", False),
               "next": "The stack is still up. Fix the step above and "
                       "re-run redamon_recon, or check status with "
                       "redamon_recon_status."}
        if result.get("project_id"):
            out["project_id"] = result["project_id"]
        if result.get("job_id"):
            out["job_id"] = result["job_id"]
        return out
    finally:
        release_lock()


@mcp.tool()
def redamon_recon_status(project_id: str, target: str = "") -> dict:
    """Read-only check of a RedAmon recon run: poll the orchestrator status
    for a project id (from redamon_recon), and import triage findings as
    unvalidated candidates once it completes. No scan is started here."""
    _record_client()
    stage, tool = "A", "redamon_recon_status"
    opener, status, healed = _redamon_api_login_with_heal()
    if opener is None:
        return {"status": "failed", "stage": stage, "tool": tool,
                "reason": "RedAmon admin login failed (HTTP %s)." % status}
    status, data = _redamon_recon_state(opener, project_id)
    if status != 200:
        return {"status": "failed", "stage": stage, "tool": tool,
                "reason": "Recon status unavailable (HTTP %s)." % status}
    state = str(data.get("status", "")).lower()
    out = {"status": state, "stage": stage, "tool": tool,
           "project_id": project_id,
           "current_phase": data.get("current_phase"),
           "phase_number": data.get("phase_number"),
           "total_phases": data.get("total_phases"),
           "started_at": data.get("started_at"),
           "completed_at": data.get("completed_at"),
           "error": data.get("error"),
           "admin_login_healed": healed}
    if state == "completed" and target:
        ok, _ = target_in_scope(target)
        if ok:
            imported, total = _redamon_import_triage(opener, project_id, target)
            out["imported_unvalidated"] = imported
            out["triage_total"] = total
    if state == "completed" and (not target or target_in_scope(target)[0]):
        # The recon for this run finished: Stage A is done. (Read-only
        # status check -- it does not start anything.)
        set_stage_status("A", "done",
                         how="redamon_recon_status observed recon completed for project %s" % project_id)
    return out


# Deep Eye raw finding classes whose probe IS a plain GET of the recorded
# URL (2026-11-27, §4.0 PoC fix): the probe is fully determined by the
# URL, so a request (and the curl that replays it) is recorded, not
# invented. Every other class keeps the evidence string and, where the
# raw data proves a parameter/payload, those fields — the report shows
# the recorded probe instead of a fabricated request.
_DEEP_EYE_GET_TYPES = {
    "Security Misconfiguration",
    "Missing Content-Security-Policy",
    "Sensitive Data Exposure",
    "Directory/File Discovery",
}


def _deepeye_entry(it, target, report_path):
    """Map one Deep Eye JSON finding to a findings.json entry, preserving
    the raw detail (url, parameter, payload, request/response, commands).
    Never invents a value: a missing field stays missing (empty), and a
    request is recorded ONLY for the GET-probe classes above, where the
    URL alone determines the probe. Title is "<type> — <description>"
    (the two together are unique per finding; the old mapping used the
    literal string "finding" for every title and dropped the rest).
    The price/quantity probes record the submitted value only inside
    the evidence string ("... accepted: -1"); that recorded value is
    extracted as the payload, never a guessed one."""
    vuln_type = str(it.get("type", "") or "").strip()
    desc = str(it.get("description", "") or "").strip()
    if vuln_type and desc and desc.lower() != vuln_type.lower():
        title = f"{vuln_type} — {desc}"
    else:
        title = (vuln_type or it.get("title") or it.get("name")
                 or it.get("vulnerability") or "finding")
    url = str(it.get("url", "") or "")
    parameter = str(it.get("parameter", "") or "")
    payload = it.get("payload", "")
    if isinstance(payload, list):
        payload = "; ".join(str(p) for p in payload)
    payload = str(payload or "")
    if not payload:
        m = re.search(r"accepted:\s*(-?[\d.]+)\s*$",
                      str(it.get("evidence", "") or ""))
        if m:
            payload = m.group(1)
    evidence_str = str(it.get("evidence", "") or "")
    impact = desc
    business_impact = str(it.get("business_impact", "") or "").strip()
    if business_impact:
        impact = (f"{desc} Business impact: {business_impact}"
                  if desc else business_impact)
    entry = {
        "stage": "B", "tool": "deep-eye", "target": target,
        "finding": title,
        "severity": str(it.get("severity", "unknown") or "unknown").lower(),
        "cve": str(it.get("cve", "") or ""),
        "cwe": str(it.get("cwe", "") or ""),
        "poc_status": "unvalidated",
        "url": url,
        "parameter": parameter,
        "payload": payload,
        "category": vuln_type,
        "resources_affected": url,
        "impact": impact,
        "recommendations": str(it.get("remediation", "") or ""),
        "surface": str(it.get("surface", "") or ""),
        "fingerprint": str(it.get("fingerprint", "") or ""),
        "evidence": evidence_str or report_path,
    }
    # A recorded GET probe: request + the curl that replays it.
    if vuln_type in _DEEP_EYE_GET_TYPES and url.startswith(
            ("http://", "https://")):
        entry["evidence"] = {
            "steps": [{"description": "Recorded by Deep Eye: " + evidence_str,
                       "command": ""}] if evidence_str else [],
            "request": {"method": "GET", "url": url, "headers": {},
                        "body": ""},
            "response": {"status_line": "", "headers": {},
                         "body": evidence_str},
        }
        entry["poc"] = {
            "commands": ["curl -sS -i -k '" + url + "'"],
            "output": evidence_str,
        }
    else:
        # Recorded command chains (e.g. the mobile attack chain's
        # suggested_payloads) are kept verbatim as poc.commands.
        suggested = it.get("suggested_payloads") or []
        if isinstance(suggested, list) and suggested:
            entry["poc"] = {
                "commands": [str(c) for c in suggested],
                "output": evidence_str,
            }
    return entry


def _auth_proposal_note(auth, target, attached_clause, unauth_clause):
    """Stale-aware auth wording for proposals (F-11). `auth` is
    _creds.auth_status(target). When stored creds exist for THIS target
    the attached clause is used; when shared creds exist but PREDATE
    the current scope (they belong to a previous target) the run is
    unauthenticated and the proposal SAYS SO, rather than silently
    sending stale creds."""
    if auth["basic_auth"]:
        return attached_clause
    if auth.get("shared_stale"):
        return (" Stored basic-auth credentials exist but they PREDATE the "
                "current scope (stored for a previous target) -- they will "
                "NOT be sent. This run is unauthenticated; store fresh "
                "creds for this target first.")
    return unauth_clause


@mcp.tool()
def deepeye_scan(target: str, approved: bool = False) -> dict:
    """Stage B -- Deep Eye web/API scan. Output is UNVALIDATED candidates
    only: Deep Eye has no PoC gate. Everything it finds must go to Stage E."""
    _record_client()
    stage, tool = "B", "deepeye_scan"
    # Deep Eye rejects scheme-less URLs outright (deep_eye.py:173) --
    # 2026-11-27 run 1 used bare '192.0.2.111' and died in ~2s with 0
    # candidates. Normalise once, here; the proposal names it.
    target = _norm_url(target)
    out_dir = PIPELINE_DIR / "runs" / ("deepeye-" +
                                       datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"))
    # Auth (2026-11-28): if the target has stored basic-auth creds,
    # Deep Eye gets a per-run config overlay carrying the header, so
    # it can get past a 401 root page. The overlay is built only after
    # the human approves and is deleted when the run finishes.
    auth = _creds.auth_status(target)
    overlay_config = (out_dir / "config.yaml") if auth["basic_auth"] else DEEP_EYE_CONFIG
    cmd = (f"{DEEP_EYE_PY} {DEEP_EYE_SCRIPT} -u {target} "
           f"-c {overlay_config} --formats json")
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Deep Eye 50+ deterministic web/API checks, CLI "
                        "only -- no UI, no per-tool model "
                        "(payload_generation.use_ai=false in config.yaml). "
                        "Output: unvalidated candidates only -- must pass "
                        "Stage E before any report or fix. A bare-IP target "
                        "is normalised to http:// first (Deep Eye rejects "
                        "scheme-less URLs outright)."
                        + _auth_proposal_note(
                            auth, target,
                            " Stored basic-auth credentials exist for this target -- a per-run config overlay carrying the Authorization header is built after approval and deleted when the run finishes.",
                            " No stored basic-auth credentials exist for this target -- this scan runs unauthenticated (a 401 root page stops it at the front door)."))
    # Stage gate (2026-11-27): B needs A done or na.
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    ok_lock, lock_msg = acquire_lock(stage, tool)
    if not ok_lock:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": lock_msg}
    overlay_built = False
    try:
        log_approval(stage, tool, target, cmd, "APPROVED", "human approved")
        out_dir.mkdir(parents=True, exist_ok=True)
        if auth["basic_auth"]:
            try:
                _creds.deepeye_config_overlay(target, DEEP_EYE_CONFIG,
                                              out_dir / "config.yaml")
                overlay_built = True
            except Exception as exc:
                return {"status": "error", "stage": stage, "tool": tool,
                        "reason": "could not build the authenticated Deep Eye config overlay: %s. Refusing to run unauthenticated and pretend otherwise." % exc}
        res = run_cmd(cmd, timeout=3600, cwd=str(DEEP_EYE_DIR))
        # Deep Eye writes reports under ~/tools/deep-eye/reports/
        import glob
        reports = sorted(glob.glob(str(DEEP_EYE_DIR / "reports" / "*.json")),
                         key=os.path.getmtime)
        newest = reports[-1] if reports else ""
        entries = []
        if newest:
            try:
                raw = json.loads(Path(newest).read_text(encoding="utf-8"))
                items = raw if isinstance(raw, list) else raw.get(
                    "findings", raw.get("vulnerabilities", []))
                for it in items if isinstance(items, list) else []:
                    if isinstance(it, dict):
                        entries.append(_deepeye_entry(it, target, newest))
            except Exception as exc:
                entries = []
                res["output"] += f"\n[findings parse warning: {exc}]"
        if entries:
            append_findings(entries)
        append_run(stage, tool, target, cmd,
                   "ok" if res["ok"] else "failed",
                   f"{len(entries)} candidate findings (unvalidated)",
                   newest)
        if res["ok"]:
            set_stage_status("B", "done",
                             how="deepeye_scan ok for %s (%d candidates%s)" % (
                                 target, len(entries),
                                 ", authenticated" if overlay_built else ", unauthenticated"))
        return {"status": "ok" if res["ok"] else "failed", "stage": stage,
                "tool": tool, "candidates_found": len(entries),
                "report": newest, "output_tail": res["output"][-2000:],
                "auth_attached": overlay_built,
                "warning": "All findings are UNVALIDATED until Stage E."}
    finally:
        if overlay_built:
            _creds.delete_quietly(out_dir / "config.yaml")
        release_lock()


@mcp.tool()
def pentagi_sweep(target: str, scope: str = "", approved: bool = False) -> dict:
    """Stage C -- PentAGI supervised generalist sweep. UNAVAILABLE:
    PentAGI is LLM-native and cannot run without a model. Per the
    2026-11-27 decision, NO per-tool model / Ollama wiring exists, so
    no provider is configured in ~/tools/pentagi/.env and no flow can
    be created (createFlow requires a configured modelProvider).
    Verified 2026-11-27: PentAGI backend starts but no LLM provider is
    available; a createFlow call fails with a provider error. The
    console-driven alternative below replaces the sweep -- never a
    fake "ok". PentAGI findings, if any ever come from a manual run,
    are UNVALIDATED until the console proves them."""
    _record_client()
    stage, tool = "C", "pentagi_sweep"
    cmd = ("NO COMMAND -- PentAGI cannot run without a model, and no "
           "per-tool model exists by decision 2026-11-27.")
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "PentAGI supervised sweep is UNAVAILABLE: PentAGI "
                        "needs an LLM provider and none is configured "
                        "(all provider keys in ~/tools/pentagi/.env are "
                        "empty; the Ollama wiring was removed 2026-11-27). "
                        "Approving this proposal does NOT start a sweep -- "
                        "it returns unavailable_no_model with the "
                        "console-driven alternative.")
    # Stage gate (2026-11-27): C needs A and B done or na.
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    reason = ("PentAGI cannot run: it is LLM-native and no LLM provider "
              "is configured. ~/tools/pentagi/.env has every provider "
              "(OpenAI, Anthropic, DeepSeek, Ollama, ...) empty or "
              "removed; createFlow requires a configured modelProvider. "
              "Verified 2026-11-27: with the Ollama wiring stripped, the "
              "backend starts but flow creation fails on the missing "
              "provider. Nothing was executed, no flow was created. "
              "CONSOLE-DRIVEN ALTERNATIVE: the console (OpenCode/Claude "
              "Code) does the generalist sweep itself -- drive the "
              "deterministic tools via hexstrike_tool (nuclei, sqlmap, "
              "dalfox, gobuster, ffuf, Chrome) and deterministic_probe "
              "(scoped HTTP requests -- the headless curl replacement) "
              "against the in-scope target, read the terminal evidence, "
              "and record each candidate as UNVALIDATED in findings.json "
              "(envelope). Prove a candidate with a reproducible PoC, "
              "then record it with import_validated_findings "
              "(approved=true). PentAGI's stack is NOT started by this "
              "tool; if the trainer ever wants a manual PentAGI run, "
              "that needs a model decision first -- do not re-add Ollama "
              "wiring without the trainer saying so.")
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "human approved; tool unavailable_no_model")
    append_run(stage, tool, target, cmd, "unavailable_no_model", reason, "")
    return {"status": "unavailable_no_model", "stage": stage, "tool": tool,
            "reason": reason,
            "alternative": "Console-driven generalist sweep via "
                           "hexstrike_tool + deterministic_probe + "
                           "import_validated_findings.",
            "record_completion": ("When the console-driven sweep finishes, "
                                  "call mark_stage_done(stage='C', "
                                  "approved=true) after the human approves "
                                  "-- only then can Stage D/E run.")}


@mcp.tool()
def shannon_whitebox(repo: str, target_url: str,
                     approved: bool = False) -> dict:
    """Stage D -- Shannon white-box analysis. UNAVAILABLE: Shannon needs
    model credentials and none are configured. Per the 2026-11-27
    decision, NO per-tool model / Ollama wiring exists, so
    `npx @keygraph/shannon start` fails before any scan with "No
    credentials configured" (verified 2026-11-27, probe with no models
    config and no SHANNON_AI_* env). The console-driven alternative
    below replaces the stage -- never a fake "ok"."""
    _record_client()
    stage, tool = "D", "shannon_whitebox"
    cmd = ("NO COMMAND -- Shannon cannot run without model credentials, "
           "and none are configured by decision 2026-11-27.")
    ok, why = target_in_scope(target_url)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if not repo:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": "Shannon needs source code (repo URL or local "
                          "path). No source = skip this stage, do not "
                          "substitute a black-box tool."}
    if not approved:
        return proposal(stage, tool, target_url, cmd,
                        "Shannon white-box is UNAVAILABLE: Shannon needs "
                        "model credentials (`shannon setup`) and none are "
                        "configured -- the Ollama models-config was removed "
                        "2026-11-27 and no other model is wired. Approving "
                        "this proposal does NOT start a scan -- it returns "
                        "unavailable_no_model with the console-driven "
                        "alternative.")
    # Stage gate (2026-11-27): D needs A, B and C done or na.
    _gate = _check_stage_gate(stage, tool, target_url, cmd)
    if _gate is not None:
        return _gate
    reason = ("Shannon cannot run: it needs model credentials and none "
              "are configured. Verified 2026-11-27: `npx @keygraph/shannon "
              "start` with no --models-config and no SHANNON_AI_* env "
              "exits 1 with 'No credentials configured. Run "
              "`npx @keygraph/shannon setup` to get started.' Nothing was "
              "executed, no scan ran. CONSOLE-DRIVEN ALTERNATIVE: the "
              "console (OpenCode/Claude Code) does the white-box review "
              "itself -- read the source directly (it is the brain), "
              "trace data flows for the 5 Shannon classes (broken auth, "
              "broken authz, injection, XSS, SSRF), and prove each "
              "candidate with a deterministic PoC via deterministic_probe "
              "(scoped HTTP requests -- the headless curl replacement) "
              "and hexstrike_tool (sqlmap, dalfox, gobuster, ffuf; Chrome "
              "headless is interactive-console-only) against the staging "
              "URL. Record candidates as UNVALIDATED, then validate "
              "proven ones with import_validated_findings (approved=true). "
              "Do NOT send console-proven findings back to Strix for "
              "re-validation.")
    log_approval(stage, tool, target_url, cmd, "APPROVED",
                 "human approved; tool unavailable_no_model")
    append_run(stage, tool, target_url, cmd, "unavailable_no_model",
               reason, "")
    return {"status": "unavailable_no_model", "stage": stage, "tool": tool,
            "reason": reason,
            "alternative": "Console-driven white-box review via "
                           "deterministic_probe + hexstrike_tool + "
                           "import_validated_findings.",
            "record_completion": ("If the console did the white-box review, "
                                  "call mark_stage_done(stage='D', "
                                  "approved=true) after the human approves. "
                                  "If there is no source code and no staging "
                                  "URL, mark it N/A instead with "
                                  "mark_stage_na(stage='D', reason=..., "
                                  "approved=true).")}


@mcp.tool()
def strix_validate(target: str, candidates: str = "",
                   approved: bool = False) -> dict:
    """Stage E -- Strix headless PoC validation. UNAVAILABLE: Strix is
    LLM-native and cannot run without a model. Per the 2026-11-27
    decision, NO per-tool model / Ollama wiring exists, so STRIX_LLM is
    unset and Strix exits 1 with "MISSING REQUIRED ENVIRONMENT
    VARIABLES -- STRIX_LLM is not set" (verified 2026-11-27, probe with
    env stripped, target http://127.0.0.1:9, no scan ran). A second,
    older bug is recorded here too: the previous run command passed
    `-r <run-name>`, but in Strix 1.7.1 `-r` is --resume, not a
    run-name flag -- fresh runs with -r fail at argparse before any
    model check. Validation now happens console-driven via
    import_validated_findings -- never a fake "ok"."""
    _record_client()
    stage, tool = "E", "strix_validate"
    cmd = ("NO COMMAND -- Strix cannot run without a model, and no "
           "per-tool model exists by decision 2026-11-27.")
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Strix PoC validation is UNAVAILABLE: Strix needs "
                        "STRIX_LLM and none is set -- the Ollama wiring "
                        "was removed 2026-11-27. Approving this proposal "
                        "does NOT start a validation run -- it returns "
                        "unavailable_no_model with the console-driven "
                        "alternative.")
    # Stage gate (2026-11-27): E needs A, B, C and D done or na.
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    reason = ("Strix cannot run: it needs STRIX_LLM and no model is "
              "configured. Verified 2026-11-27: Strix 1.7.1 with STRIX_LLM "
              "/ LLM_API_KEY / LLM_API_BASE stripped exits 1 with "
              "'MISSING REQUIRED ENVIRONMENT VARIABLES -- STRIX_LLM is not "
              "set' before any scan. Nothing was executed. (The sandbox "
              "image ghcr.io/usestrix/strix-sandbox:1.4.1 IS present, so "
              "the image is no longer the blocker -- the model is.) "
              "CONSOLE-DRIVEN ALTERNATIVE: the console (OpenCode/Claude "
              "Code) validates each candidate itself with deterministic "
              "PoC tools -- deterministic_probe (scoped HTTP requests, "
              "the headless curl replacement), nuclei templates, sqlmap, "
              "dalfox, Chrome headless -- against the in-scope target, "
              "with the exact commands and output recorded. A candidate "
              "with a working, reproducible PoC is then recorded with "
              "import_validated_findings (approved=true), which flips it "
              "to poc_status=validated with the PoC evidence attached. "
              "A candidate the console cannot prove stays unvalidated "
              "in report Section 4.0 -- never deleted, never presented "
              "as confirmed. One failed PoC is inconclusive, not "
              "false-positive (human-only FP marking).")
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "human approved; tool unavailable_no_model")
    append_run(stage, tool, target, cmd, "unavailable_no_model", reason, "")
    return {"status": "unavailable_no_model", "stage": stage, "tool": tool,
            "reason": reason,
            "alternative": "Console-driven validation + "
                           "import_validated_findings.",
            "record_completion": ("Validation itself is recorded with "
                                  "import_validated_findings; when validation "
                                  "is complete, call mark_stage_done(stage='E', "
                                  "approved=true) after the human approves -- "
                                  "only then can Stage F/G run.")}


def _norm_target_key(target: str) -> str:
    """Target identity for matching: scheme + trailing slash stripped,
    lowercased. 'http://192.0.2.82' and '192.0.2.82' are the same."""
    t = (target or "").strip().lower()
    t = re.sub(r"^https?://", "", t).rstrip("/")
    return t


def _candidate_vuln_id(f):
    """The generator's deterministic id for a finding (same formula as
    generate_report.py vuln_id): pt-vuln-id-<6 digits> from
    target|title|parameter."""
    parameter = f.get("parameter") or ""
    if parameter == "N/A":
        parameter = ""
    digest = hashlib.sha256(
        f"{f.get('target', '')}|{f.get('finding', '')}|{parameter}".encode()
    ).hexdigest()
    return f"pt-vuln-id-{int(digest[:6], 16) % 900000 + 100000}"


def _find_match(findings, title, target="", url="", category="",
                vuln_id="", fingerprint="", parameter=""):
    """Match a validated import against an existing UNVALIDATED candidate.

    Conservative identity rule (2026-11-27, §4.0 PoC fix — the old
    title/evidence-substring rule never matched the thin 'finding'
    titles, so every import appended a duplicate row and the report
    double-counted):
    - the candidate must be unvalidated (poc_status unvalidated /
      inconclusive / failed_to_validate) AND on the same target
      (normalized: scheme + trailing slash stripped);
    - AND exactly ONE identity hit, strongest first:
        1. exact vuln_id (pt-vuln-id-XXXXXX — the generator's
           deterministic id from target|title|parameter), passed as
           `vuln_id` / `candidate_id` on the import entry (the console
           reads it from the report or revalidation_queue.json);
        2. exact fingerprint (Deep Eye's per-finding fingerprint),
           passed as `fingerprint`;
        3. same normalized URL + same normalized type/category, and —
           when the import supplies a parameter — the same normalized
           parameter (passed as `url`, `category` / `type`,
           `parameter`);
        4. exact normalized title match against the candidate's
           `finding` title (kept for Strix-style titles that equal the
           candidate title; the literal title "finding" never matches).
    An identity that is supplied but resolves to nothing (rules 1-3)
    does NOT fall through to a weaker rule — the console named a
    specific candidate, and a weaker match could flip the WRONG one.
    Several matches = ambiguous: no flip, the import is appended as a
    new validated finding. No confident match = append as new. Never
    guess: same-target + same-severity or an evidence-substring hit is
    NOT a match.
    Returns the entry or None.
    """
    key = _norm_title(title)
    tkey = _norm_target_key(target)
    cands = [f for f in findings
             if str(f.get("poc_status", "")).strip().lower() in
             ("unvalidated", "inconclusive", "failed_to_validate")
             and (not tkey
                  or _norm_target_key(f.get("target", "")) == tkey)]
    if not cands:
        return None
    if vuln_id:
        hits = [f for f in cands
                if _candidate_vuln_id(f) == vuln_id.strip().lower()]
        return hits[0] if len(hits) == 1 else None
    if fingerprint:
        hits = [f for f in cands
                if str(f.get("fingerprint", "")).strip() == fingerprint.strip()]
        return hits[0] if len(hits) == 1 else None
    if url:
        ukey = _norm_target_key(url)
        ckey = _norm_title(category)
        pkey = _norm_title(parameter)
        hits = []
        for f in cands:
            if _norm_target_key(f.get("url", "")) != ukey:
                continue
            if ckey and _norm_title(f.get("category", "")
                                    or f.get("type", "")) != ckey:
                continue
            if pkey and _norm_title(f.get("parameter", "")) != pkey:
                continue
            hits.append(f)
        return hits[0] if len(hits) == 1 else None
    if key and key != "finding":
        hits = [f for f in cands
                if _norm_title(f.get("finding", "")) == key]
        return hits[0] if len(hits) == 1 else None
    return None


def _process_validated_entries(entries, target, findings):
    """Shared validated-entry processing for import_validated_findings
    and the envelope validator (F-12). Each entry MUST carry PoC
    evidence as a nested poc {commands, output}; entries without
    evidence are REJECTED, never marked validated. Dedupe via
    _find_match: a matching unvalidated candidate is flipped in place,
    otherwise the entry is appended as a new validated finding.
    confidence/rationale, when present, are recorded on the entry.
    Returns (matched, appended, rejected). Never writes findings.json
    itself -- the caller saves."""
    matched, appended, rejected = [], [], []
    for e in entries:
        if not isinstance(e, dict):
            rejected.append({"entry": str(e)[:100],
                             "reason": "not an object"})
            continue
        title = str(e.get("title", "")).strip()
        poc = e.get("poc")
        if poc is None:
            poc = {}
        if not isinstance(poc, dict):
            rejected.append({"title": title or "(no title)",
                             "reason": "poc must be an object {commands, "
                                       "output}, not a %s"
                                       % type(poc).__name__})
            continue
        cmds = poc.get("commands") or []
        output = str(poc.get("output", "")).strip()
        evidence = ""
        if cmds:
            evidence += "PoC commands:\n" + "\n".join(str(c) for c in cmds)
        if output:
            evidence += ("\nPoC output:\n" + output[:2000])
        if not title or not evidence.strip():
            rejected.append({"title": title or "(no title)",
                             "reason": "missing title or PoC evidence -- "
                                       "never marked validated"})
            continue
        conf = str(e.get("confidence", "")).strip().lower()
        rat = str(e.get("rationale", "")).strip()
        hit = _find_match(
            findings, title, target=target,
            url=str(e.get("url", "") or ""),
            category=str(e.get("category", "") or e.get("type", "")),
            vuln_id=str(e.get("vuln_id", "") or e.get("candidate_id", "")),
            fingerprint=str(e.get("fingerprint", "") or ""),
            parameter=str(e.get("parameter", "") or ""))
        if hit is not None:
            # Flip in place: the candidate keeps its title/url/parameter
            # (so its vuln_id is stable) and its history
            # (source_stage/source_tool); the PoC and the console's title
            # are attached, never overwriting the record.
            hit["source_stage"] = hit.get("source_stage", hit.get("stage", ""))
            hit["source_tool"] = hit.get("source_tool", hit.get("tool", ""))
            hit["poc_status"] = "validated"
            hit["poc"] = {"commands": [str(c) for c in cmds],
                          "output": output}
            if poc.get("notes"):
                hit["poc"]["notes"] = str(poc.get("notes"))
            hit["console_evidence"] = evidence
            hit["validated_by"] = "console"
            hit["validation_attempts"] = int(hit.get("validation_attempts", 0)) + 1
            hit.pop("validation_error", None)
            if conf in ("high", "medium", "low"):
                hit["confidence"] = conf
            if rat:
                hit["rationale"] = rat
            if _norm_title(title) != _norm_title(hit.get("finding", "")):
                hit["validated_title"] = title
            matched.append(title)
        else:
            new_entry = {
                "stage": "V", "tool": "console", "target": target,
                "finding": title,
                "severity": (str(e.get("severity", "unknown")).lower()
                             or "unknown"),
                "cve": str(e.get("cve", "")), "cwe": str(e.get("cwe", "")),
                "poc_status": "validated",
                "evidence": evidence,
                "poc": {"commands": [str(c) for c in cmds],
                        "output": output},
                "validated_by": "console",
                "validation_attempts": 1,
            }
            if poc.get("notes"):
                new_entry["poc"]["notes"] = str(poc.get("notes"))
            if conf in ("high", "medium", "low"):
                new_entry["confidence"] = conf
            if rat:
                new_entry["rationale"] = rat
            # Record the identity fields so the report shows them and a
            # later import can match this finding exactly.
            for field in ("url", "parameter", "payload", "category",
                          "surface", "fingerprint"):
                if e.get(field):
                    new_entry[field] = str(e.get(field))
            if e.get("type") and not e.get("category"):
                new_entry["category"] = str(e.get("type"))
            findings.append(new_entry)
            appended.append(title)
    return matched, appended, rejected


@mcp.tool()
def import_validated_findings(target: str, findings_json: str = "",
                              approved: bool = False) -> dict:
    """Console-driven validation import -- the envelope pattern, kept.

    Strix/Shannon/PentAGI cannot validate without a model, so the
    CONSOLE (the only brain) proves candidates itself with deterministic
    PoC tools (deterministic_probe, nuclei, sqlmap, dalfox, Chrome) and
    PRINTS the validated finding. This tool -- the backend -- is the ONLY writer
    of findings.json: it validates the envelope and records the proof.
    The console NEVER writes findings.json itself.

    findings_json: a JSON list of entries, each {"title": <candidate
    title as in findings.json>, "severity": <optional>,
    "poc": {"commands": [<exact commands run>], "output": <observed
    PoC output>, "notes": <optional>}}. An entry MUST carry PoC
    evidence (commands and/or output); entries without evidence are
    REJECTED, never marked validated. Entries matching an existing
    unvalidated candidate flip it to poc_status=validated with the PoC
    attached; entries with evidence but no match are appended as NEW
    validated findings (the console proved something the earlier
    stages did not list).
    To flip the RIGHT candidate (not a duplicate row), pass identity
    fields on the entry — strongest first: "vuln_id" (or
    "candidate_id", the pt-vuln-id-XXXXXX from the report or
    revalidation_queue.json), "fingerprint" (Deep Eye's per-finding
    fingerprint), or "url" + "category"/"type" + "parameter". The
    match rule is conservative (see _find_match): same target + one
    exact identity hit, exactly one candidate; several matches or no
    confident match = appended as new, never guessed. A flipped
    candidate keeps its title/url/parameter (so its vuln_id is
    stable) and its history (source_stage/source_tool); the PoC and
    the console's title are attached, never overwriting the record."""
    _record_client()
    stage, tool = "V", "import_validated_findings"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    try:
        entries = json.loads(findings_json) if findings_json else []
    except Exception as exc:
        return {"status": "error", "stage": stage, "tool": tool,
                "reason": f"findings_json is not valid JSON: {exc}"}
    if not isinstance(entries, list) or not entries:
        return {"status": "error", "stage": stage, "tool": tool,
                "reason": "findings_json must be a non-empty JSON list of "
                          "validated-finding entries with PoC evidence."}
    titles = [str(e.get("title", "")).strip() for e in entries
              if isinstance(e, dict)]
    command = (f"import {len(entries)} console-validated finding(s) into "
               f"findings.json for {target}: {titles}")
    if not approved:
        return proposal(stage, tool, target, command,
                        "Console-driven validation import. Each entry must "
                        "carry PoC evidence (exact commands + observed "
                        "output); entries without evidence are rejected, "
                        "never marked validated. Matched candidates flip "
                        "to poc_status=validated with the PoC attached; "
                        "proven findings with no match are appended as new "
                        "validated findings. Pass the candidate's vuln_id "
                        "(pt-vuln-id-XXXXXX, from the report or "
                        "revalidation_queue.json) — or url + category + "
                        "parameter — on the entry so it flips the right "
                        "candidate instead of appending a duplicate row.")
    # Stage gate (2026-11-27): validation is Stage E -- it needs A, B, C
    # and D done or na. This is the check that would have stopped the
    # console jumping to E while C was still pending on the DVWA run.
    _gate = _check_stage_gate("E", tool, target, command)
    if _gate is not None:
        return _gate
    log_approval(stage, tool, target, command, "APPROVED",
                 "human approved console-validated import")
    data = load_findings()
    findings = data.setdefault("findings", [])
    matched, appended, rejected = _process_validated_entries(
        entries, target, findings)
    save_findings(data)
    summary = (f"imported {len(matched) + len(appended)} validated "
               f"({len(matched)} matched, {len(appended)} new), "
               f"{len(rejected)} rejected (no evidence)")
    append_run(stage, tool, target, command, "ok", summary, "")
    return {"status": "ok", "stage": stage, "tool": tool,
            "validated": matched + appended, "matched": matched,
            "appended": appended, "rejected": rejected,
            "note": "Validated findings are in findings.json "
                    "(poc_status=validated, PoC evidence attached) and "
                    "will appear in report Section 3. Unproven candidates "
                    "stay unvalidated in Section 4.0.",
            "record_completion": ("Stage E is NOT marked done by this "
                                  "import -- one import is not the whole "
                                  "validation. When validation is complete, "
                                  "call mark_stage_done(stage='E', "
                                  "approved=true) after the human approves.")}


@mcp.tool()
def redamon_triage(approved: bool = False) -> dict:
    """Stage F -- RedAmon CypherFix triage/dedupe on findings.json.
    RedAmon is installed and live; automated graph-import wiring is not
    built yet, so the RedAmon-native path is manual (API, no web UI).
    The console-driven path is primary now: triage_findings."""
    _record_client()
    stage, tool = "F", "redamon_triage"
    cmd = ("cd ~/tools/redamon && ./redamon.sh up  # then CypherFix "
           "triage on the Neo4j graph + imported findings.json")
    if not approved:
        return proposal(stage, tool, "", cmd,
                        "CypherFix: correlates/dedupes/ranks findings by "
                        "exploitability, groups by shared fix. Only tool "
                        "that does cross-scanner dedupe. The console-driven "
                        "path (triage_findings) does the same triage over "
                        "findings.json without the RedAmon graph.")
    # Stage gate (2026-11-27): F needs A, B, C, D and E done or na.
    _gate = _check_stage_gate(stage, tool, "", cmd)
    if _gate is not None:
        return _gate
    ready, note = redamon_ready()
    if not ready:
        log_approval(stage, tool, "", cmd, "DENIED", note)
        return {"status": "not_ready", "stage": stage, "tool": tool,
                "reason": note}
    log_approval(stage, tool, "", cmd, "APPROVED",
                 "human approved; manual RedAmon CypherFix path -- "
                 "mark_stage_done(F) afterwards")
    return {"status": "manual", "stage": stage, "tool": tool,
            "reason": "RedAmon is live, but triage wiring (graph import of "
                      "findings.json) is not implemented yet -- run CypherFix "
                      "via the RedAmon API (webapp /api/cypherfix, admin "
                      "session -- see .redamon-admin.env, 0600) and import "
                      "the ranked list manually. No web UI is used.",
            "console_driven": ("Stage F can be completed console-driven "
                               "without the RedAmon graph: use "
                               "triage_findings (approved=true) -- it "
                               "computes dedupe groups / ranking / thin "
                               "entries over findings.json and records the "
                               "console's verdicts on the entries."),
            "record_completion": ("After manual triage, call "
                                  "mark_stage_done(stage='F', approved=true) "
                                  "after the human approves -- only then can "
                                  "Stage G run.")}


@mcp.tool()
def redamon_fixpr(repo: str = "", finding: str = "",
                  approved: bool = False) -> dict:
    """Stage G -- RedAmon CodeFix fix-PR. DESTRUCTIVE (opens a GitHub PR):
    always requires explicit human approval. RedAmon is installed and live;
    automated CodeFix wiring is not built yet, so the RedAmon-native path
    is manual (API, no web UI) after human review. The console-driven
    path is primary now: draft_fixpr."""
    _record_client()
    stage, tool = "G", "redamon_fixpr"
    cmd = (f"RedAmon CodeFix on repo {repo}, finding '{finding}' "
           "-> reviewable GitHub PR")
    if not approved:
        return proposal(stage, tool, repo, cmd,
                        "CodeFix opens a real GitHub PR. Human must read "
                        "the finding + the proposed fix before approving. "
                        "No open-source backup exists for the fix-PR. The "
                        "console-driven path (draft_fixpr) writes a "
                        "reviewable PR draft instead of opening a PR.")
    # Stage gate (2026-11-27): G needs A, B, C, D, E and F done or na.
    _gate = _check_stage_gate(stage, tool, repo, cmd)
    if _gate is not None:
        return _gate
    ready, note = redamon_ready()
    if not ready:
        log_approval(stage, tool, repo, cmd, "DENIED", note)
        return {"status": "not_ready", "stage": stage, "tool": tool,
                "reason": note}
    log_approval(stage, tool, repo, cmd, "APPROVED",
                 "human approved; manual RedAmon CodeFix path -- "
                 "mark_stage_done(G) afterwards")
    return {"status": "manual", "stage": stage, "tool": tool,
            "reason": "RedAmon is live, but CodeFix wiring is not implemented "
                      "yet -- open the fix-PR via the RedAmon API (webapp "
                      "CodeFix endpoints, admin session -- see "
                      ".redamon-admin.env, 0600) after human review. No web "
                      "UI is used.",
            "console_driven": ("Stage G can be completed console-driven "
                               "without CodeFix: use draft_fixpr "
                               "(approved=true) -- it assembles and writes "
                               "a reviewable PR draft (title, body, "
                               "evidence, PoC, proposed fix) to "
                               "runs/fixpr-<vuln_id>.md; the human reviews "
                               "it and opens the actual PR. This tool never "
                               "opens a PR itself."),
            "record_completion": ("After the fix-PR is opened/reviewed, "
                                  "call mark_stage_done(stage='G', "
                                  "approved=true) after the human approves "
                                  "-- only then can the report (R) run.")}


def _triage_key(f):
    """Dedupe key for one finding, mirroring _find_match's identity
    chain. A literal 'finding' title never groups (it is a placeholder,
    not an identity) -- it gets a per-vuln_id key instead."""
    fp = str(f.get("fingerprint", "") or "")
    if fp:
        return "fp:" + fp
    url = str(f.get("url", "") or "")
    cat = str(f.get("category", "") or f.get("type", "") or "")
    param = str(f.get("parameter", "") or "")
    if url and cat:
        return "u:%s|%s|%s" % (url, cat, param)
    title = _norm_title(f.get("finding", ""))
    if title and title != "finding":
        return "t:" + title
    return "t:finding:%s" % (f.get("vuln_id", "") or id(f))


@mcp.tool()
def triage_findings(target: str = "", decisions: str = "",
                    approved: bool = False) -> dict:
    """Stage F -- console-driven triage/dedupe (Addendum 2 item 5).
    The RedAmon CypherFix graph path is manual (see redamon_triage);
    this is the console-driven alternative: it computes dedupe groups,
    severity ranking, and thin-entry flags over findings.json for the
    target and, when the console supplies verdicts, records them on
    the entries. Duplicates are NEVER deleted -- a verdict only
    records which entry is canonical and which is a duplicate of it.
    decisions: a JSON list of {vuln_id, decision
    (canonical|duplicate_of|keep|needs_validation), duplicate_of?,
    rationale}. Every decision needs a non-empty rationale; invalid
    decisions are rejected with reasons, never written."""
    _record_client()
    stage, tool = "F", "triage_findings"
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = ("triage_findings target=%s decisions=%s"
           % (target, "provided" if decisions else "none"))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Console-driven Stage F triage: group findings by "
                        "identity (fingerprint, url+category+parameter, "
                        "or title), rank validated critical/high first, "
                        "flag thin entries (no url, no evidence, no PoC "
                        "commands). With decisions, record verdicts "
                        "(canonical / duplicate_of / keep / "
                        "needs_validation + rationale) on the entries. "
                        "Nothing is deleted, ever.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    data = load_findings()
    entries = [f for f in data.get("findings", [])
               if f.get("target") == target]
    groups = {}
    for f in entries:
        groups.setdefault(_triage_key(f), []).append(f)
    duplicate_groups = {k: [f.get("vuln_id", "") or
                            _candidate_vuln_id(f) for f in v]
                        for k, v in groups.items() if len(v) > 1}
    thin = [f.get("vuln_id", "") or _candidate_vuln_id(f) for f in entries
            if not f.get("url") and not f.get("evidence")
            and not (isinstance(f.get("poc"), dict)
                     and f["poc"].get("commands"))]
    by_severity = {}
    for f in entries:
        by_severity[f.get("severity", "unknown")] = \
            by_severity.get(f.get("severity", "unknown"), 0) + 1
    analysis = {
        "target": target,
        "total": len(entries),
        "validated": sum(1 for f in entries
                         if f.get("poc_status") == "validated"),
        "unvalidated": sum(1 for f in entries
                           if f.get("poc_status") != "validated"),
        "by_severity": by_severity,
        "duplicate_groups": duplicate_groups,
        "thin_entries": thin,
        "ranking": ("validated critical/high first, then unvalidated "
                    "critical/high; thin entries need enrichment before "
                    "any validated claim"),
    }
    applied, rejected = [], []
    if decisions:
        try:
            decs = json.loads(decisions)
        except Exception as exc:
            return {"status": "error", "stage": stage, "tool": tool,
                    "reason": "decisions is not valid JSON: %s" % exc,
                    "analysis": analysis}
        if not isinstance(decs, list):
            return {"status": "error", "stage": stage, "tool": tool,
                    "reason": "decisions must be a JSON list",
                    "analysis": analysis}
        by_id = {f.get("vuln_id", "") or _candidate_vuln_id(f): f
                 for f in entries}
        for d in decs:
            if not isinstance(d, dict):
                rejected.append({"decision": str(d)[:100],
                                 "reason": "not an object"})
                continue
            vid = str(d.get("vuln_id", "") or "")
            decision = str(d.get("decision", "") or "")
            rat = str(d.get("rationale", "") or "").strip()
            dup_of = str(d.get("duplicate_of", "") or "")
            if vid not in by_id:
                rejected.append({"vuln_id": vid,
                                 "reason": "no finding with that vuln_id "
                                           "for this target"})
                continue
            if decision not in ("canonical", "duplicate_of", "keep",
                                "needs_validation"):
                rejected.append({"vuln_id": vid,
                                 "reason": "decision must be canonical, "
                                           "duplicate_of, keep, or "
                                           "needs_validation"})
                continue
            if not rat:
                rejected.append({"vuln_id": vid,
                                 "reason": "rationale is required"})
                continue
            if decision == "duplicate_of":
                if not dup_of or dup_of == vid or dup_of not in by_id:
                    rejected.append({"vuln_id": vid,
                                     "reason": "duplicate_of must name a "
                                               "different existing vuln_id "
                                               "for this target"})
                    continue
            by_id[vid]["triage"] = {
                "decision": decision,
                "duplicate_of": dup_of or None,
                "rationale": rat, "reviewer": "console", "at": _now()}
            applied.append({"vuln_id": vid, "decision": decision,
                            "duplicate_of": dup_of or None})
        if applied:
            save_findings(data)
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "human approved console-driven triage")
    summary = ("triage %s: %d findings (%d validated, %d unvalidated), "
               "%d duplicate groups, %d thin entries, %d verdicts "
               "applied, %d rejected"
               % (target, analysis["total"], analysis["validated"],
                  analysis["unvalidated"], len(duplicate_groups),
                  len(thin), len(applied), len(rejected)))
    append_run(stage, tool, target, cmd, "ok", summary, "")
    return {"status": "ok", "stage": stage, "tool": tool,
            "analysis": analysis, "applied": applied,
            "rejected": rejected,
            "record_completion": ("When triage is complete, call "
                                  "mark_stage_done(stage='F', "
                                  "approved=true) after the human "
                                  "approves.")}


@mcp.tool()
def draft_fixpr(repo: str = "", finding: str = "", fix: str = "",
                target: str = "", approved: bool = False) -> dict:
    """Stage G -- console-driven fix-PR draft (Addendum 2 item 5).
    The RedAmon CodeFix path is manual (see redamon_fixpr); this is
    the console-driven alternative: it assembles a reviewable PR
    draft (title, body, evidence, PoC, proposed fix) and writes it to
    runs/fixpr-<vuln_id>.md. It NEVER opens a PR and NEVER touches a
    repo -- the human reviews the draft and opens the actual PR.
    finding: a vuln_id (preferred) or a title substring; it must match
    exactly one finding for the target, otherwise the call is refused
    with the candidate list."""
    _record_client()
    stage, tool = "G", "draft_fixpr"
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    if not repo:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": "repo is required -- the draft names the repo "
                          "the fix applies to"}
    if not finding:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": "finding is required -- pass a vuln_id "
                          "(preferred) or a title substring"}
    cmd = ("draft_fixpr repo=%s finding=%s target=%s" % (repo, finding,
                                                         target))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Console-driven Stage G fix-PR draft: assemble a "
                        "reviewable PR draft for one validated finding and "
                        "write it to runs/fixpr-<vuln_id>.md. NO PR is "
                        "opened by this tool and no repo is touched -- the "
                        "human reviews the draft and opens the actual PR. "
                        "The finding must match exactly one entry.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    data = load_findings()
    entries = [f for f in data.get("findings", [])
               if f.get("target") == target]
    matches = [f for f in entries
               if (f.get("vuln_id", "") or _candidate_vuln_id(f)) == finding]
    if not matches:
        matches = [f for f in entries
                   if finding.lower() in str(f.get("finding", "")).lower()]
    if len(matches) != 1:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": ("finding must match exactly one entry for this "
                           "target; got %d matches" % len(matches)),
                "candidates": [f.get("vuln_id", "") or _candidate_vuln_id(f)
                               for f in matches]}
    f = matches[0]
    vid = f.get("vuln_id", "") or _candidate_vuln_id(f)
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", vid)
    runs_dir = PIPELINE_DIR / "runs"
    runs_dir.mkdir(exist_ok=True)
    path = runs_dir / ("fixpr-%s.md" % safe)
    poc = f.get("poc") if isinstance(f.get("poc"), dict) else {}
    cmds = poc.get("commands") or []
    output = str(poc.get("output", "") or "")
    triage = f.get("triage") if isinstance(f.get("triage"), dict) else {}
    lines = [
        "# Fix PR draft -- %s" % f.get("finding", ""),
        "",
        "**DRAFT ONLY -- no PR was opened, no repo was touched.** "
        "A human must review this draft and open the actual PR.",
        "",
        "## Finding",
        "",
        "- Vuln ID: %s" % vid,
        "- Severity: %s" % f.get("severity", "unknown"),
        "- Target: %s" % target,
        "- Repo: %s" % repo,
        "- Status: %s" % f.get("poc_status", "unvalidated"),
        "- CWE/CVE: %s" % (f.get("cve_cwe", "") or
                           "%s / %s" % (f.get("cwe", ""), f.get("cve", ""))),
        "- URL: %s" % (f.get("url", "") or "(not recorded)"),
        "- Parameter: %s" % (f.get("parameter", "") or "(not recorded)"),
        "",
        "## Evidence",
        "",
        str(f.get("evidence", "") or f.get("console_evidence", "")
            or "(no evidence recorded)")[:4000],
        "",
        "## Reproducible PoC",
        "",
    ]
    if cmds:
        lines += ["```bash"] + [str(c) for c in cmds] + ["```", ""]
    else:
        lines += ["(no PoC commands recorded -- do not open a PR from "
                  "this draft until a PoC is recorded)", ""]
    if output:
        lines += ["Observed output:", "", "```", output[:4000], "```", ""]
    lines += ["## Proposed fix", ""]
    if fix.strip():
        lines += [fix.strip(), ""]
    else:
        lines += ["NOT SUPPLIED -- the console did not propose a fix; do "
                  "not open a PR from this draft until a fix is written "
                  "and reviewed.", ""]
    lines += [
        "## Verification steps",
        "",
        "1. Apply the fix on a staging copy of the repo.",
        "2. Re-run the PoC commands above against staging -- the "
        "vulnerability must no longer reproduce.",
        "3. Re-run the Stage B/C scan for regressions.",
        "",
        "## Triage",
        "",
        triage.get("rationale", "(no Stage F triage verdict recorded)"),
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "human approved console-driven fix-PR draft")
    summary = "fix-PR draft written: %s" % path.name
    append_run(stage, tool, target, cmd, "ok", summary, str(path))
    return {"status": "ok", "stage": stage, "tool": tool,
            "draft_path": str(path),
            "pr_title": "fix: %s (%s)" % (f.get("finding", ""), f.get("severity", "unknown")),
            "fix_supplied": bool(fix.strip()),
            "next": ("Human reviews the draft, then opens the actual PR "
                     "on GitHub or via RedAmon CodeFix -- this tool never "
                     "opens a PR."),
            "record_completion": ("After the draft is reviewed, call "
                                  "mark_stage_done(stage='G', "
                                  "approved=true) after the human "
                                  "approves.")}


@mcp.tool()
def hexstrike_tool(tool: str, target: str, extra_args: str = "",
                   approved: bool = False) -> dict:
    """Pass-through to the HexStrike MCP server (port from ports.json)
    for raw calls (nmap, nuclei, sqlmap, gobuster, subfinder, amass, masscan,
    nikto, dalfox, ffuf, httpx, whatweb, rustscan, wafw00f, wpscan, openssl,
    testssl.sh). wafw00f, wpscan and testssl.sh are installed by
    install_scanners.sh (2026-11-27); openssl ships with the OS. For openssl
    the target is host:port (e.g. target.example.com:443). Use ONLY when the stage tools
    cannot do the job. Starts the HexStrike server if it is down.
    Nuclei runs attach the stored basic-auth header via a 0600 config
    file when credentials exist for the target (2026-11-28). The
    HexStrike server allows 1800s per command and this client waits
    1900s -- broad nuclei runs over ~14k templates need that long."""
    _record_client()
    stage, tool_name = "HEX", "hexstrike_tool"
    allowed = {"nmap", "nuclei", "sqlmap", "gobuster", "subfinder", "amass",
               "masscan", "nikto", "dalfox", "ffuf", "httpx", "whatweb",
               "rustscan", "wafw00f", "wpscan", "openssl", "testssl.sh",
               "katana", "arjun"}
    if tool not in allowed:
        return {"status": "refused", "stage": stage, "tool": tool_name,
                "reason": f"tool '{tool}' not in allowlist {sorted(allowed)}"}
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool_name,
                "reason": why}
    # Auth (2026-11-28): nuclei carries the stored basic-auth header
    # via a 0600 config file -- never on the command line, because the
    # HexStrike server logs every command it executes. Other tools
    # take auth only via a -H flag, so they are NOT wired (see
    # target_credentials.AUTH_AUDIT).
    nuclei_auth_config = None
    nuclei_auth = _creds.auth_status(target)
    if tool == "nuclei" and nuclei_auth["basic_auth"]:
        nuclei_auth_config = PIPELINE_DIR / "runs" / "nuclei-auth-config.yaml"
        command = (f"{tool} -config {nuclei_auth_config} "
                   f"{extra_args} {target}").strip()
    else:
        command = f"{tool} {extra_args} {target}".strip()
    if not approved:
        return proposal(stage, tool_name, target,
                        f"POST http://127.0.0.1:{PORTS['hexstrike_mcp']}/api/command "
                        f"{{\"command\": \"{command}\"}}",
                        "HexStrike raw tool call. Server runs arbitrary "
                        "commands -- allowlist + scope + human approval "
                        "+ stage gate (stages A and B must be done first) "
                        "are the gates. Results are raw tool output, "
                        "NOT validated findings."
                        + _auth_proposal_note(
                            nuclei_auth, target,
                            " Nuclei attaches the stored basic-auth header via a 0600 config file (built after approval, deleted after the run).",
                            " No stored basic-auth credentials for this target -- nuclei runs unauthenticated."))
    # Stage gate (2026-11-27): HexStrike is the console's working tool
    # for the Stage C sweep and Stage E PoCs, so it needs the
    # candidate-producing stages A (recon) and B (Deep Eye) done first.
    # Checked as "everything before C", since C is the first stage that
    # uses it.
    _ok_hex, _missing_hex, _sg_hex = stage_gate("C")
    if not _ok_hex:
        log_approval(stage, tool_name, target, command, "DENIED",
                     "stage gate: hexstrike_tool needs stages A,B done -- "
                     "missing " + ", ".join(_missing_hex))
        return {"status": "refused", "stage": stage, "tool": tool_name,
                "target": target,
                "reason": ("hexstrike_tool cannot run yet: stage(s) %s are "
                           "still pending. HexStrike is the console's "
                           "working tool for the Stage C sweep and Stage E "
                           "PoCs, so stages A (recon) and B (Deep Eye) "
                           "must finish first." % ", ".join(_missing_hex)),
                "missing_stages": _missing_hex,
                "stage_state": {s: _sg_hex["stages"][s]["status"]
                                for s in STAGES}}
    # Ensure the HexStrike HTTP server is up.
    health = None
    try:
        with urllib.request.urlopen(
                HEXSTRIKE_SERVER_URL + "/health", timeout=5) as resp:
            health = resp.status
    except Exception:
        health = None
    if health != 200:
        run_cmd(f"nohup {HEXSTRIKE_VENV_PY} "
                f"{HEXSTRIKE_DIR / 'hexstrike_server.py'} --port {PORTS['hexstrike_mcp']} "
                f"> {PIPELINE_DIR}/runs/hexstrike-server.log 2>&1 &",
                timeout=15)
        time.sleep(5)
    if nuclei_auth_config is not None:
        try:
            _creds.nuclei_config_with_auth(target, nuclei_auth_config)
        except Exception as exc:
            return {"status": "error", "stage": stage, "tool": tool_name,
                    "reason": "could not build the authenticated nuclei config: %s. Refusing to run unauthenticated and pretend otherwise." % exc}
    try:
        req = urllib.request.Request(
            HEXSTRIKE_SERVER_URL + "/api/command",
            data=json.dumps({"command": command,
                             "use_cache": False}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        # Client timeout 1900s (2026-11-28): the HexStrike server
        # allows 1800s per command, so the client must wait longer.
        with urllib.request.urlopen(req, timeout=1900) as resp:
            result = json.loads(resp.read().decode())
        append_run(stage, tool_name, target, command, "ok",
                   "HexStrike raw tool output (unvalidated)", "")
        return {"status": "ok", "stage": stage, "tool": tool_name,
                "command": command, "result": result,
                "auth_attached": nuclei_auth_config is not None,
                "warning": "Raw tool output only -- NOT a validated finding."}
    except Exception as exc:
        return {"status": "failed", "stage": stage, "tool": tool_name,
                "reason": f"HexStrike server call failed: {exc}. Is the "
                          "server running? Check "
                          "~/tools/verdict/runs/hexstrike-server.log"}
    finally:
        if nuclei_auth_config is not None:
            _creds.delete_quietly(nuclei_auth_config)



@mcp.tool()
def deterministic_probe(target: str, path: str = "/", method: str = "GET",
                        headers: str = "", body: str = "", timeout: int = 30,
                        stage: str = "", approved: bool = False) -> dict:
    """Scoped deterministic HTTP probe (F-10) -- the headless console's
    curl replacement for stages C/D/E. Uses http.client, NOT a shell.
    Safety rules: target must be in scope.txt; path-only (no host
    override, no scheme, no '..'); http/https only; redirects NOT
    followed; no file writes; auth attached in-memory only when fresh
    (stale creds are refused with an explicit note); caller-supplied
    Authorization/Cookie/Host headers are REFUSED; body <= 8 KB;
    response read <= 1 MB, returned <= 8000 chars; timeout clamped to
    5-120 s. The `stage` param (C/D/E) is recorded in runs[] so the
    stage gate counts the probe as evidence."""
    _record_client()
    st = (stage or "C").upper()
    tool = "deterministic_probe"
    if st not in ("C", "D", "E"):
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "stage must be C, D, or E (the probe is the "
                          "console's working tool for the sweep, "
                          "white-box, and validation stages)"}
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": why}
    method = (method or "GET").upper()
    if method not in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "method must be GET, HEAD, POST, PUT, DELETE "
                          "or OPTIONS"}
    if not path.startswith("/"):
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "path must start with '/' (path-only -- no host "
                          "or scheme)"}
    if ".." in path.split("/"):
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "path must not contain '..'"}
    if len(body.encode("utf-8")) > 8192:
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "body must be <= 8 KB"}
    timeout = max(5, min(120, int(timeout or 30)))
    # Caller-supplied headers: parse "Name: value" lines; Authorization,
    # Cookie and Host are refused (auth comes only from the fresh stored
    # creds, in-memory).
    hdrs = {}
    for line in (headers or "").splitlines():
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name, value = name.strip(), value.strip()
        if name.lower() in ("authorization", "cookie", "host"):
            return {"status": "refused", "stage": st, "tool": tool,
                    "reason": "caller-supplied %s header is refused -- "
                              "auth comes only from fresh stored creds"
                              % name}
        if name:
            hdrs[name] = value
    auth = _creds.auth_status(target)
    auth_attached, auth_note = False, ""
    if auth["basic_auth"]:
        hdrs["Authorization"] = _creds.basic_auth_header(target)
        auth_attached = True
        auth_note = "fresh stored basic-auth attached (in-memory only)"
    elif auth.get("shared_stale"):
        auth_note = ("stored basic-auth exists but PREDATES the current "
                     "scope -- refused, probe ran unauthenticated")
    parts = urllib.parse.urlsplit(_norm_url(target))
    scheme, host = parts.scheme, parts.hostname or ""
    port = parts.port
    if scheme not in ("http", "https"):
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "only http/https targets are allowed"}
    if not host:
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "could not parse a host from the target"}
    cmd = "%s %s%s" % (method, target.rstrip("/"), path)
    # Proposals: a probe is an execution -- it needs the human gate
    # (approved=false returns the proposal, approved=true runs it).
    if not approved:
        return proposal(st, tool, target, cmd,
                        "Scoped HTTP probe (no shell, no file writes, "
                        "redirects not followed, timeout %ds). %s"
                        % (timeout,
                           auth_note or ("fresh stored basic-auth will be "
                                         "attached (in-memory only)"
                                         if auth["basic_auth"]
                                         else "unauthenticated")))
    _gate = _check_stage_gate(st, tool, target, cmd)
    if _gate is not None:
        return _gate
    try:
        conn_cls = (http.client.HTTPSConnection if scheme == "https"
                    else http.client.HTTPConnection)
        conn = conn_cls(host, port or (443 if scheme == "https" else 80),
                        timeout=timeout)
        conn.request(method, path, body=body or None, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read(1024 * 1024)
        conn.close()
    except Exception as exc:
        append_run(st, tool, target, cmd, "failed", "probe error: %s" % exc,
                   "")
        return {"status": "failed", "stage": st, "tool": tool,
                "target": target, "path": path, "method": method,
                "reason": "probe error: %s" % exc,
                "auth_attached": auth_attached, "auth_note": auth_note}
    text = raw.decode("utf-8", errors="replace")
    log_approval(st, tool, target, cmd, "APPROVED",
                 "human approved scoped probe")
    summary = "%s %s -> %d (%d bytes)" % (method, path, resp.status,
                                          len(raw))
    append_run(st, tool, target, cmd, "ok", summary, "")
    return {"status": "ok", "stage": st, "tool": tool, "target": target,
            "path": path, "method": method, "status_code": resp.status,
            "headers": {k: v for k, v in resp.getheaders()},
            "body": text[:8000], "body_truncated": len(text) > 8000,
            "auth_attached": auth_attached, "auth_note": auth_note}


@mcp.tool()
def generate_report(target: str = "", approved: bool = False) -> dict:
    """Report stage -- generate the HTML security assessment report from
    findings.json (report_template.html format: cover, 1.0 Executive
    Summary, 2.0 Scope & Methodology, 3.0 Detailed Findings, footer +
    copyToClipboard). Only findings with poc_status=validated appear in
    Section 3; unvalidated candidates go to Section 4.0, marked
    UNVALIDATED. Writing a report is an action, so it needs the same
    human approval as every other executing tool."""
    _record_client()
    stage, tool = "R", "generate_report"
    data = load_findings()
    validated = [f for f in data.get("findings", [])
                 if str(f.get("poc_status", "")).strip().lower()
                 == "validated"]
    # Target default (2026-11-28 fix): the report is for the CURRENT
    # run, so default to the scope target -- NOT the first validated
    # finding's target (findings.json's top-level "target" is empty
    # and the first validated row is usually a stale target).
    if not target:
        scope_targets = load_scope()
        target = (scope_targets[0] if scope_targets else
                  data.get("target") or
                  (validated[0].get("target") if validated else ""))
    # Proposal counts are per-target (2026-11-28 fix): the old code
    # showed global counts, which is why the console did not trust
    # this tool and ran the generator on a filtered copy instead.
    t_findings = ([f for f in data.get("findings", [])
                   if _same_target(str(f.get("target", "")), target)]
                  if target else data.get("findings", []))
    t_validated = [f for f in t_findings
                   if str(f.get("poc_status", "")).strip().lower()
                   == "validated"]
    cmd = (f"{sys.executable} {REPORT_GEN} --findings {FINDINGS_FILE}")
    if target:
        cmd += f" --target {target}"
    if target:
        ok, why = target_in_scope(target)
        if not ok:
            return {"status": "refused", "stage": stage, "tool": tool,
                    "reason": why}
    if not approved:
        return proposal(
            stage, tool, target or "N/A", cmd,
            f"Generates the HTML report from findings.json, filtered "
            f"to target {target or 'N/A'}. "
            f"{len(t_validated)} validated finding(s) will appear in "
            f"Section 3; {len(t_findings) - len(t_validated)} "
            f"unvalidated candidate(s) go to Section 4.0 only. No scan "
            f"runs; findings.json is only read, never written.")
    # Stage gate (2026-11-27): the report is the last stage (R) -- it
    # needs A, B, C, D, E, F and G done or na.
    _gate = _check_stage_gate("R", tool, target or "N/A", cmd)
    if _gate is not None:
        return _gate
    ok_lock, lock_msg = acquire_lock(stage, tool)
    if not ok_lock:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": lock_msg}
    try:
        log_approval(stage, tool, target or "N/A", cmd, "APPROVED",
                     "human approved report generation")
        res = run_cmd(cmd, timeout=300, cwd=str(PIPELINE_DIR))
        report_path, summary = "", {}
        for line in (res.get("output", "")).splitlines():
            if line.startswith("REPORT_JSON:"):
                try:
                    summary = json.loads(line[len("REPORT_JSON:"):])
                    report_path = summary.get("report_path", "")
                except Exception:
                    pass
        append_run(stage, tool, target or "N/A", cmd,
                   "ok" if res["ok"] and report_path else "failed",
                   f"report: {report_path or 'not generated'} "
                   f"({summary.get('validated', 0)} validated, "
                   f"{summary.get('unvalidated_excluded', 0)} unvalidated "
                   f"excluded from Section 3)",
                   report_path)
        if res["ok"] and report_path:
            set_stage_status("R", "done",
                             how="generate_report ok: %s" % report_path)
        return {"status": "ok" if res["ok"] and report_path else "failed",
                "stage": stage, "tool": tool, "report_path": report_path,
                "summary": summary,
                "output_tail": res["output"][-2000:]}
    finally:
        release_lock()


@mcp.tool()
def mark_stage_done(stage: str, approved: bool = False) -> dict:
    """Record a pipeline stage as DONE -- human-approved, proposal first.
    Used for console-driven stages (C sweep, E validation, F/G manual
    work) after the console finishes the work and the human approves.
    Stages A/B are marked done automatically by their tools on success,
    and the report (R) is marked done automatically when it is
    generated. A stage can only be marked done when every earlier stage
    is done or na, and a stage already marked na cannot be marked done.
    Never call this for work that has not actually happened."""
    _record_client()
    stage = (stage or "").strip().upper()
    if stage not in STAGES:
        return {"status": "error", "stage": stage, "tool": "mark_stage_done",
                "reason": f"unknown stage {stage!r} -- stages are {STAGES}"}
    cmd = f"mark stage {stage} ({STAGE_NAMES[stage]}) done in stages_state.json"
    if not approved:
        return proposal(stage, "mark_stage_done", "", cmd,
                        f"Record stage {stage} ({STAGE_NAMES[stage]}) as "
                        "DONE. Call this only after the stage's work is "
                        "actually finished and its results are in "
                        "findings.json. Approving un-done work would let "
                        "later stages run on nothing.")
    _gate = _check_stage_gate(stage, "mark_stage_done", "", cmd)
    if _gate is not None:
        return _gate
    state = load_stage_state()
    cur = state["stages"][stage]["status"]
    if cur == "done":
        return {"status": "ok", "stage": stage, "tool": "mark_stage_done",
                "note": f"Stage {stage} was already done -- nothing changed.",
                "stage_state": {s: state["stages"][s]["status"]
                                for s in STAGES}}
    if cur == "na":
        return {"status": "refused", "stage": stage,
                "tool": "mark_stage_done",
                "reason": f"Stage {stage} is marked N/A, so it cannot be "
                          "marked done. If the stage really did run, fix "
                          "stages_state.json on the box with the trainer's "
                          "say-so -- there is no tool to un-mark N/A.",
                "stage_state": {s: state["stages"][s]["status"]
                                for s in STAGES}}
    # Evidence check (F-13): the stage's work must EXIST for the current
    # target before it can be marked done. Existence only -- the gate
    # never judges quality. A stage already done is not re-checked.
    ev_ok, ev_detail, ev_hint = _stage_evidence(
        stage, _stage_state_target())
    if not ev_ok:
        log_approval(stage, "mark_stage_done", "", cmd, "DENIED",
                     "evidence gate: %s" % ev_detail)
        return {"status": "refused", "stage": stage,
                "tool": "mark_stage_done",
                "reason": ("Stage %s cannot be marked done yet: %s. %s"
                           % (stage, ev_detail, ev_hint)),
                "stage_state": {s: state["stages"][s]["status"]
                                for s in STAGES}}
    set_stage_status(stage, "done",
                     how="mark_stage_done, human-approved")
    log_approval(stage, "mark_stage_done", "", cmd, "APPROVED",
                 "human approved; stage marked done")
    state = load_stage_state()
    return {"status": "ok", "stage": stage, "tool": "mark_stage_done",
            "note": f"Stage {stage} ({STAGE_NAMES[stage]}) recorded done. "
                    f"Next pending stage: "
                    f"{next((s for s in STAGES if state['stages'][s]['status'] == 'pending'), 'none -- all stages done or na')}.",
            "stage_state": {s: state["stages"][s]["status"]
                            for s in STAGES}}


@mcp.tool()
def mark_stage_na(stage: str, reason: str = "", approved: bool = False) -> dict:
    """Record a pipeline stage as N/A -- human-approved, proposal first.
    A stage is N/A only when it genuinely cannot apply (e.g. D needs
    source code + a staging URL; with neither, D is N/A). A reason is
    required and is stored in stages_state.json. A stage can only be
    marked N/A when every earlier stage is done or na, and a stage
    already done cannot be marked N/A."""
    _record_client()
    stage = (stage or "").strip().upper()
    if stage not in STAGES:
        return {"status": "error", "stage": stage, "tool": "mark_stage_na",
                "reason": f"unknown stage {stage!r} -- stages are {STAGES}"}
    reason = (reason or "").strip()
    if not reason:
        return {"status": "error", "stage": stage, "tool": "mark_stage_na",
                "reason": "A reason is required -- N/A without a reason "
                          "is a skipped stage with no audit trail."}
    cmd = (f"mark stage {stage} ({STAGE_NAMES[stage]}) N/A in "
           f"stages_state.json -- reason: {reason}")
    if not approved:
        return proposal(stage, "mark_stage_na", "", cmd,
                        f"Record stage {stage} ({STAGE_NAMES[stage]}) as "
                        f"N/A. Reason: {reason}. N/A is only for a stage "
                        "that genuinely cannot apply -- it is not a way to "
                        "skip work.")
    _gate = _check_stage_gate(stage, "mark_stage_na", "", cmd)
    if _gate is not None:
        return _gate
    state = load_stage_state()
    cur = state["stages"][stage]["status"]
    if cur == "done":
        return {"status": "refused", "stage": stage, "tool": "mark_stage_na",
                "reason": f"Stage {stage} is already done -- it cannot be "
                          "marked N/A.",
                "stage_state": {s: state["stages"][s]["status"]
                                for s in STAGES}}
    if cur == "na":
        return {"status": "ok", "stage": stage, "tool": "mark_stage_na",
                "note": f"Stage {stage} was already N/A -- nothing changed.",
                "stage_state": {s: state["stages"][s]["status"]
                                for s in STAGES}}
    set_stage_status(stage, "na", how="mark_stage_na, human-approved",
                     reason=reason)
    log_approval(stage, "mark_stage_na", "", cmd, "APPROVED",
                 "human approved; stage marked N/A: " + reason)
    state = load_stage_state()
    return {"status": "ok", "stage": stage, "tool": "mark_stage_na",
            "note": f"Stage {stage} ({STAGE_NAMES[stage]}) recorded N/A. "
                    f"Next pending stage: "
                    f"{next((s for s in STAGES if state['stages'][s]['status'] == 'pending'), 'none -- all stages done or na')}.",
            "stage_state": {s: state["stages"][s]["status"]
                            for s in STAGES}}


# ---------------------------------------------------------------- main
def main():
    parser = argparse.ArgumentParser(description="Verdict MCP server")
    parser.add_argument("--http", action="store_true",
                        help="serve streamable HTTP on 127.0.0.1:<unified_mcp_http from ports.json> "
                             "instead of stdio")
    parser.add_argument("--validate-envelope", metavar="FILE", default=None,
                        help="validate a <<findings-json>> envelope and "
                             "write it via the backend validator (F-12); "
                             "reads FILE, or '-' for stdin. Exit 0 = all "
                             "accepted, 1 = some rejected, 2 = malformed.")
    parser.add_argument("--target", default="",
                        help="default target for --validate-envelope "
                             "(entries may also carry their own target)")
    args = parser.parse_args()
    if args.validate_envelope is not None:
        if args.validate_envelope == "-":
            raw = sys.stdin.read()
        else:
            raw = Path(args.validate_envelope).read_text(encoding="utf-8")
        try:
            payload = json.loads(raw)
        except Exception as exc:
            print(json.dumps({"ok": False, "malformed": True,
                              "reason": "envelope is not valid JSON: %s"
                                        % exc, "written": 0, "flipped": [],
                              "appended": [], "skipped_duplicate": [],
                              "rejected": []}))
            sys.exit(2)
        result = apply_envelope_payload(payload, target=args.target)
        print(json.dumps(result))
        if result.get("malformed"):
            sys.exit(2)
        sys.exit(0 if not result.get("rejected") else 1)
    if args.http:
        mcp.run(transport="streamable-http")
    else:
        mcp.run()


if __name__ == "__main__":
    main()
