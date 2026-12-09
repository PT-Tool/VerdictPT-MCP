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
The server auto-detects the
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
  * NO per-tool model, NO shared model endpoint (decided 2026-11-27; amended
    2026-12-01 for the Strix/Shannon/PentAGI headless-Claude backends):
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
  <repo>/.venv/bin/python server.py   (created by install/setup.sh)
"""

import argparse
import hashlib
import http.client
import json
import functools
import inspect
import os
import re
import collections
import contextlib
import shlex
import shutil
import signal
import subprocess
import sys
import uuid
import threading
import tempfile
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
import console_brain
import brain_stages as BS

# Context + planning (Phase 3, 2026-11-29): context graph, STRIDE
# threat model, scope classification, verified-domain check, guided
# planner, playbooks, immutable session record. No captcha mechanism
# of any kind is built here (captcha is PARKED).
import context_planning as _ctx

# Discovery + validation smarts (Phase 4, 2026-11-29): per-class
# specialist auditors, three-layer validation, debate, sandboxed
# prove, confidence-gated visibility, evidence packages, patch-based
# dedup, personalization, attack paths, prioritization, collaborator,
# velocity guardrails, run config, cleanup, dry-run. No captcha
# mechanism of any kind is built here (captcha is PARKED).
import discovery_validation as _dv

# Fix loop + reporting (Phase 5, 2026-11-29): revalidation jobs,
# retest-previous-first, diff scans, fix packages, shield-before-
# patch, honest coverage, usage dashboard. No captcha mechanism of
# any kind is built here (captcha is PARKED).
import fixloop_reporting as _fx
import degraded as _degraded_mod
import surface_catalog as _sc
import discovery_spec as _ds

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

# Phase 2 (Auth) -- credential verification record (AWS model).
# runs/auth-verification.json holds, per target, the last auth_verify
# result: per-credential states (Success / Failed / Timed out /
# Unverified), the time each credential was tested, and the domain
# classification (Target / Accessible / Out-of-scope). auth_status
# reads it; a credential whose file changed after its last test is
# present-unverified (stale-on-change) until re-verified. Captcha is
# PARKED -- no captcha mechanism of any kind is built here.
AUTH_VERIFICATION_FILE = PIPELINE_DIR / "runs" / "auth-verification.json"


def _stored_basic_requirement(target: str):
    """P-plan A2: the stored auth record says the target requires Basic Auth and
    no credentials are stored (state Failed, reason basic-auth-required-no-
    credentials). Returns the evidence text, else None. Reads the record only --
    it sends no traffic, so proposals can use it."""
    rec = _load_auth_verification(target) or {}
    if ((rec.get("states") or {}).get("basic") == "Failed"
            and (rec.get("reasons") or {}).get("basic")
            == "basic-auth-required-no-credentials"):
        return ((rec.get("evidence") or {}).get("basic")
                or "target requires Basic auth and no credentials are stored")
    return None


def _load_auth_verification(target: str) -> dict:
    """Last auth_verify result for a target (or {}). Never raises."""
    try:
        data = json.loads(AUTH_VERIFICATION_FILE.read_text(
            encoding="utf-8"))
        if isinstance(data, dict):
            return data.get(_creds.sanitize_target(target), {})
    except FileNotFoundError:
        pass
    except Exception as exc:
        # H2: an existing file that cannot be read is a degraded
        # condition, not a silent "unknown" -- auth state must not
        # read as merely unverified when the record is corrupt.
        _preserve_corrupt(AUTH_VERIFICATION_FILE)
        _note_degraded("auth verification file unreadable (%s) -- "
                       "treating auth status as unknown" % exc)
    return {}


def _save_auth_verification(target: str, result: dict) -> bool:
    """Persist an auth_verify result for a target. Returns True when written.
    Never raises. P4: an unreadable existing record is kept as a dated copy
    and the write is REFUSED (returns False) -- other targets' records are
    never dropped by overwriting the file with an empty map."""
    try:
        AUTH_VERIFICATION_FILE.parent.mkdir(parents=True, exist_ok=True)
        bad = _unreadable_json(AUTH_VERIFICATION_FILE)
        if bad:
            kept = _preserve_corrupt(AUTH_VERIFICATION_FILE)
            _note_degraded("auth verification write refused: existing file "
                           "unreadable (%s) -- nothing was overwritten; copy "
                           "kept at %s" % (bad, kept.name if kept else "NOT KEPT"))
            return False
        data = {}
        try:
            data = json.loads(AUTH_VERIFICATION_FILE.read_text(
                encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except FileNotFoundError:
            data = {}
        data[_creds.sanitize_target(target)] = result
        AUTH_VERIFICATION_FILE.write_text(
            json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return True
    except Exception as exc:
        _note_degraded("auth verification save failed: %s" % exc)
        return False


def _scope_host_keys() -> set:
    """Sanitized host keys of every scope.txt entry."""
    return {_creds.sanitize_target(s) for s in load_scope()}


def _auth_domain_classification(target: str) -> dict:
    """Target / Accessible / Out-of-scope classification from the
    last auth_verify (credential-test domain discovery, AWS model).
    The scope hosts are the Target; a host a verified credential can
    reach is Accessible; anything else is Out-of-scope. The
    classification feeds the redamon_recon proposal.
    """
    verification = _load_auth_verification(target)
    scope = load_scope()
    scope_hosts = [_creds.sanitize_target(s) for s in scope]
    scope_keys = _scope_host_keys()
    # A host that is itself the Target is never "Accessible" -- only a
    # DIFFERENT host a credential reaches is.
    accessible = [h for h in (verification.get("domains_accessible") or [])
                  if h not in scope_keys]
    return {
        "target_hosts": scope_hosts,
        "accessible": sorted(set(accessible)),
        "out_of_scope": [],
        "note": ("Hosts in scope are the Target. A host a verified "
                 "credential can reach is Accessible. Any host not in "
                 "scope is Out-of-scope and is never probed."),
    }


def _auth_summary_for_status() -> dict:
    """Auth summary for verdict_status (Phase 2). The per-credential
    states for the current scope target (present-verified /
    present-unverified / absent / failed(reason)) + the
    authenticated-coverage assessment. Safe to log (no values)."""
    scope = load_scope()
    if not scope:
        return {"note": "no scope target -- no credentials to report",
                "authenticated_coverage": "not-established"}
    target = scope[0]
    verification = _load_auth_verification(target)
    return _creds.auth_status_v2(target, verification=verification)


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
    except Exception as _h2_exc:
        sys.stderr.write("verdict: ports registry unreadable (ports.json): %s\n" % _h2_exc)  # import-time: _note_degraded not yet defined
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

# ---------------------------------------------------------------- optimization
# (2026-11-29): Verdict optimization -- break the request
# multiplication, do NOT cut coverage. Full template set on every
# LIVE URL; no -as by default; no tag-set reduction. Research:
# research_notes/verdict-25min-optimization-20261129.md.
# Measured: Nuclei ~15,000 requests per live URL (5,532 templates);
# only 1 of 452 endpoints was live, so skipping dead URLs alone
# cuts ~6.9M requests to ~15k (460x) without cutting any template.
# Deep Eye measured (localhost dry run, 2026-11-29): 867 requests
# for a small 3-page app in 1m42s -- hundreds, not millions.
# -mhe DOES stop dead hosts (after 30 network errors) but does NOT
# stop dead PATHS on a live host (HTTP 404s are not network
# errors) -- that is why the liveness probe is the fix for dead
# paths, not -mhe. Keep -mhe 30 (the Nuclei default).
OPT_SCAN_RATE_RPS = 20            # scanning tools (nuclei/ffuf/katana/httpx)
OPT_PROBE_RATE_RPS = 10           # liveness probe
OPT_PROBE_WORKERS = 8           # liveness pool size (rate cap still applies)
OPT_STAGE_REQUEST_CAP = 60000     # hard cap per stage; over -> stop + ask user
# WS-SERVER (R6, R8, R11): attempt policy and gate vocabulary.
OPT_MAX_RETRIES = 3                  # failures a stage may take before a human decides
OPT_SLOW_ATTEMPT_WINDOW_S = 120      # output growing within this window earns one extension
RETRYABLE_CAUSES = ("timeout", "no-progress", "container-gone", "connection")
AUTH_TRAFFIC_STAGES = ("A", "B", "C", "E")   # stages that send traffic as the target user
GATE_ACTIONS_WAITING = ("approve", "redirect", "stop-stage")   # #17 vocabulary
# BUG-B1: a tool with no request estimate is charged this default, never run uncapped.
OPT_UNKNOWN_REQUEST_ESTIMATE = 5000
# BUG-T1/T2: per-target TLS opt-in for probes (0600 file). Verification stays on by default.
TARGET_SETTINGS_FILE = PIPELINE_DIR / ".target-settings.json"
OPT_PER_URL_REQUESTS = 15000      # measured Nuclei cost per live URL
OPT_STALL_SECONDS = 600           # 10 min with no progress -> stop + report
OPT_DURATION_MARGIN_SECONDS = 600 # +10 min margin on the duration model
OPT_NUCLEI_TEMPLATES = 14065     # measured full template set
# MEASURED 2026-11-29 on pentest-box: nuclei v3.11.1, `nuclei -tl`
# lists 14,065 loadable templates (14,484 *.yaml files on disk).
# The old 5,532 was stale (an older template set; the dry-run live
# load measured 11,586). Templates auto-update, so the count drifts
# -- per-run, hexstrike_tool records the measured "Templates loaded"
# count in the manifest; this constant is the planning estimate only.
OPT_DEEPEYE_REQUESTS_SMALL = 867  # measured Deep Eye dry run (small app)
MANIFEST_FILE = PIPELINE_DIR / "runs" / "manifest.jsonl"

# ---------------------------------------------------------------- Phase 1
# (2026-11-29): Foundation -- honest run states, progress counters,
# no-progress stall detection, work budgets, error surfacing.
# Research: Microsoft Perception / AWS Continuum deep dive
# (research_notes/microsoft-perception-aws-continuum-verdi-20261128-2109).
# Honest run-state enum (E3). A stage's RUN state is distinct from the
# gate's completion marker (pending/done/na in stages_state.json):
# the gate asks "may the next stage execute?", the run state asks
# "what is actually happening with this stage?". "not-established"
# is the initial state (never evaluated) and also the run state of a
# stage marked na -- it was never run, by design, with a reason.
# "stopped" is the human-Stop terminal state (R7). "degraded" is a
# valid run state for a stage whose supporting system failed, and is
# also carried as a boolean flag on the run record (E2). "paused"
# (Phase 4, R4) is the run state of a stage in a paused run -- a
# paused stage is never flipped to stalled by the no-progress
# watchdog, and no stage tool executes while the run is paused.
RUN_STATES = ("not-established", "running", "waiting-for-input",
              "stalled", "failed", "complete", "complete-at-budget",
              "complete-partial", "stopped", "degraded", "paused")
TERMINAL_RUN_STATES = ("complete", "complete-at-budget",
                       "complete-partial", "stopped", "failed", "stalled")
# R3: no-progress limits per stage, in seconds -- tuned from observed
# runs (recon 10 min, sweep/white-box 15 min, validation 20 min).
# The watchdog reads progress counters, never the model's prose.
OPT_NO_PROGRESS_SECONDS = {"A": 600, "B": 600, "C": 900, "D": 900,
                           "E": 1200, "F": 600, "G": 600, "R": 600}
# R5: per-run work budget (requests). The per-stage budget is
# OPT_STAGE_REQUEST_CAP (60,000); the run budget is 7 stages x that.
OPT_RUN_REQUEST_CAP = 7 * OPT_STAGE_REQUEST_CAP
# R2: the observable-output counters each stage records. A stage that
# has emitted nothing is "no output yet", not "running".
STAGE_COUNTERS = {
    "A": ("endpoints_found", "urls_live", "requests_sent"),
    "B": ("templates_executed", "candidates_emitted", "requests_sent"),
    "C": ("tasks_executed", "findings_emitted", "requests_estimated"),
    "D": ("files_ranked", "files_scanned"),
    "E": ("poc_attempts", "validator_verdicts", "findings_validated"),
    "F": ("findings_triaged", "verdicts_applied"),
    "G": ("fixprs_drafted",),
    "R": ("findings_reported",),
}
# Counters that count as "requests" for the work budget (R5).
REQUEST_COUNTERS = ("requests_sent", "requests_estimated", "requests")
DEGRADED_FILE = PIPELINE_DIR / "runs" / "degraded.json"
_WORDLIST_COUNTS = {"common.txt": 4600,
                    "raft-medium-directories.txt": 30000,
                    "raft-medium-words.txt": 63000,
                    "raft-large-directories.txt": 62000,
                    "directory-list-2.3-medium.txt": 220000,
                    "big.txt": 20000}

_findings_lock = threading.Lock()

# ---------------------------------------------------------------- helpers
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# E2: degraded registry -- a failed write or health check must NEVER
# read as "ok". _note_degraded records the reason (in-memory and
# persisted to runs/degraded.json, best-effort) and logs it with
# context. _degraded_state() merges the in-memory reasons with the
# persisted ones, so the flag survives a server restart. `log=False`
# is used by _server_log's own failure path to avoid recursion.
_DEGRADED = {"flag": False, "reasons": []}


def _load_degraded():
    try:
        raw = DEGRADED_FILE.read_text(encoding="utf-8")
    except Exception:
        return []
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            return data
    except Exception:
        pass
    # H2 (2026-11-29 dry-run fix): a corrupt/truncated degraded file
    # must not silently drop the recorded reasons. Salvage any
    # "reason" strings still present in the raw text (marked as
    # salvaged) and log the corruption -- the reasons survive as
    # best-effort evidence instead of vanishing.
    salvaged = []
    try:
        for m in re.finditer(r'"reason"\s*:\s*"((?:[^"\\]|\\.)*)"', raw):
            try:
                reason = json.loads('"%s"' % m.group(1))
            except Exception:
                reason = m.group(1)
            salvaged.append({"ts": None, "reason": reason,
                             "salvaged_from_corrupt_file": True})
    except Exception:
        pass
    if salvaged:
        _server_log("DEGRADED file corrupt -- salvaged %d reason(s) "
                    "from runs/degraded.json" % len(salvaged))
    return salvaged


def _note_degraded(reason, log=True):
    """Record a degraded condition (E2). Never raises."""
    _DEGRADED["flag"] = True
    if reason not in _DEGRADED["reasons"]:
        _DEGRADED["reasons"].append(reason)
    try:
        # P5: degraded.py is the one writer of runs/degraded.json. It keeps a
        # corrupt file's bytes aside and dedupes the row.
        _degraded_mod.note("server", detail=reason)
    except Exception as exc:
        # H2: the persist failure itself must not be silent -- log it
        # directly (not via a recursive _note_degraded call). The
        # in-memory reason above is kept, so the flag still reads
        # degraded for this process.
        _server_log("DEGRADED persist failed (in-memory reason kept): "
                    "%s" % exc)
    if log:
        _server_log("DEGRADED: " + reason)


def _degraded_state():
    """Current degraded flag + reasons (in-memory + persisted)."""
    reasons = list(_DEGRADED["reasons"])
    for r in _load_degraded():
        if isinstance(r, dict) and r.get("reason") \
                and r["reason"] not in reasons:
            reasons.append(r["reason"])
    return {"degraded": bool(reasons), "reasons": reasons}


def _lifecycle(fn):
    """2026-11-30 (lightweight plan 1a): log STARTED and FINISHED for each APPROVED
    call of an executing MCP tool, so the approval wait can be told apart from tool
    time. Unapproved calls (proposals) pass through untouched. The record is
    appended to approvals.log with decision STARTED / FINISHED; the existing
    readers only look for APPROVED, so they are unaffected."""
    sig = inspect.signature(fn)

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            vals = dict(sig.bind_partial(*args, **kwargs).arguments)
        except TypeError:
            return fn(*args, **kwargs)
        if not bool(vals.get("approved", False)):
            return fn(*args, **kwargs)
        stage = str(vals.get("stage", "") or "")
        target = str(vals.get("target", "") or "")
        tool = fn.__name__
        t0 = time.time()
        try:
            log_approval(stage, tool, target, "", "STARTED", "approved call begins")
        except Exception:
            pass
        try:
            result = fn(*args, **kwargs)
        except Exception as exc:
            try:
                log_approval(stage, tool, target, "", "FINISHED",
                             "exception=%s duration_s=%.2f" % (
                                 type(exc).__name__, time.time() - t0))
            except Exception:
                pass
            raise
        status = result.get("status", "") if isinstance(result, dict) else ""
        try:
            log_approval(stage, tool, target, "", "FINISHED",
                         "status=%s duration_s=%.2f" % (status, time.time() - t0))
        except Exception:
            pass
        return result
    return wrapper

# Never fire DELETE HTTP calls, account deletion, or any data-destruction
# action on a target. If a destructive endpoint must be documented as a
# finding, record the URL + params and mark it for manual human review.
_DELETE_PROHIBITED_MSG = (
    "REFUSED: This tool call would fire a DELETE or destructive action on "
    "the target. Destructive calls are prohibited in this pipeline — "
    "document the endpoint and parameters as a finding for manual review "
    "instead of executing the destructive call."
)

# Password changes are permitted for testing but MUST be reverted immediately.
# If revert fails: stop the test, log to approvals.log, alert the human.
_PASSWORD_CHANGE_REVERT_MSG = (
    "WARNING: A password-change test was executed. The original password "
    "MUST be restored immediately. If the revert fails, stop all testing "
    "on this account and notify the human — do not proceed until the "
    "original password is confirmed restored."
)


def log_approval(stage, tool, target, command, decision, note=""):
    """Append one JSON line to approvals.log. decision: PROPOSED/APPROVED/DENIED."""
    entry = {
        "ts": _now(), "stage": stage, "tool": tool, "target": target,
        "command": command, "decision": decision, "note": note,
    }
    with open(APPROVALS_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    # Phase 3: mirror approvals into the current session record (the
    # immutable process log). Best-effort -- the session record must
    # never break a tool call.
    try:
        _ctx.append_session_event_current(
            PIPELINE_DIR, "approval",
            "%s %s: %s" % (decision, tool, note or command),
            actor=("human" if decision in ("APPROVED", "DENIED")
                   else "mcp"),
            stage=stage, tool=tool,
            details={"target": target, "command": command,
                     "decision": decision, "note": note})
    except Exception as _h2_exc:
        _note_degraded("session event append failed: %s" % _h2_exc)
        pass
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


# Characters a target may never carry (shell operators, quotes, fragments). "?", "=",
# "&" and "%" are allowed in the query part: real endpoints have query strings.
_BAD_TARGET_CHARS = (";", "|", "`", "$", "\\", "<", ">", "(", ")", "{", "}",
                    "'", '"', "#")


def _target_parts(target):
    """The ONE target parser (BUG-S1..S4, C2). Returns (scheme, host, port) or None.
    Refuses userinfo (@), fragments (#), queries (?), shell metacharacters and
    whitespace outright. The host is lower-cased; an IPv6 literal keeps its full
    address (no split on ':', so [2001:db8::1] and [2001:db8::99] stay distinct)."""
    raw = str(target or "").strip()
    if not raw or any(c in raw for c in _BAD_TARGET_CHARS):
        return None
    if any(ord(c) < 33 or ord(c) == 127 for c in raw):   # whitespace and control characters
        return None
    if "://" not in raw:
        raw = "http://" + raw
    try:
        p = urllib.parse.urlsplit(raw)
        if "@" in p.netloc:                               # userinfo: the request would reach another host
            return None
        host = (p.hostname or "").lower()                 # the host is urlsplit's hostname, never the query
        port = p.port
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not host:
        return None
    return p.scheme, host, port


def _host_of(target: str) -> str:
    parts = _target_parts(target)
    return parts[1] if parts else ""


def _unsafe_tool_input(target, extra_args):
    """BUG-A2/A3: a target or extra_args carrying shell operators is refused, not
    proposed. extra_args must also split cleanly (balanced quoting)."""
    if _target_parts(target) is None:
        return ("target rejected: not a plain http(s) URL or host (no userinfo, "
                "fragment, query, whitespace or shell characters)")
    text = str(extra_args or "")
    if any(c in text for c in (";", "|", "&", "`", "$", "<", ">", "(", ")",
                               "\n", "\r", "\\", "{", "}")):   # '&' runs a second command
        return "extra_args rejected: shell operators are not allowed (refused, not proposed)"
    try:
        shlex.split(text)
    except ValueError as exc:
        return "extra_args rejected: unbalanced quoting (%s)" % exc
    return None


def _connected_ip(conn):
    """S1: the address the probe actually connected to (for SSRF validation)."""
    try:
        return conn.sock.getpeername()[0] if conn.sock else None
    except Exception:
        return None


def _probe_tls_verify(target):
    """BUG-T1/T2: TLS verification for probes. Default True. An explicit per-target
    opt-in {"<sanitized host>": {"tls_verify": false}} in .target-settings.json turns
    it off. An unreadable settings file keeps verification ON (fail closed)."""
    try:
        data = json.loads(TARGET_SETTINGS_FILE.read_text(encoding="utf-8"))
        entry = (data or {}).get(_creds.sanitize_target(target)) or {}
        if isinstance(entry, dict) and entry.get("tls_verify") is False:
            return False
    except FileNotFoundError:
        pass
    except Exception as exc:
        _note_degraded("target settings unreadable (%s); TLS verification stays on" % exc)
    return True


def target_in_scope(target: str):
    """True if target's HOST is covered by an entry in scope.txt
    (scope-smart, 2026-11-29).

    A scope entry authorizes its HOST. The path in a scope entry (if
    any) is the entry point / focus for the run, NOT a strict filter:
    `http://203.0.113.30/login` authorizes any path on host
    203.0.113.30 that belongs to the app, because the brain + MCP
    must handle ANY scope intelligently (a host, a path, post-login,
    a different thing) without hardcoding host/path assumptions.
    Safety is unchanged: scope.txt must be non-empty; ONLY the host
    in a scope entry is authorized (or a subdomain of it); a scope
    entry for a different host authorizes nothing here; out-of-scope
    hosts are refused. Empty scope and arbitrary hosts are never
    allowed.
    """
    scope = load_scope()
    if not scope:
        return False, "scope.txt is empty -- add the target first via the add_scope_target MCP tool (trainer names it in OpenCode chat, approves the proposal)"
    host = _host_of(target)
    if not host:
        return False, "could not parse a host from the target"
    for entry in scope:
        ehost = _host_of(entry)
        if not ehost:
            continue
        if host == ehost or host.endswith("." + ehost):
            return True, f"target host {host} covered by scope entry '{entry}' (host-based: the entry's path, if any, is the entry point, not a filter)"
    return False, f"target host {host} is NOT in scope.txt -- add it first via the add_scope_target MCP tool (trainer names it in OpenCode chat, approves the proposal)"


def _verified_domain_check(target: str, url: str, purpose: str) -> dict:
    """Phase 3 verified-domain check (context_planning): the domain
    must be in the verified/authorized set (scope.txt + the run's
    scope classification). Thin wrapper so tools call one name."""
    return _ctx.verified_domain_check(PIPELINE_DIR, target, url, purpose)


def _verified_domain_check_scope(url: str, purpose: str,
                                 fallback_target: str = "") -> dict:
    """Phase 3 verified-domain check against the RUN's authorization
    set: every classification file belonging to a scope host
    (context_planning.verified_domain_check_scope).

    The file key must be the scope's hosts, never the probed URL's
    own host: a probe to a subdomain (or a second scope host) has no
    classification file of its own, and keying the check by the probe
    host fails open ("not-established") even though the run's
    classification covers it -- by subdomain inheritance, or by the
    unlisted-hosts-are-out-of-scope default (B1, found by the
    independent Phase 3 verifier 2026-11-29). fallback_target is
    used only when scope.txt is empty (the tools refuse on empty
    scope before this runs)."""
    _keys = load_scope() or ([fallback_target] if fallback_target else [])
    return _ctx.verified_domain_check_scope(PIPELINE_DIR, _keys, url,
                                            purpose)


def _domain_refusal(stage, tool, target, command, check: dict) -> dict:
    """Standard refusal when the verified-domain check fails: log a
    DENIED approval entry (audit trail) and return the refusal with
    the named reason code (domain-out-of-scope /
    domain-accessible-attack-refused)."""
    log_approval(stage, tool, target, command, "DENIED",
                 "verified-domain: %s" % check.get("code", "refused"))
    return {"status": "refused", "stage": stage, "tool": tool,
            "target": target,
            "reason": check.get("reason", "domain check refused"),
            "code": check.get("code", "refused"),
            "scope_classification": check.get("classification"),
            "note": "Only Target domains are attacked; Accessible "
                    "domains are used for login/navigation only; "
                    "Out-of-scope is never probed. Classify domains "
                    "with classify_scope_domain first."}


def _with_scope_classification(result: dict, check: dict) -> dict:
    """Add the scope classification to a tool result when one exists
    (not 'not-established') -- so the console sees the enforcement
    state. When nothing is classified the result is unchanged
    (existing result shapes stay byte-identical)."""
    if isinstance(result, dict) and check.get("classification") not in (
            None, "not-established"):
        result["scope_classification"] = check["classification"]
    return result


def _same_target(a: str, b: str) -> bool:
    """Same target by host (scheme/port/path-insensitive).

    findings.json mixes bare IPs ("203.0.113.30") and URLs
    ("http://203.0.113.10"), so compare hosts, not raw strings.
    """
    ha, hb = _host_of(a), _host_of(b)
    return bool(ha) and ha == hb


class StateWriteRefused(RuntimeError):
    """A state write was refused because the file it would replace cannot be
    read. The file is left exactly as it is (P4: no silent overwrite)."""


def _unreadable_json(path):
    """None when `path` is absent or holds valid JSON, else why it is not."""
    try:
        json.loads(path.read_text(encoding="utf-8"))
        return None
    except FileNotFoundError:
        return None
    except Exception as exc:
        return "%s: %s" % (type(exc).__name__, exc)


def _preserve_corrupt(path):
    """P4 (2026-11-29): keep a dated copy of a corrupt state file beside it
    (<name>.corrupt-<UTC stamp with microseconds>). An identical copy that
    already exists is reused, not duplicated. Never raises; returns the copy
    path or None."""
    try:
        if path.exists():
            raw = path.read_bytes()
            for old in sorted(path.parent.glob(path.name + ".corrupt-*")):
                try:
                    if old.read_bytes() == raw:
                        return old
                except OSError:
                    continue
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
            dst = path.with_name(path.name + ".corrupt-" + stamp)
            shutil.copy2(path, dst)
            return dst
    except Exception as exc:
        _note_degraded("could not keep a copy of corrupt %s (%s)"
                       % (path.name, exc))
    return None


def load_findings():
    if not FINDINGS_FILE.exists():
        return {"version": 1, "target": "", "scope": [],
                "findings": [], "runs": []}
    try:
        return json.loads(FINDINGS_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        # H2: a corrupt findings.json must not silently read as
        # "no findings" -- that would let a later save overwrite the
        # file with an empty list. Note it degraded; the file is NOT
        # overwritten by a read.
        _preserve_corrupt(FINDINGS_FILE)
        _note_degraded("findings.json unreadable/corrupt (%s) -- "
                       "treating as empty; a dated .corrupt- copy was kept"
                       % exc)
        return {"version": 1, "target": "", "scope": [],
                "findings": [], "runs": []}


def _stored_secret_values():
    """Every credential VALUE currently stored for a target (basic-auth password,
    app-account passwords, TOTP secrets). Read from the 0600 credential files
    only; never logged. Used to redact findings before they are written."""
    vals = set()
    for pattern in (".target-app-accounts*.env", ".target-basic-auth*.env"):
        for path in PIPELINE_DIR.glob(pattern):
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                continue
            for line in lines:
                if "=" not in line or line.lstrip().startswith("#"):
                    continue
                key, _, val = line.partition("=")
                key = key.strip()
                if key == "BASIC_AUTH_PASS":
                    secret = val.strip()
                elif key.startswith("APP_") or key.startswith("TOTP_"):
                    secret = val.split(":", 1)[1].strip() if ":" in val else val.strip()
                else:
                    continue
                if len(secret) >= 6:
                    vals.add(secret)
    return sorted(vals, key=len, reverse=True)


def _redact_secrets(obj, secrets):
    """Replace any stored credential value inside a findings structure."""
    if not secrets:
        return obj
    if isinstance(obj, dict):
        return {k: _redact_secrets(v, secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_secrets(v, secrets) for v in obj]
    if isinstance(obj, str):
        for sec in secrets:
            if sec in obj:
                obj = obj.replace(sec, "<REDACTED-CREDENTIAL>")
        return obj
    return obj


def _finding_key(f):
    """Identity of a finding across saves: its fingerprint, else its
    target/finding/url/parameter. Status edits never change it."""
    if not isinstance(f, dict):
        return None
    if f.get("fingerprint"):
        return ("fp", str(f.get("fingerprint")))
    return ("id", str(f.get("target", "")), str(f.get("finding", "")),
            str(f.get("url", "")), str(f.get("parameter", "")))


_findings_xlock_state = threading.local()


@contextlib.contextmanager
def _findings_xlock():
    """Cross-process lock for findings.json read-modify-write (BUG-K2). Re-entrant in
    one thread, so append_run -> save_findings does not deadlock."""
    depth = getattr(_findings_xlock_state, "depth", 0)
    if depth:
        _findings_xlock_state.depth = depth + 1
        try:
            yield
        finally:
            _findings_xlock_state.depth -= 1
        return
    import fcntl as _fcntl
    fh = open(FINDINGS_FILE.with_name(FINDINGS_FILE.name + ".lock"), "a+")
    try:
        _fcntl.flock(fh, _fcntl.LOCK_EX)
        _findings_xlock_state.depth = 1
        try:
            yield
        finally:
            _findings_xlock_state.depth = 0
    finally:
        _fcntl.flock(fh, _fcntl.LOCK_UN)
        fh.close()


def save_findings(data):
    """Write findings.json. Returns True when written.

    P4: when the file on disk cannot be parsed, the write is REFUSED and the
    file is left untouched (a dated copy is kept beside it). A corrupt file is
    never replaced with the in-memory default. Findings that were not in the
    previous file are stamped with `seen_at`, so the stage evidence checks can
    tell this run's findings from older ones (P6)."""
    # Credentials never reach findings.json, reports or drafts: every stored
    # credential value is redacted before the file is written.
    data = _redact_secrets(data, _stored_secret_values())
    with _findings_xlock(), _findings_lock:
        bad = _unreadable_json(FINDINGS_FILE)
        if bad:
            kept = _preserve_corrupt(FINDINGS_FILE)
            _note_degraded("findings.json write refused: existing file "
                           "unreadable (%s) -- nothing was overwritten; copy "
                           "kept at %s" % (bad, kept.name if kept else "NOT KEPT"))
            return False
        prev = {}
        try:
            prev = json.loads(FINDINGS_FILE.read_text(encoding="utf-8"))
        except FileNotFoundError:
            prev = {}
        prev_rows = prev.get("findings") if isinstance(prev, dict) else None
        seen = {_finding_key(f) for f in (prev_rows or []) if isinstance(f, dict)}
        new_rows = data.get("findings") if isinstance(data, dict) else None
        now = _now()
        for f in (new_rows or []):
            if isinstance(f, dict) and "seen_at" not in f \
                    and _finding_key(f) not in seen:
                f["seen_at"] = now
        _run_id = str(int(_run_started_at() or 0))
        _prev_by_key = {_finding_key(f): f for f in (prev_rows or []) if isinstance(f, dict)}
        for f in (new_rows or []):
            if not isinstance(f, dict):
                continue
            _p = _prev_by_key.get(_finding_key(f))
            if _p is None:
                f.setdefault("observed_runs", 1)
                f["last_seen_run"] = _run_id
            else:
                _again = 0 if _p.get("last_seen_run") == _run_id else 1
                f["observed_runs"] = int(_p.get("observed_runs") or 1) + _again
                f["last_seen_run"] = _run_id
        tmp = FINDINGS_FILE.with_name("%s.%d.%s.tmp" % (FINDINGS_FILE.name, os.getpid(), uuid.uuid4().hex[:8]))
        try:
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            tmp.replace(FINDINGS_FILE)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except Exception:
                pass
    return True


def _must_save_findings(data):
    """save_findings for callers that must not lose the write: raises
    StateWriteRefused instead of returning False."""
    if not save_findings(data):
        raise StateWriteRefused(
            "findings.json is unreadable, so this write was refused and the "
            "file was NOT overwritten. Move the corrupt file aside (a dated "
            "copy is kept beside it), then retry.")


# ---------------------------------------------------------------- stage gate
def _stage_state_target():
    """The run the stage state belongs to: the single scope entry, or ''
    when scope is empty or holds several entries."""
    scope = load_scope()
    return scope[0] if len(scope) == 1 else ""


def _new_stage_entry():
    """One stage's full record (Phase 1, R1/E3). `status` is the gate's
    completion marker (pending/done/na -- UNCHANGED semantics, the
    gate still reads only this). `run_status` is the honest run state
    (RUN_STATES). `budget` is the per-stage work budget (requests);
    `budget_used` is the cumulative requests recorded for the stage."""
    return {"status": "pending", "ts": None, "how": None, "reason": None,
            "run_status": "not-established", "startedAt": None,
            "updatedAt": None, "lastProgressAt": None,
            "progressCounters": {}, "budget": {"requests": OPT_STAGE_REQUEST_CAP},
            "budget_used": {"requests": 0}, "failure_reason": None,
            "last_fingerprint": None, "degraded": False,
            "degraded_reasons": []}


def _normalize_stage_entry(stage, entry):
    """Backfill the Phase 1 fields on an old-format (v1) stage entry,
    in memory only -- the file is NOT rewritten by a read. A done
    stage backfills run_status=complete; a pending or na stage
    backfills run_status=not-established (never evaluated)."""
    base = _new_stage_entry()
    if isinstance(entry, dict):
        for k, v in entry.items():
            base[k] = v
    if base.get("status") not in ("pending", "done", "na"):
        base["status"] = "pending"
    if base.get("run_status") not in RUN_STATES:
        base["run_status"] = ("complete" if base["status"] == "done"
                              else "not-established")
    if not isinstance(base.get("progressCounters"), dict):
        base["progressCounters"] = {}
    if not isinstance(base.get("budget"), dict) or \
            "requests" not in base["budget"]:
        base["budget"] = {"requests": OPT_STAGE_REQUEST_CAP}
    if not isinstance(base.get("budget_used"), dict) or \
            "requests" not in base["budget_used"]:
        base["budget_used"] = {"requests": 0}
    if not isinstance(base.get("degraded_reasons"), list):
        base["degraded_reasons"] = []
    return base


def _default_stage_state(target):
    return {"version": 2, "target": target,
            "stages": {s: _new_stage_entry() for s in STAGES}}


def load_stage_state():
    """Load stages_state.json. A missing file, an unreadable file, or a
    file whose target no longer matches the current scope (a scope
    replace starts a new run) yields an all-pending state for the
    current target. Never raises; the returned dict is always usable.
    Old-format (v1) entries are backfilled in memory (see
    _normalize_stage_entry); the file itself is only rewritten by an
    explicit state change, never by a read."""
    target = _stage_state_target()
    try:
        raw = STAGE_STATE_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _default_stage_state(target)
    except Exception as exc:
        # H2: the file exists but cannot be read -- that is degraded,
        # not a fresh run.
        _preserve_corrupt(STAGE_STATE_FILE)
        _note_degraded("stages_state.json unreadable (%s) -- reset to "
                       "all-pending for %s; a dated .corrupt- copy was kept"
                       % (exc, target or "current target"))
        return _default_stage_state(target)
    try:
        data = json.loads(raw)
    except Exception as exc:
        # H2: corrupt JSON must not silently reset to all-pending.
        _preserve_corrupt(STAGE_STATE_FILE)
        _note_degraded("stages_state.json is corrupt (%s) -- reset to "
                       "all-pending for %s; a dated .corrupt- copy was kept"
                       % (exc, target or "current target"))
        return _default_stage_state(target)
    try:
        if not isinstance(data, dict) or data.get("target") != target:
            # Stale / mismatched target: the normal scope-replace
            # path (a new run starts all-pending by design).
            return _default_stage_state(target)
        stages = data.get("stages")
        if not isinstance(stages, dict):
            raise ValueError("stage state has no stages dict")
        for s in STAGES:
            entry = stages.get(s)
            if (not isinstance(entry, dict)
                    or entry.get("status") not in ("pending", "done", "na")):
                stages[s] = _new_stage_entry()
            else:
                stages[s] = _normalize_stage_entry(s, entry)
        data["stages"] = stages
        return data
    except Exception as exc:
        # H2: a structurally broken state file (no stages dict) is
        # degraded, not a silent reset.
        _note_degraded("stages_state.json is structurally broken (%s) "
                       "-- reset to all-pending for %s; the file was "
                       "NOT overwritten"
                       % (exc, target or "current target"))
        return _default_stage_state(target)


def save_stage_state(data):
    """P4: refuses (StateWriteRefused) when stages_state.json on disk cannot be
    parsed -- the stage gate must never be reset to all-pending over it."""
    data["version"] = 2
    bad = _unreadable_json(STAGE_STATE_FILE)
    if bad:
        kept = _preserve_corrupt(STAGE_STATE_FILE)
        _note_degraded("stages_state.json write refused: existing file "
                       "unreadable (%s) -- nothing was overwritten; copy kept "
                       "at %s" % (bad, kept.name if kept else "NOT KEPT"))
        raise StateWriteRefused(
            "stages_state.json is unreadable, so the stage write was refused "
            "and the file was NOT overwritten. Move it aside (a dated copy is "
            "kept beside it) or repair it, then retry.")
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


def _pause_fence_hold(stage, status, how, reason, run_status):
    """BUG-2 (2026-11-29 dry-run fix): while the run is paused, an
    in-flight tool's completion must NOT overwrite the paused
    checkpoint -- that made resume_run refuse with "checkpoint
    mismatch" (the stage was pending at pause and done when resume
    was attempted). The completion is HELD in
    runs/paused-completions-<session>.json and applied by resume_run
    after the session is active again; the stage stays exactly as
    paused until then. Returns the current (unchanged) state dict
    when a completion was held, else None. Never raises; a fence
    failure leaves the fence open and is logged (fail-open with a
    record, never a silent hole)."""
    try:
        cur = _ctx.current_session(PIPELINE_DIR)
        if not cur or not cur.get("session_id"):
            return None
        sess = _ctx.load_session(PIPELINE_DIR, cur["session_id"])
        if not sess or sess.get("status") != "paused":
            return None
        data = load_stage_state()
        entry = _normalize_stage_entry(stage, data["stages"][stage])
        if entry.get("run_status") != "paused":
            # Only stages that were running at pause time are
            # fenced; anything else is not an in-flight completion.
            return None
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_",
                      str(cur["session_id"]))[:120]
        held_path = PIPELINE_DIR / "runs" / (
            "paused-completions-%s.json" % safe)
        held = []
        bad = _unreadable_json(held_path)
        if bad:
            kept = _preserve_corrupt(held_path)
            _note_degraded("paused-completions file unreadable (%s) -- held "
                           "completion refused; original kept at %s"
                           % (bad, kept.name if kept else "NOT KEPT"))
            raise StateWriteRefused(
                "the paused run's held-completions file is unreadable, so "
                "this stage completion was refused (fail closed) and nothing "
                "was overwritten. Repair or move the file aside, then retry.")
        try:
            held = json.loads(held_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            held = []
        if not isinstance(held, list):
            held = []
        held.append({"stage": stage, "status": status, "how": how,
                     "reason": reason, "run_status": run_status,
                     "ts": _now()})
        held_path.parent.mkdir(parents=True, exist_ok=True)
        held_path.write_text(json.dumps(held, indent=2),
                             encoding="utf-8")
        _server_log("PAUSE-FENCE: stage %s completion held while run "
                    "%s is paused (applies on resume)"
                    % (stage, cur["session_id"]))
        return data
    except StateWriteRefused:
        raise
    except Exception as exc:
        # P5: the fence cannot prove the run is not paused -- fail closed.
        _note_degraded("pause fence could not read run state (%s)" % exc)
        raise StateWriteRefused(
            "the pause fence could not read the run state (%s), so this "
            "stage completion was refused (fail closed)." % exc)


def _held_completions_path(session_id):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(session_id))[:120]
    return PIPELINE_DIR / "runs" / ("paused-completions-%s.json" % safe)


def _load_held_completions(session_id):
    path = _held_completions_path(session_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except FileNotFoundError:
        return []
    except Exception as exc:
        # P4: a held-completions file that cannot be read is kept as a dated
        # copy and noted as degraded -- never dropped silently.
        _preserve_corrupt(path)
        _note_degraded("held completions unreadable for session %s (%s)"
                       % (session_id, exc))
        return []


def _apply_held_completions(session_id):
    """Apply the completions held by the pause fence (BUG-2): the
    session is active again, so set_stage_status no longer holds
    them. Returns the list of applied stage completions. The held
    file is removed afterwards (a completion is applied once)."""
    held = _load_held_completions(session_id)
    applied = []
    for rec in held:
        if not isinstance(rec, dict):
            continue
        stage = str(rec.get("stage", "") or "").upper()
        if stage not in STAGES:
            continue
        set_stage_status(stage, rec.get("status") or "done",
                         how=rec.get("how"),
                         reason=rec.get("reason"),
                         run_status=rec.get("run_status"))
        applied.append({"stage": stage,
                        "status": rec.get("status") or "done",
                        "run_status": rec.get("run_status")})
    try:
        _held_completions_path(session_id).unlink(missing_ok=True)
    except Exception as _h2_exc:
        _note_degraded("held-completions cleanup failed: %s" % _h2_exc)
        pass
    return applied


def set_stage_status(stage, status, how=None, reason=None, run_status=None):
    """Record one stage as done/na, with an audit trail. Returns the
    state dict. The gate's `status` (pending/done/na) is unchanged;
    the honest `run_status` is set alongside it (default: done ->
    complete, na -> not-established -- an na stage was never
    evaluated, by design, with a reason). A stage that was stalled
    or failed before being marked done keeps that fact in `how`, so
    the audit trail never pretends a troubled run was clean."""
    # BUG-2: a completion arriving while the run is paused is
    # held, not applied -- applying it would overwrite the paused
    # checkpoint and make resume refuse.
    _held_state = _pause_fence_hold(stage, status, how, reason,
                                    run_status)
    if _held_state is not None:
        return _held_state
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    prev_status = entry.get("status")
    prev_run = entry.get("run_status")
    prev_reason = entry.get("failure_reason")
    if run_status is None:
        run_status = ("complete" if status == "done" else "not-established")
    if run_status not in RUN_STATES:
        raise ValueError("unknown run_status %r" % (run_status,))
    entry["status"] = status
    entry["ts"] = _now()
    entry["how"] = how
    entry["reason"] = reason
    entry["run_status"] = run_status
    entry["updatedAt"] = _now()
    if status == "done" and entry.get("startedAt") is None:
        entry["startedAt"] = entry["ts"]
    if run_status in ("complete", "complete-at-budget", "complete-partial"):
        entry["failure_reason"] = None
    if prev_run in ("stalled", "failed") and status == "done":
        entry["how"] = ("%s (was %s%s)" % (
            how or "", prev_run,
            (": " + prev_reason) if prev_reason else ""))
    data["stages"][stage] = entry
    save_stage_state(data)
    # Phase 3: record a real stage transition in the session record
    # (the immutable process log). A no-op re-mark is not an event.
    if (prev_status, prev_run) != (status, run_status):
        try:
            _ctx.append_session_event_current(
                PIPELINE_DIR, "stage-transition",
                "Stage %s: %s -> %s (run_status %s -> %s)%s"
                % (stage, prev_status, status, prev_run, run_status,
                   (": " + reason) if reason else ""),
                actor="mcp", stage=stage,
                details={"how": how, "reason": reason})
        except Exception as exc:
            _server_log("session mirror failed for stage %s "
                        "transition (%s)" % (stage, exc))
    return data


def set_stage_run_status(stage, run_status, reason=None):
    """Set a stage's honest run state (R1/E3) without touching the gate's
    completion marker. Entering `running` stamps startedAt on the first entry and
    restarts the no-progress clock (R3: a stage restored from a pause is not judged
    on stamps from before the pause). `stopped` is terminal (R7): nothing but a new
    run leaves it. `failed`/`stalled` record the reason, its cause class (R11) and
    count one attempt. Leaving the waiting state clears its record. Returns the
    stage entry."""
    if run_status not in RUN_STATES:
        raise ValueError("unknown run_status %r" % (run_status,))
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    prev = entry.get("run_status")
    if prev == "stopped" and run_status != "stopped":
        return entry
    if prev in ("complete", "complete-at-budget", "complete-partial") and run_status == "running":
        # Regression guard (coordinator, test_phase5 step 16): a later tool call on a
        # completed stage must not drop it back to running and leave it there. A failed
        # or stalled stage is not in this set, so its state still changes normally.
        return entry
    if run_status == "running" and entry.get("startedAt") is None:
        entry["startedAt"] = _now()
    if run_status == "running" and prev != "running":
        entry["lastProgressAt"] = _now()
    if run_status != "waiting-for-input":
        entry["waiting"] = None
    entry["run_status"] = run_status
    entry["updatedAt"] = _now()
    if run_status in ("failed", "stalled"):
        if prev not in ("failed", "stalled"):
            entry["attempts"] = int(entry.get("attempts") or 0) + 1
        # 2026-11-30 bug fix: a failed or stalled run is not a finished stage.
        # A stage marked done earlier (for example from an observation that was
        # later shown wrong) kept status "done", so the gate let B run after A
        # had failed. Drop the gate marker; the run record keeps the reason.
        if entry.get("status") == "done":
            entry["status"] = "pending"
        entry["failure_reason"] = reason
        entry["failure_cause"] = classify_failure(reason)
        entry["cause_cleared"] = False
    elif run_status == "running":
        entry["failure_reason"] = None
    elif run_status in ("complete", "complete-at-budget", "complete-partial"):
        entry["failure_reason"] = None
    elif run_status == "stopped":
        entry["failure_reason"] = reason or "stopped by human"
    elif run_status == "not-established" and reason is not None:
        # 2026-11-30: a refused run (e.g. the report generator's run_state=partial)
        # carries its reason here. It was dropped before, so the stage showed
        # only the watchdog's later "no progress" message.
        entry["failure_reason"] = reason
    data["stages"][stage] = entry
    save_stage_state(data)
    return entry


def record_progress(stage, counters):
    """Record observable output for a stage (R2). `counters` is a dict
    of absolute values ({counter: value}); a counter that INCREASED
    stamps lastProgressAt (the watchdog's clock) and flips a
    not-established stage to running -- a stage that emits output is
    running. A counter that did not increase stamps nothing, so
    re-reading the same observation never fakes progress. Only saves
    when something changed. Returns the stage entry."""
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    changed = False
    for name, value in (counters or {}).items():
        try:
            value = int(value)
        except Exception as _h2_exc:
            _note_degraded("progress counter value not an integer (record_progress): %s" % _h2_exc)
            continue
        old = entry["progressCounters"].get(name, 0)
        if value > old:
            entry["progressCounters"][name] = value
            entry["lastProgressAt"] = _now()
            changed = True
        elif name not in entry["progressCounters"]:
            entry["progressCounters"][name] = value
            changed = True
    if changed:
        if entry.get("run_status") in ("not-established", "waiting-for-input",
                                       "failed", "stalled"):
            entry["run_status"] = "running"
            entry["waiting"] = None
            entry["failure_reason"] = None
            if entry.get("startedAt") is None:
                entry["startedAt"] = _now()
            entry["lastProgressAt"] = _now()
        entry["updatedAt"] = _now()
        data["stages"][stage] = entry
        save_stage_state(data)
    return entry


def bump_progress(stage, counters):
    """Increment a stage's progress counters by the given deltas (R2).
    Like record_progress, an increase stamps lastProgressAt. Returns
    the stage entry."""
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    current = {k: int(v) for k, v in entry["progressCounters"].items()}
    new = {}
    for name, delta in (counters or {}).items():
        try:
            delta = int(delta)
        except Exception as _h2_exc:
            _note_degraded("progress delta not an integer (bump_progress): %s" % _h2_exc)
            continue
        new[name] = current.get(name, 0) + delta
    return record_progress(stage, new)


def stage_run_record(stage):
    """Stage record for the gate display (R1) plus R9 long-stage visibility: elapsed
    time, whether output exists, the live log, the age of the last output, and -- while
    the stage waits for the human -- the owner, the wait since, the command awaiting
    approval and the gate actions (#17: approve / redirect / stop-stage)."""
    rec = _stage_run_record_base(stage)
    try:
        entry = _normalize_stage_entry(stage, load_stage_state()["stages"][stage])
        now = time.time()
        started = _ts_epoch(entry.get("startedAt"))
        last = _ts_epoch(entry.get("lastProgressAt"))
        live = _live_log_for(stage)
        counters_nonzero = any(int(v or 0) > 0 for v in (entry.get("progressCounters") or {}).values())
        rec["elapsed_s"] = round(now - started, 1) if started else None
        rec["last_output_age_s"] = round(now - last, 1) if last else None
        rec["live_log"] = str(live) if live else None
        live_is_current = bool(live and started and live.stat().st_mtime >= started - 1)
        rec["output_available"] = bool((live_is_current and _log_size(live) > 0) or counters_nonzero)
        w = entry.get("waiting")
        if isinstance(w, dict) and w:
            since = _ts_epoch(w.get("since"))
            rec["waiting"] = dict(w, age_s=round(now - since, 1) if since else None)
            rec["gate_actions"] = list(GATE_ACTIONS_WAITING)
        else:
            rec["waiting"] = None
    except Exception as exc:
        _note_degraded("stage record detail unavailable for %s (%s)" % (stage, exc))
    return rec


def check_no_progress(stage, now=None):
    """No-progress watchdog (R3). If the stage is `running` and its
    last progress stamp is older than the stage's no-progress limit
    (OPT_NO_PROGRESS_SECONDS), flip it to `stalled` with the reason
    and persist it. A stage that never started (not-established) or
    is already terminal is never flipped; a stage with no progress
    stamp at all is measured from startedAt. Returns True when the
    stage was flipped to stalled. The watchdog reads counters, never
    the model's prose."""
    if now is None:
        now = time.time()
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    if entry.get("run_status") != "running":
        return False
    limit = OPT_NO_PROGRESS_SECONDS.get(stage, 600)
    last = entry.get("lastProgressAt") or entry.get("startedAt")
    if not last:
        return False
    try:
        last_epoch = _ts_epoch(last)
        if last_epoch is None:
            raise ValueError("unreadable progress stamp")
    except Exception as _h2_exc:
        _note_degraded("watchdog progress stamp unreadable, stall check skipped: %s" % _h2_exc)
        return False
    if now - last_epoch <= limit:
        return False
    entry["run_status"] = "stalled"
    entry["failure_reason"] = (
        "no progress for %d seconds (limit %d s for stage %s); "
        "last progress at %s" % (int(now - last_epoch), limit, stage, last))
    entry["updatedAt"] = _now()
    data["stages"][stage] = entry
    save_stage_state(data)
    return True


def _stage_run_record_base(stage):
    """The stage's full run record for the gate display (R1): gate
    status + honest run state + timestamps + counters + budget +
    degraded flag. `no_output_yet` is True when the stage is running
    but has emitted nothing -- that is 'no output yet', not 'running'
    with hidden progress."""
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    counters = entry.get("progressCounters") or {}
    return {
        "stage": stage, "name": STAGE_NAMES.get(stage, stage),
        "status": entry.get("status"), "run_status": entry.get("run_status"),
        "startedAt": entry.get("startedAt"),
        "updatedAt": entry.get("updatedAt"),
        "lastProgressAt": entry.get("lastProgressAt"),
        "progressCounters": dict(counters),
        "no_output_yet": (entry.get("run_status") == "running"
                          and not any(int(v or 0) > 0 for v in counters.values())),
        "budget": dict(entry.get("budget") or {}),
        "budget_used": dict(entry.get("budget_used") or {}),
        "reason": entry.get("reason"),
        "failure_reason": entry.get("failure_reason"),
        "degraded": bool(entry.get("degraded")),
        "degraded_reasons": list(entry.get("degraded_reasons") or []),
    }


def _stage_budget(stage):
    """The stage's stored request budget (R5); defaults to the
    per-stage cap. A raised budget persists in the stage record."""
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    try:
        return int((entry.get("budget") or {}).get("requests")
                   or OPT_STAGE_REQUEST_CAP)
    except Exception:
        return OPT_STAGE_REQUEST_CAP


def _stage_budget_used(stage):
    """Cumulative requests recorded for the stage (R5)."""
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    try:
        return int((entry.get("budget_used") or {}).get("requests") or 0)
    except Exception as _h2_exc:
        _note_degraded("stage budget used unreadable, budget check may undercount: %s" % _h2_exc)
        return 0


def raise_stage_budget(stage, new_cap):
    """Raise a stage's stored request budget (R5: the human raises the
    budget at the gate to resume). The new cap must exceed what the
    stage has already used -- a raise that does not cover the used
    work is refused, never silently accepted. Returns
    (ok, reason)."""
    try:
        new_cap = int(new_cap)
    except Exception:
        return False, "budget must be a number of requests"
    used = _stage_budget_used(stage)
    if new_cap <= used:
        return False, ("new budget %d does not cover the %d requests "
                       "already used by stage %s -- raise it above %d"
                       % (new_cap, used, stage, used))
    if new_cap <= 0:
        return False, "budget must be positive"
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    entry["budget"] = {"requests": new_cap}
    entry["updatedAt"] = _now()
    data["stages"][stage] = entry
    save_stage_state(data)
    return True, ("stage %s budget raised to %d requests (%d used)"
                  % (stage, new_cap, used))


def _record_work(stage, counter_name, n):
    """Record n units of work for a stage (R2/R5) and check the budget.
    `counter_name` must be a request counter (REQUEST_COUNTERS) for
    the budget to apply; other counters are recorded as progress
    only. Returns None normally, or "complete-at-budget" when the
    stage's cumulative requests reached its budget -- the caller must
    then end the stage with _end_stage_at_budget. The budget NEVER
    silently drops work: hitting it ends the stage with the reason
    recorded and the findings preserved."""
    try:
        n = int(n)
    except Exception:
        return None
    if n <= 0:
        return None
    if counter_name in REQUEST_COUNTERS:
        data = load_stage_state()
        entry = _normalize_stage_entry(stage, data["stages"][stage])
        used = int((entry.get("budget_used") or {}).get("requests") or 0) + n
        entry["budget_used"] = {"requests": used}
        data["stages"][stage] = entry
        save_stage_state(data)
        bump_progress(stage, {counter_name: n})
        budget = _stage_budget(stage)
        if used >= budget:
            return "complete-at-budget"
        return None
    bump_progress(stage, {counter_name: n})
    return None


def _check_run_budget(stage, expected_requests):
    """Per-run budget (R5): the sum of requests used by all stages
    plus this call's expectation must stay under OPT_RUN_REQUEST_CAP.
    Returns None when under budget, else a needs-decision dict -- the
    caller must return it INSTEAD of executing."""
    if expected_requests is None:
        return None
    try:
        n = int(expected_requests)
    except Exception:
        return None
    data = load_stage_state()
    used = 0
    for s in STAGES:
        entry = _normalize_stage_entry(s, data["stages"][s])
        try:
            used += int((entry.get("budget_used") or {}).get("requests") or 0)
        except Exception as _h2_exc:
            _note_degraded("run budget used unreadable, budget check may undercount: %s" % _h2_exc)
            pass
    if used + n <= OPT_RUN_REQUEST_CAP:
        return None
    return {"status": "cap_exceeded_needs_decision", "stage": stage,
            "target": "",
            "expected_requests": n, "cap": OPT_RUN_REQUEST_CAP,
            "run_used_requests": used,
            "reason": ("This run would send ~%d more HTTP requests, "
                       "taking the RUN total to ~%d -- over the %d-request "
                       "per-run budget (%d already used). The cap stops "
                       "the run and asks you -- it never silently drops "
                       "URLs or templates. Decide: raise the run budget, "
                       "reduce the scope, or accept a partial run. Reply "
                       "with your decision; nothing has been executed."
                       % (n, used + n, OPT_RUN_REQUEST_CAP, used)),
            "decision_needed": "raise run budget / reduce scope / accept partial"}


def _end_stage_at_budget(stage, reason):
    """End a stage at its work budget (R5): run_status
    complete-at-budget AND the gate's done (the stage did all the work
    it was allowed to do; findings are preserved). The reason is
    recorded, and the human raises the budget at the gate to resume
    (raise_stage_budget via an approved re-run with budget_requests).
    Returns the stage entry."""
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    used = int((entry.get("budget_used") or {}).get("requests") or 0)
    budget = _stage_budget(stage)
    full_reason = ("%s (used %d of %d budgeted requests)"
                   % (reason, used, budget))
    set_stage_status(stage, "done",
                     how="completed at budget: %s" % full_reason,
                     reason=full_reason,
                     run_status="complete-at-budget")
    return load_stage_state()["stages"][stage]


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


def _pause_refusal_for(stage, tool, target, command):
    """A PAUSED run refuses execution (2026-12-01). Same rule as the pause
    branch of _check_stage_gate, for tools that do not go through the stage
    gate (auth_verify, mfa_submit_code). Fails closed when the state is
    unreadable."""
    try:
        cur = _ctx.current_session(PIPELINE_DIR)
        if cur and cur.get("session_id"):
            sess = _ctx.load_session(PIPELINE_DIR, cur["session_id"])
            if sess and sess.get("status") == "paused":
                log_approval(stage, tool, target, command, "DENIED",
                             "run paused (session %s)" % cur["session_id"])
                return {"status": "refused", "stage": stage, "tool": tool,
                        "target": target, "code": "run-paused",
                        "reason": ("the run is PAUSED (session %s) -- %s is "
                                   "refused until the run resumes. Resume "
                                   "with resume_run first."
                                   % (cur["session_id"], tool))}
    except Exception as exc:
        _note_degraded("pause gate could not read run state (%s)" % exc)
        log_approval(stage, tool, target, command, "DENIED",
                     "pause state unreadable: %s" % exc)
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "code": "pause-state-unreadable",
                "reason": ("the run's pause state could not be read (%s) -- "
                           "%s is refused (fail closed)." % (exc, tool))}
    return None


def _check_stage_gate(stage, tool, target, command, capability=None):
    """Gate check for the approved=true path. Returns None when the stage
    may execute, else the refusal dict (and logs a DENIED entry so the
    attempt is on the record). Phase 4 (R4): a PAUSED run refuses
    stage execution -- resume it first (resume_run). The pause check
    runs after the stage-order check, so a missing earlier stage is
    still reported first."""
    ok, missing, state = stage_gate(stage)
    if not ok:
        log_approval(stage, tool, target, command, "DENIED",
                     "stage gate: missing stage(s) " + ", ".join(missing))
        return stage_gate_refusal(stage, tool, missing, state, target)
    try:
        cur = _ctx.current_session(PIPELINE_DIR)
        if cur and cur.get("session_id"):
            sess = _ctx.load_session(PIPELINE_DIR, cur["session_id"])
            if sess and sess.get("status") == "paused":
                log_approval(stage, tool, target, command, "DENIED",
                             "run paused (session %s)"
                             % cur["session_id"])
                return {"status": "refused", "stage": stage,
                        "tool": tool, "target": target,
                        "code": "run-paused",
                        "reason": ("the run is PAUSED (session %s, "
                                   "paused at %s) -- stage work is "
                                   "refused until the run resumes. "
                                   "Resume with resume_run "
                                   "(same run ID, version+1) or start "
                                   "a new run."
                                   % (cur["session_id"],
                                      sess.get("paused_at", "")))}
    except Exception as exc:
        # P5 (fail closed): the gate cannot prove the run is not paused, so
        # stage execution is refused and the refusal is on the record.
        _note_degraded("pause gate could not read run state (%s)" % exc)
        log_approval(stage, tool, target, command, "DENIED",
                     "pause state unreadable: %s" % exc)
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "code": "pause-state-unreadable",
                "reason": ("the run's pause state could not be read (%s) -- "
                           "stage work is refused (fail closed) until the "
                           "state is readable." % exc)}
    _ref = _stage_state_refusal(stage, tool, target, command, capability)
    if _ref is not None:
        return _ref
    return None


# ---------------------------------------------------------------- WS-SERVER gates
def classify_failure(reason):
    """R11: map a failure reason to a cause class. Only transient causes may be
    retried automatically; the others need a fix or a human decision first."""
    t = str(reason or "").lower()
    if "timed out" in t or "timeout" in t or "timed_out" in t:
        return "timeout"
    if "no progress" in t or "stalled" in t:
        return "no-progress"
    if "container" in t and ("gone" in t or "exited" in t or "removed" in t):
        return "container-gone"
    if "connection refused" in t or "connection reset" in t:
        return "connection"
    if "auth" in t or "credential" in t or "login" in t or "sign-in" in t:
        return "auth"
    if "scope" in t:
        return "scope"
    if "budget" in t:
        return "budget"
    return "unknown"


def _retry_refusal(stage, entry):
    """R11: a failed or stalled stage may run again only when its cause is transient
    and the attempt limit is not reached. A non-transient cause is cleared by its fix
    (an auth_verify success sets cause_cleared); otherwise the retry is refused."""
    if entry.get("cause_cleared"):
        return None
    cause = entry.get("failure_cause") or classify_failure(entry.get("failure_reason"))
    if cause not in RETRYABLE_CAUSES:
        return {"code": "retry-refused",
                "reason": ("stage %s failed with cause %r, which is not transient. Fix it "
                           "first (auth: auth_verify success clears it; scope, budget and "
                           "unknown need a human decision). A blind retry is refused (R11)."
                           % (stage, cause))}
    attempts = int(entry.get("attempts") or 0)
    if attempts > OPT_MAX_RETRIES:
        return {"code": "retry-limit",
                "reason": ("stage %s has failed %d times (cause %r); the retry limit is %d. "
                           "A human decision is needed (R11)." % (stage, attempts, cause, OPT_MAX_RETRIES))}
    return None


def _auth_gate_refusal(stage, target):
    """A2 (interim, WS-SERVER): an authenticated traffic stage is refused when the
    target has stored credentials that are absent from, or failed in, the CURRENT
    run's auth verification (a verification from before the scope write counts as
    absent, F-11). A target with no stored credentials is not refused here."""
    if stage not in AUTH_TRAFFIC_STAGES or not target:
        return None
    try:
        creds = _creds.load_target_credentials(target)
        configured = []
        if creds.get("basic_auth"):
            configured.append("basic")   # auth_verify stores the Basic result under "basic"
        for role in sorted((creds.get("app_accounts") or {}).keys()):
            configured.append("app:" + role)
        if not configured:
            return None
        ver = _load_auth_verification(target) or {}
        started = _run_started_at()
        try:
            saved = float(ver.get("saved_at") or 0)
        except Exception:
            saved = 0.0
        fresh = bool(ver) and saved >= started > 0
        states = (ver.get("states") or {}) if fresh else {}
        reasons = (ver.get("reasons") or {}) if fresh else {}
        problems = []
        for key in configured:
            st = states.get(key)
            if st == "Success":
                continue
            why = reasons.get(key) or ("not verified in this run" if not fresh else "not verified")
            problems.append("%s=%s (%s)" % (key, st or "absent", why))
        if not problems:
            return None
        return {"code": "auth-gate",
                "reason": ("auth gate (A2): stage %s sends traffic as an authenticated user, but "
                           "stored credentials are not verified for this run: %s. Run auth_verify "
                           "(approved) and fix the failure; findings and stages are kept."
                           % (stage, "; ".join(problems)))}
    except Exception as exc:
        _note_degraded("auth gate could not read credentials or verification (%s)" % exc)
        return {"code": "auth-gate-unreadable",
                "reason": ("auth gate could not read the credential or verification state (%s); "
                           "stage refused (fail closed)." % exc)}


# WS-CONTEXT #1 (least privilege, #18): the capability each stage tool needs.
_TOOL_CAPABILITY = {
    "hexstrike_tool": "tool:run", "deepeye_scan": "probe:payload",
    "shannon_whitebox": "source:read", "import_validated_findings": "state:findings",
    "generate_report": "report:write", "draft_fixpr": "repo:write-draft",
    "mark_stage_done": "state:run", "deterministic_probe": "probe:read",
}


def _stage_state_refusal(stage, tool, target, command, capability=None):
    """WS-SERVER approved-execution gates, run after the stage-order, pause and scope
    checks. Mark tools record a decision and do not execute the stage, so they are
    exempt. When every gate passes, the stage is set to running (it is executing now)."""
    if stage in STAGES:
        _action = capability or _TOOL_CAPABILITY.get(tool)
        if _action:
            _cap = _ctx.check_stage_capability(stage, _action)
            if not _cap.get("allowed"):
                _why = ("least privilege (#18): stage %s may not perform %s (%s). The "
                        "stage's declared capabilities are in context_planning.STAGE_CAPABILITIES."
                        % (stage, _action, _cap.get("code")))
                log_approval(stage, tool, target, command, "DENIED", _why[:200])
                return {"status": "refused", "stage": stage, "tool": tool,
                        "target": target, "code": "capability-refused", "reason": _why}
    if tool in ("mark_stage_done", "mark_stage_na") or stage not in STAGES:
        return None
    entry = _normalize_stage_entry(stage, load_stage_state()["stages"][stage])
    run = entry.get("run_status")
    refusal = None
    if run == "stopped":
        refusal = {"code": "stage-stopped",
                   "reason": ("stage %s was stopped by a human and is terminal. Start a new run, "
                              "or ask for a redirect, before it can run again." % stage)}
    elif run in ("failed", "stalled"):
        refusal = _retry_refusal(stage, entry)
    if refusal is None:
        refusal = _auth_gate_refusal(stage, target)
    if refusal is not None:
        log_approval(stage, tool, target, command, "DENIED",
                     refusal["code"] + ": " + refusal["reason"][:200])
        return {"status": "refused", "stage": stage, "tool": tool, "target": target,
                "code": refusal["code"], "reason": refusal["reason"]}
    if run != "running":
        set_stage_run_status(stage, "running")
    return None


def _run_started_at():
    """Epoch seconds when the current run started: the mtime of scope.txt
    (a scope replace resets the stage state, so the scope mtime is the
    run start). 0 when scope.txt is missing."""
    try:
        return SCOPE_FILE.stat().st_mtime
    except FileNotFoundError:
        return 0.0
    except Exception as exc:
        _note_degraded("run start unreadable (%s); no run window" % exc)
        return 0.0


def _approved_calls_after(when, tools):
    """Approved MCP calls (from approvals.log) for `tools` at/after the
    epoch `when`. Used as evidence that console-work stages (D/F/G)
    actually ran -- their work happens in the console and leaves no
    tool output of its own."""
    out = []
    try:
        lines = APPROVALS_LOG.read_text(encoding="utf-8").splitlines()
    except Exception as exc:
        # H2: the approvals log could not be read -- the evidence
        # check below must know it saw nothing, not that no calls
        # were approved.
        _server_log("approvals log unreadable (%s) -- evidence check "
                    "sees no approved calls" % exc)
        return out
    for line in lines:
        try:
            e = json.loads(line)
        except Exception:
            continue
        if e.get("decision") != "APPROVED" or e.get("tool") not in tools:
            continue
        try:
            ts = _ts_epoch(e.get("ts", ""))
            if ts is None:
                raise ValueError("no time")
        except Exception:
            continue
        if ts >= when:
            out.append(e)
    return out


def _ts_epoch(value):
    """Epoch seconds for an ISO-8601 timestamp string, else None. A naive timestamp
    is UTC (BUG-N1): it is never read as the machine's local time."""
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def _in_current_run(value, started):
    """P6 (2026-11-29): a record belongs to the current run when it was written
    at or after the run started (scope.txt mtime, see _run_started_at). No
    scope means no window. A record with no readable time is NOT counted as
    current, so a re-added target cannot inherit an earlier run's evidence."""
    if not started or started <= 0:
        return False   # BUG-P1: no scope = no window = nothing is current
    epoch = _ts_epoch(value)
    return epoch is not None and epoch >= started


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
    started = _run_started_at()
    findings = [f for f in data.get("findings", [])
                if isinstance(f, dict)
                and _in_current_run(f.get("seen_at"), started)]
    runs = [r for r in data.get("runs", [])
            if isinstance(r, dict) and _in_current_run(r.get("ts"), started)]

    def _tgt(v):
        return bool(target) and _same_target(str(v or ""), target)

    def _runs(stages=(), tools=()):
        return [r for r in runs
                if _tgt(r.get("target", ""))
                and (r.get("stage") in stages or r.get("tool") in tools)]

    def _finds(pred):
        return [f for f in findings if _tgt(f.get("target", "")) and pred(f)]

    if stage == "A":
        hit = _runs(stages=("A",)) or _finds(
            lambda f: str(f.get("stage", "")).upper() == "A")
        if hit:
            # H5 (2026-11-29 dry-run fix): a bare recon run record
            # with 0 findings is NOT coverage. Parse the recon's own
            # numbers out of its run summaries (imported / triage
            # total); a recon that completed with 0 triage findings
            # and 0 imported candidates, with no A finding and no
            # liveness probe record, evidences nothing. (A liveness
            # probe IS stage A work -- its run record counts. A
            # genuinely clean recon is marked complete-partial by
            # redamon_recon itself, not by this gate.)
            _a_finds = _finds(
                lambda f: str(f.get("stage", "")).upper() == "A")
            _imported = 0
            _triage = 0
            _liveness = False
            for _r in _runs(stages=("A",)):
                _summ = str(_r.get("summary", "") or "")
                _m1 = re.search(r"imported (\d+) new", _summ)
                _m2 = re.search(r"(\d+) triage findings total", _summ)
                if _m1:
                    _imported += int(_m1.group(1))
                if _m2:
                    _triage += int(_m2.group(1))
                if _summ.startswith("liveness probe:"):
                    _liveness = True
            if not _a_finds and _imported == 0 and _triage == 0 \
                    and not _liveness:
                return (False,
                        "Stage A recon completed with 0 triage findings "
                        "and 0 imported candidates for %s -- no coverage "
                        "evidence (a bare run record with 0 findings "
                        "does not prove the recon ran)" % target,
                        "Run Stage A (redamon_recon, approved=true) and "
                        "confirm it imports triage findings, or run the "
                        "Stage A liveness probe first.")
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
    """Append one run record. BUG-K2: the read-modify-write holds the cross-process
    findings lock, so two processes never lose each other's records."""
    with _findings_xlock():
        return _append_run_unlocked(stage, tool, target, command, status, summary, output_path)


def _append_run_unlocked(stage, tool, target, command, status, summary, output_path=""):
    data = load_findings()
    data.setdefault("runs", []).append({
        "ts": _now(), "stage": stage, "tool": tool, "target": target,
        "command": command, "status": status, "summary": summary,
        "output_path": output_path,
    })
    _must_save_findings(data)
    # Phase 3: mirror the run into the current session record (the
    # immutable process log). Best-effort -- the session record must
    # never break a tool call, and it never changes findings.json.
    try:
        _ctx.append_session_event_current(
            PIPELINE_DIR, "tool-run", summary, actor="mcp",
            stage=stage, tool=tool,
            details={"target": target, "command": command,
                     "status": status, "output_path": output_path})
    except Exception as exc:
        # H2: the session mirror failed -- the run record in
        # findings.json is still written above; log the gap.
        _server_log("session mirror failed for %s run (%s)"
                    % (tool, exc))


def append_manifest(entry: dict) -> None:
    """Append one JSON line to runs/manifest.jsonl (run manifest,
    2026-11-29 optimization). Never raises. Fields: ts, stage,
    tool, target, command, status, wall_time_s, requests_expected,
    requests_actual, peak_rps, http_429_5xx, retries,
    findings_count, note, templates_run (measured per run),
    serving_stage (the Verdict stage served), output_bytes,
    requests_actual_derived (labelled estimate, never an actual),
    urls_crawled / urls_tested (tool-reported). The manifest is a
    NEW file -- it does NOT change findings.json format."""
    try:
        MANIFEST_FILE.parent.mkdir(parents=True, exist_ok=True)
        row = {"ts": _now()}
        row.update(entry)
        with open(MANIFEST_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    except Exception as exc:
        # E2 (Phase 1): a failed manifest write is a DEGRADED run,
        # never a silent drop -- the manifest is the audit trail, and
        # the stage gate must not claim a clean completion while it
        # is degraded. The failure is logged with context and the
        # degraded flag is set (see _degraded_state / verdict_status).
        _note_degraded("manifest write failed: %s" % exc)


def _manifest(stage, tool, target, command, status, wall_time_s=None,
            expected=None, actual=None, findings_count=None, note="",
            templates_run=None, serving_stage=None, output_bytes=None,
            requests_actual_derived=None, urls_crawled=None,
            urls_tested=None, requests_completed=None,
            requests_planned=None, tool_measure=None,
            tool_measure_skipped=None):
    """Convenience wrapper for append_manifest (2026-11-29).
    A5 (2026-11-29 dry-run fix): requests_actual is MEASURED only --
    None means "not recorded", never 0-as-actual. templates_run is
    the per-run MEASURED count (nuclei's "Templates loaded" line);
    requests_actual_derived is an estimate, labelled as such (never
    presented as an actual); serving_stage is the Verdict stage the
    work served (a hexstrike_tool call's manifest stage used to be
    the literal "HEX" bucket, so its 912 s never landed on stage C
    in the dashboard -- A3)."""
    row = {"stage": stage, "tool": tool, "target": target,
           "command": command, "status": status,
           "wall_time_s": wall_time_s,
           "requests_expected": expected,
           "requests_actual": actual, "peak_rps": None,
           "http_429_5xx": None, "retries": None,
           "findings_count": findings_count, "note": note}
    if templates_run is not None:
        row["templates_run"] = templates_run
    if requests_planned is not None:
        row["requests_planned"] = requests_planned
        row["requests_completed"] = requests_completed
    if tool_measure:
        row["tool_measure"] = tool_measure
    if tool_measure_skipped:
        row["tool_measure_skipped"] = tool_measure_skipped
    if serving_stage:
        row["serving_stage"] = serving_stage
    if output_bytes is not None:
        row["output_bytes"] = output_bytes
    if requests_actual_derived is not None:
        row["requests_actual_derived"] = requests_actual_derived
    if urls_crawled is not None:
        row["urls_crawled"] = urls_crawled
    if urls_tested is not None:
        row["urls_tested"] = urls_tested
    append_manifest(row)



def _origin_join(target: str, path: str) -> str:
    """Full URL the probe actually requests: scheme://host[:port] + path.
    Paths are root-relative to the host (Deep Eye and the probe send them
    that way). Joining onto the whole target re-adds a target path prefix
    (target https://h/dvwa/ + path /dvwa/x became /dvwa/dvwa/x in the
    approval proposal and the logs), so the display must use the origin."""
    _sp = urllib.parse.urlsplit(target)
    _p = path if str(path).startswith("/") else "/" + str(path)
    return "%s://%s%s" % (_sp.scheme, _sp.netloc, _p)


def _liveness_probe_path(target: str) -> Path:
    """File where a liveness probe result is saved (runs/liveness-<slug>.json)."""
    host = (urllib.parse.urlsplit(_norm_url(target)).hostname or "target")
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", host)[:80]
    return PIPELINE_DIR / "runs" / ("liveness-" + slug + ".json")


def _save_liveness(target: str, result: dict) -> None:
    """Save a liveness probe result (never raises)."""
    try:
        p = _liveness_probe_path(target)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(result, indent=2), encoding="utf-8")
    except Exception as exc:
        # H2: a lost liveness result silently re-sizes later stages
        # to the default -- log it.
        _server_log("liveness save failed for %s (%s)" % (target, exc))


def _load_liveness(target: str):
    """Load the latest saved liveness probe result for a target, or None."""
    try:
        p = _liveness_probe_path(target)
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        # H2: a corrupt saved probe must not silently read as "no
        # probe ran" -- log it.
        _server_log("liveness load failed for %s (%s)" % (target, exc))
    return None


def _liveness_probe(target: str, endpoints, rate_rps: float = OPT_PROBE_RATE_RPS,
                    timeout: int = 10) -> dict:
    """Bulk liveness probe (2026-11-29 optimization; scope-smart
    2026-11-29). endpoints: list of {url, method} (a FULL URL, used
    exactly as given -- never re-prefixed with the target's path) or
    {path, method} (joined onto the target, for when the target IS
    the correct base for those paths). A full URL is never silently
    re-prefixed: the /login-prefix bug (endpoints joined onto a scope
    target with a path) is fixed for ANY scope. Liveness rule: 404 is
    DEAD (the path does not exist); a connection error / timeout / no
    response is dead; any other HTTP response counts as live
    (200/301/401/403/405/5xx -- a response means the endpoint exists,
    is protected, or is erroring). Uses each endpoint's recorded
    method. Attaches fresh stored basic-auth (in-memory only) per
    endpoint URL when available, like deterministic_probe. Returns
    {live, dead, live_count, dead_count, total, requests, duration_s,
    live_urls, live_hosts, status_breakdown} where status_breakdown
    counts endpoints per HTTP status code ("error" = connection
    error / timeout, no response). Caller must have passed the human
    gate."""
    import http.client as _http_client
    parts = urllib.parse.urlsplit(_norm_url(target))
    scheme, host = parts.scheme, parts.hostname or ""
    port = parts.port
    live, dead, errors, scope_refused = [], [], [], []
    breakdown = {}
    from concurrent.futures import ThreadPoolExecutor
    t0 = time.time()
    gap = 1.0 / max(1.0, float(rate_rps or OPT_PROBE_RATE_RPS))

    def _one(ep):
        # One endpoint, no shared state. Returns (kind, rec, status):
        # "scope" (refused, rec is the URL), "ok" (rec is the record, status is
        # the HTTP code) or "error" (connection error / timeout, no response).
        ep = ep or {}
        method = str(ep.get("method", "GET") or "GET").upper()
        full_url = ep.get("url")
        if full_url:
            # Full URL: probe it exactly as given -- never join it
            # onto the target (no silent re-prefixing).
            up = urllib.parse.urlsplit(_norm_url(str(full_url)))
            uscheme, uhost = up.scheme, up.hostname or ""
            _ep_ok, _ep_why = target_in_scope(str(full_url))
            if _ep_ok and (_target_parts(str(full_url)) or (None, ""))[1] != (uhost or "").lower():
                _ep_ok, _ep_why = False, "connect-host-mismatch"
            if not _ep_ok:
                return ("scope", str(full_url), None)
            uport = up.port
            upath = up.path or "/"
            if up.query:
                upath += "?" + up.query
            full_url = str(full_url)
            auth_url = full_url
        else:
            path = str(ep.get("path", "/") or "/")
            uscheme, uhost, uport = scheme, host, port
            upath = path
            full_url = _origin_join(target, path)
            auth_url = target
        # Phase 2: the central auth provider's headers (Basic and/or
        # a replay-session Cookie), in-memory only.
        hdrs, _lm = _creds.auth_headers_for(auth_url)
        try:
            conn_cls = (_http_client.HTTPSConnection if uscheme == "https"
                        else _http_client.HTTPConnection)
            _tls_kw = ({"context": ssl._create_unverified_context()}
                       if uscheme == "https" and not _probe_tls_verify(target) else {})
            conn = conn_cls(uhost, uport or (443 if uscheme == "https" else 80),
                            timeout=timeout, **_tls_kw)
            conn.request(method, upath, body=None, headers=hdrs)
            resp = conn.getresponse()
            resp.read(65536)
            conn.close()
            st = resp.status
            return ("ok", {"url": full_url, "path": upath.split("?")[0],
                           "method": method, "status": st}, st)
        except Exception:
            return ("error", {"url": full_url, "path": upath.split("?")[0],
                              "method": method, "status": None}, None)

    # 2026-11-30 (lightweight plan 3a): requests run in a small pool, but each
    # one may only start in its own slot (t0 + i * gap). Total rate stays at the
    # cap; concurrency only covers response latency, which the old loop
    # (sleep, then send, one at a time) never overlapped.
    def _timed(pair):
        k, ep = pair
        delay = (t0 + k * gap) - time.time()
        if delay > 0:
            time.sleep(delay)
        return _one(ep)

    eps = list(endpoints or [])
    outcomes = []
    if eps:
        with ThreadPoolExecutor(max_workers=max(1, min(OPT_PROBE_WORKERS, len(eps)))) as ex:
            outcomes = list(ex.map(_timed, enumerate(eps)))
    for kind, rec, st in outcomes:
        if kind == "scope":
            breakdown["out-of-scope"] = breakdown.get("out-of-scope", 0) + 1
            scope_refused.append(rec)
        elif kind == "ok":
            breakdown[str(st)] = breakdown.get(str(st), 0) + 1
            (dead if st == 404 else live).append(rec)
        else:
            breakdown["error"] = breakdown.get("error", 0) + 1
            errors.append(rec)
    dur = time.time() - t0
    live_urls = [e["url"] for e in live]
    live_hosts = sorted({urllib.parse.urlsplit(u).hostname
                         for u in live_urls
                         if urllib.parse.urlsplit(u).hostname})
    result = {"target": target, "ts": _now(),
              "live": live, "dead": dead,
              "live_count": len(live), "dead_count": len(dead),
              "total": len(endpoints or []),
              "requests": len(endpoints or []), "duration_s": round(dur, 1),
              "rate_rps": rate_rps,
              "live_urls": live_urls,
              "live_hosts": live_hosts,
              "status_breakdown": breakdown,
              "error_count": len(errors), "errors": errors,
              "scope_refused": scope_refused}
    return result


def _stage_timeout_seconds(live_urls=None, rate_rps: float = OPT_SCAN_RATE_RPS) -> int:
    """Duration model (2026-11-29): timeout = live_urls x 15,000 / rate
    + 10 min margin. live_urls defaults to the saved liveness probe
    result; when no probe result exists, falls back to the 25-min
    default (and the caller should run the probe first). Capped at 2 h."""
    n = live_urls
    if n is None:
        n = None
    try:
        n = int(n) if n is not None else 0
    except Exception:
        n = 0
    if n <= 0:
        return REDAMON_RECON_TIMEOUT_SECONDS
    secs = int((n * OPT_PER_URL_REQUESTS / max(1.0, float(rate_rps or OPT_SCAN_RATE_RPS)))
               + OPT_DURATION_MARGIN_SECONDS)
    return max(REDAMON_RECON_TIMEOUT_SECONDS, min(secs, 7200))


def _estimate_requests(tool: str, extra_args: str = "", target: str = "",
                       live_hosts=None, live_urls=None):
    """Estimate the HTTP requests a hexstrike_tool call will send.
    Returns an int, or None when it cannot be estimated. Nuclei: distinct
    live hosts x 15,000 (the optimization runs the full set ONCE per live
    host, NOT per URL -- so the estimate uses hosts, not URLs). ffuf:
    wordlist entries x (1 + extensions). Anything else: None."""
    args = extra_args or ""
    if tool == "nuclei":
        n = None
        if live_hosts is not None:
            try:
                n = len(live_hosts)
            except Exception:
                n = None
        if n is None and live_urls is not None:
            try:
                hosts = set()
                for u in live_urls:
                    h = urllib.parse.urlsplit(u).hostname
                    if h:
                        hosts.add(h)
                n = len(hosts) if hosts else None
            except Exception:
                n = None
        if n is None or n <= 0:
            n = 1
        return int(n) * OPT_PER_URL_REQUESTS
    if tool == "ffuf":
        m = re.search(r"-w\s+(\S+)", args)
        total = None
        if m:
            wl = m.group(1)
            base = wl.rsplit("/", 1)[-1]
            total = _WORDLIST_COUNTS.get(base)
            if total is None:
                try:
                    with open(wl, encoding="utf-8", errors="replace") as fh:
                        total = sum(1 for _ in fh)
                except Exception:
                    total = None
        if total is None:
            return None
        if "-recursion" in args or "-recursion-depth" in args:
            return None  # recursion makes the count unbounded -- do not guess
        ext = re.search(r"-e\s+(\S+)", args)
        mult = 1
        if ext:
            mult = 1 + len([e for e in ext.group(1).split(",") if e.strip()])
        return int(total) * mult
    return None


def _check_request_budget(stage: str, tool: str, expected_requests, target: str, cap=None):
    """Hard cap (2026-11-29, Phase 1 R5): the per-stage request budget.
    The cap is the stage's STORED budget (default 60,000 -- the human
    raises it at the gate with budget_requests) minus what the stage
    has already used. Returns None when under budget (or when the count
    cannot be estimated). When over budget, returns a needs-decision
    dict -- the caller must return it INSTEAD of executing. The cap
    NEVER silently drops URLs or templates; it stops and asks the user
    to decide (raise the cap, reduce scope, or accept a partial run).
    `stage` may be "HEX" (hexstrike_tool before its stage is resolved)
    -- then the default cap applies and no used amount is counted."""
    try:
        n = (OPT_UNKNOWN_REQUEST_ESTIMATE if expected_requests is None
             else int(expected_requests))
    except Exception:
        n = OPT_UNKNOWN_REQUEST_ESTIMATE   # BUG-B1: capped, never uncapped
    if cap is None:
        cap = (_stage_budget(stage) if stage in STAGES
               else OPT_STAGE_REQUEST_CAP)
    used = _stage_budget_used(stage) if stage in STAGES else 0
    if used + n <= cap:
        return None
    return {"status": "cap_exceeded_needs_decision", "stage": stage,
            "tool": tool, "target": target,
            "expected_requests": n, "cap": cap,
            "stage_used_requests": used,
            "reason": ("This run would send ~%d HTTP requests, taking "
                       "stage %s to ~%d -- over its %d-request budget "
                       "(%d already used). The cap stops the run and "
                       "asks you -- it never silently drops URLs or "
                       "templates. Decide: raise the cap for this run "
                       "(approve a re-run with budget_requests above "
                       "%d), reduce the scope (fewer live hosts/URLs), "
                       "or accept a partial run. Reply with your "
                       "decision; nothing has been executed."
                       % (n, stage, used + n, cap, used, used)),
            "decision_needed": "raise cap / reduce scope / accept partial"}


def _optimize_tool_args(tool: str, extra_args: str = "") -> str:
    """Inject the optimized defaults for a HexStrike CLI tool (2026-11-29).
    Only adds a flag when it is not already present -- an explicit flag
    from the console always wins. Nuclei: -rl 20, -duc, -exclude-tags
    dos, -timeout 10, -retries 1, -mhe 30. NEVER -as (tech-aware
    selection is a coverage cut -- off by default by user decision).
    NEVER -severity (no tag-set reduction). ffuf: -rate 20. katana:
    -rl 20. httpx: -rate-limit 20.
    NEVER -as policy clarification (Phase 2, 2026-11-29): "never
    skip" is kept -- the full template set runs on every live
    URL/host (no -as, no tag reduction, no -severity by default).
    Tech-aware ROUTING is explicitly allowed -- the console may
    choose the right tool/payload for a detected stack (e.g. wpscan
    only where WordPress is detected, sqlmap only on candidate
    parameters, dalfox only where input is reflected) WHILE STILL
    running the full set. Routing is not skipping. This function
    never adds -as or -severity; an explicit -as/-severity from the
    console is NOT stripped here (the human gate is the control --
    the proposal names the flags), but the default is never to add
    them. See _creds.NEVER_AS_POLICY."""
    args = extra_args or ""

    def _has(flag):
        return re.search(r"(?:^|\s)" + re.escape(flag) + r"(?:\s|=|$)", args) is not None

    if tool == "nuclei":
        add = []
        if not _has("-rl"):
            add.append("-rl %d" % OPT_SCAN_RATE_RPS)
        if not _has("-duc"):
            add.append("-duc")
        if not _has("-exclude-tags"):
            add.append("-exclude-tags dos")
        if not _has("-timeout"):
            add.append("-timeout 10")
        if not _has("-retries"):
            add.append("-retries 1")
        if not _has("-mhe"):
            add.append("-mhe 30")
        if add:
            args = (args + " " + " ".join(add)).strip()
    elif tool == "ffuf":
        if not _has("-rate"):
            args = (args + " -rate %d" % OPT_SCAN_RATE_RPS).strip()
    elif tool == "katana":
        if not _has("-rl"):
            args = (args + " -rl %d" % OPT_SCAN_RATE_RPS).strip()
    elif tool == "httpx":
        if not _has("-rate-limit"):
            args = (args + " -rate-limit %d" % OPT_SCAN_RATE_RPS).strip()
    return args


def _optimized_recon_plan(target: str, live_urls=None):
    """Ordered optimized Stage A recon sequence (2026-11-29). Each entry
    is {tool, args, why}. The sequence is: liveness probe first (counts
    live URLs -- dead URLs are skipped, they are not a coverage cut),
    then RustScan (ports in seconds) + nmap -sV on open ports only,
    then Amass passive + dnsx (5k list, public resolver -- NO Amass
    active in the timed path), then katana standard crawl (depth 3, cap
    ~500 URLs; headless only for a JS SPA, Tier 2), then ffuf tiered
    (common.txt pass 1, raft-medium pass 2, 220k only on evidence,
    Tier 2; no extensions in pass 1, no blind recursion). The plan is
    informational -- the console runs each step via hexstrike_tool (which
    injects the optimized flags) after human approval."""
    n = 0
    try:
        n = len(live_urls or [])
    except Exception:
        n = 0
    return [
        {"step": "probe", "tool": "deterministic_probe",
         "args": "bulk liveness probe of the endpoint list at %d rps "
                 "(404 = dead; 200/301/401/403/405/5xx = live)" % OPT_PROBE_RATE_RPS,
         "why": "Counts live URLs first -- dead URLs are skipped (not a coverage cut). Sizes every later stage."},
        {"step": "ports", "tool": "rustscan",
         "args": "-a <host> -r 1-65535 -b 1000 -t 1500 -- -sV -Pn",
         "why": "All 65,535 ports in 3-8 s; nmap -sV only on open ports (never full-port nmap with -sV)."},
        {"step": "subdomains", "tool": "dnsx",
         "args": "-d <domain> -w subdomains-top1million-5000.txt -r <public-resolvers> -t 100 -rl 200",
         "why": "Amass passive only + dnsx 5k list to a PUBLIC resolver. Amass active is out of the timed path (it is an overnight tool)."},
        {"step": "crawl", "tool": "katana",
         "args": "-u <url> -depth 3 -js-crawl -known-files -rl %d -field url (cap ~500 URLs)" % OPT_SCAN_RATE_RPS,
         "why": "Standard crawl (fast). Headless only if the app is a JS SPA and standard crawl found little (Tier 2)."},
        {"step": "dirs-1", "tool": "ffuf",
         "args": "-u <url>/FUZZ -w common.txt -t 40 -rate %d -ac" % OPT_SCAN_RATE_RPS,
         "why": "Tiered wordlist pass 1 (4,600 entries, ~1 min). No extensions, no recursion."},
        {"step": "dirs-2", "tool": "ffuf",
         "args": "-u <url>/FUZZ -w raft-medium-directories.txt -t 40 -rate %d -ac" % OPT_SCAN_RATE_RPS,
         "why": "Tiered wordlist pass 2 (30,000 entries, ~5 min). 220k list only on evidence (Tier 2). Recursion depth <=1, only on hits, small list only."},
    ]


def append_findings(entries):
    """entries: list of finding dicts. PoC status must be set by caller."""
    data = load_findings()
    data.setdefault("findings", []).extend(entries)
    _must_save_findings(data)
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
        _must_save_findings(data)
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
    target '10.49.186.111' failed in ~2s, deep_eye.py:173 rejects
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
    _must_save_findings(data)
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
    except Exception as _h2_exc:
        _note_degraded("redamon run status unreadable: %s" % _h2_exc)
        pass
    matched, appended = mark_strix_validated(reports, run_dir.name, target)
    return {"validated": matched + appended, "matched": len(matched),
            "appended": len(appended),
            "reason": f"Strix run status={status or 'unknown'}; "
                      f"{len(reports)} proven finding(s) in vulnerabilities.json."}


def acquire_lock(stage, tool):
    """One tool stack at a time (BUG-K1). The lock is created with an exclusive
    create (O_EXCL) while a guard flock is held, so two processes can never both see
    'free' and both write. A stale lock (its pid is gone) is removed under the same
    guard. An unreadable lock fails closed (P5)."""
    import fcntl as _fcntl
    guard_path = LOCK_FILE.with_name(LOCK_FILE.name + ".guard")
    payload = json.dumps({"stage": stage, "tool": tool, "pid": os.getpid(),
                          "ts": _now()}).encode("utf-8")
    with open(guard_path, "a+") as guard:
        _fcntl.flock(guard, _fcntl.LOCK_EX)
        try:
            for _attempt in range(2):
                try:
                    fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    try:
                        info = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
                    except FileNotFoundError:
                        continue
                    except Exception as exc:
                        _note_degraded("run lock unreadable (%s)" % exc)
                        return False, ("run lock %s is unreadable (%s) -- refusing to start "
                                       "a stage that could overlap a running one. Check "
                                       "that no stage is running, then remove the lock "
                                       "file by hand." % (LOCK_FILE.name, exc))
                    pid = info.get("pid") if isinstance(info, dict) else None
                    if pid and Path(f"/proc/{pid}").exists():
                        return False, (f"another stage is running: {info.get('stage')} "
                                       f"({info.get('tool')}, pid {pid}). "
                                       "One tool stack at a time -- wait for it, "
                                       "then retry.")
                    try:
                        LOCK_FILE.unlink()
                    except FileNotFoundError:
                        pass
                    continue
                with os.fdopen(fd, "wb") as fh:
                    fh.write(payload)
                return True, ""
            return False, "run lock is contended -- retry"
        finally:
            _fcntl.flock(guard, _fcntl.LOCK_UN)


def release_lock():
    try:
        LOCK_FILE.unlink()
    except FileNotFoundError:
        pass


# ---------------------------------------------------------------- WS-SERVER
# R10 / E4 / R7 / R6: every shell command runs in its own process group, so a
# timeout or a human Stop kills the whole tree (nuclei, sqlmap, ...), not only
# /bin/sh. Output streams to runs/live/<stage>-<label>-<ms>.log while the command
# runs (the live tail E4 reads). Stdin is closed so an interactive prompt (nikto's
# update question) cannot hang a run. A timeout is a structured status, never a
# silent empty result. A command whose output is still growing gets ONE extension
# (the slow-attempt rule) before it is killed.
LIVE_DIR = PIPELINE_DIR / "runs" / "live"
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_PROCS = {}   # stage -> [{"pgid", "label", "log", "started", "stopped"}]


def _log_size(path):
    try:
        return path.stat().st_size if path is not None else -1
    except Exception:
        return -1


def _kill_group(pgid, proc=None, grace=5.0):
    """SIGTERM the whole process group; SIGKILL after `grace` s if a member survives.
    `proc` (the group leader) is reaped while we wait, so a finished leader does not
    hold the group open. Returns True when a signal was delivered."""
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return False
    except Exception as exc:
        _note_degraded("could not signal process group %s (%s)" % (pgid, exc))
        return False
    deadline = time.time() + grace
    while time.time() < deadline:
        if proc is not None:
            proc.poll()          # reaps the leader once it has exited
        try:
            os.killpg(pgid, 0)   # any member left in the group?
        except Exception:
            return True
        time.sleep(0.1)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except Exception:
        pass
    return True


def stop_active_process(stage):
    """Human Stop (R7/E4): kill every command tree running for the stage.
    Returns the labels of the killed commands (empty when nothing ran)."""
    with _ACTIVE_LOCK:
        infos = list(_ACTIVE_PROCS.get(stage, []))
        for info in infos:
            info["stopped"] = True
    killed = []
    for info in infos:
        _kill_group(info["pgid"], info.get("proc"))
        killed.append(info.get("label") or "command")
    return killed


def _live_log_for(stage):
    """Newest live log for a stage (runs/live/<stage>-*.log), or None."""
    try:
        logs = sorted(LIVE_DIR.glob("%s-*.log" % stage),
                      key=lambda p: p.stat().st_mtime)
        return logs[-1] if logs else None
    except Exception:
        return None


def run_cmd(cmd, timeout, cwd=None, env_extra=None, stage="", label=""):
    """Run a shell command in its own process group. Returns the original keys
    (exit_code, output, ok) plus R10 structure: status ("ok" | "failed" |
    "timed_out" | "stopped"), timed_out, timeout_s, slow_attempt_extended and
    live_log."""
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    log_path = None
    try:
        LIVE_DIR.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^A-Za-z0-9]+", "-", label or "cmd").strip("-")[:40] or "cmd"
        log_path = LIVE_DIR / ("%s-%s-%d.log" % (stage or "x", slug, int(time.time() * 1000)))
        log_path.touch()
    except Exception as exc:
        _note_degraded("live log unavailable (%s)" % exc)
        log_path = None
    proc = subprocess.Popen(
        cmd, shell=True, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        errors="replace", start_new_session=True)
    out_lines = collections.deque(maxlen=2000)
    err_lines = collections.deque(maxlen=500)

    def _pump(stream, sink, is_out):
        try:
            for line in iter(stream.readline, ""):
                sink.append(line)
                if is_out and log_path is not None:
                    try:
                        with open(log_path, "a", encoding="utf-8") as fh:
                            fh.write(line)
                    except Exception as exc:
                        _note_degraded("live log write failed (%s)" % exc)
        except Exception as exc:
            _note_degraded("command output read failed (%s)" % exc)
        finally:
            try:
                stream.close()
            except Exception:
                pass

    info = {"pgid": proc.pid, "proc": proc, "label": label or str(cmd)[:60],
            "log": str(log_path or ""), "started": time.time(), "stopped": False}
    if stage:
        with _ACTIVE_LOCK:
            _ACTIVE_PROCS.setdefault(stage, []).append(info)
    threads = [threading.Thread(target=_pump, args=(proc.stdout, out_lines, True), daemon=True),
               threading.Thread(target=_pump, args=(proc.stderr, err_lines, False), daemon=True)]
    for t in threads:
        t.start()
    timed_out = False
    extended = False
    rc = None
    deadline = time.time() + float(timeout)
    last_size = _log_size(log_path)
    last_growth = None   # set only when output has actually grown (slow-attempt rule)
    try:
        while True:
            try:
                rc = proc.wait(timeout=1)
                break
            except subprocess.TimeoutExpired:
                pass
            size = _log_size(log_path)
            if size != last_size:
                last_size, last_growth = size, time.time()
            if info["stopped"]:
                _kill_group(info["pgid"], proc)
                try:
                    rc = proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    rc = -1
                break
            if time.time() >= deadline:
                if (not extended and last_growth is not None
                        and time.time() - last_growth <= OPT_SLOW_ATTEMPT_WINDOW_S):
                    extended = True
                    deadline += max(30.0, float(timeout) / 2.0)
                    continue
                timed_out = True
                _kill_group(info["pgid"], proc)
                try:
                    rc = proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    rc = -1
                break
    finally:
        for t in threads:
            t.join(5)
        if stage:
            with _ACTIVE_LOCK:
                lst = _ACTIVE_PROCS.get(stage, [])
                if info in lst:
                    lst.remove(info)
                if not lst:
                    _ACTIVE_PROCS.pop(stage, None)
    stdout_tail = "".join(out_lines)
    stderr_tail = "".join(err_lines)
    if timed_out:
        out = "TIMEOUT after %ds. Partial output:\n%s" % (timeout, stdout_tail[-2000:])
        code, status = -1, "timed_out"
    else:
        out = stdout_tail[-4000:] + (("\n[stderr tail]\n" + stderr_tail[-2000:]) if stderr_tail else "")
        code = rc if rc is not None else -1
        status = "stopped" if info["stopped"] else ("ok" if code == 0 else "failed")
    return {"exit_code": code, "output": out, "ok": status == "ok",
            "status": status, "timed_out": timed_out, "timeout_s": timeout,
            "slow_attempt_extended": extended,
            "live_log": str(log_path) if log_path else None}


def _set_waiting(stage, for_, tool, command, note=""):
    """Annotate a stage as waiting for the human (R8/#17). The owner is the human.
    The first `since` is kept for as long as the wait lasts."""
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    prev = entry.get("waiting") if isinstance(entry.get("waiting"), dict) else {}
    now = _now()
    entry["waiting"] = {"owner": "human", "for": for_, "tool": tool,
                        "command": str(command or "")[:300],
                        "note": str(note or "")[:300],
                        "since": prev.get("since") or now,
                        "proposals": int(prev.get("proposals") or 0) + 1}
    if entry.get("run_status") in ("not-established", "waiting-for-input"):
        entry["run_status"] = "waiting-for-input"
    entry["updatedAt"] = now
    data["stages"][stage] = entry
    save_stage_state(data)
    return entry


def proposal(stage, tool, target, command, note):
    """approved=False path: return the proposal, log it, run nothing.
    WS-SERVER (R8): a proposal for a stage is that stage waiting for the human."""
    log_approval(stage, tool, target, command, "PROPOSED", note)
    if stage in STAGES:
        try:
            _set_waiting(stage, "approval", tool, command, note=note)
        except Exception as exc:
            _note_degraded("waiting-state write failed for stage %s (%s)" % (stage, exc))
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
    except Exception as _h2_exc:
        _note_degraded("redamon admin env unreadable: %s" % _h2_exc)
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
    # 2026-11-30: discovery profile for subsystems A-E (CRAWLER_PIPELINE_TOOLS.md).
    # vhostSniEnabled is deliberately absent (see discovery_spec).
    body.update(_ds.REDAMON_DISCOVERY_FLAGS)
    # The flags alone do not run JS recon: its module must be in scanModules.
    body["scanModules"] = list(_ds.REDAMON_SCAN_MODULES)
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


def _redamon_attach_replay(opener, project_id, target):
    """Attach the verified replay session (cookie) to the project's auth
    profile, so the recon crawl runs authenticated. The cookie value is
    never logged or returned. Returns {"attached": bool, "reason": str}.
    Without a valid replay session the crawl stays anonymous and the
    result says so."""
    valid, reason = _creds.replay_session_valid(target)
    if not valid:
        return {"attached": False, "reason": "replay-%s" % reason}
    sess = _creds.load_replay_session(target) or {}
    cookie = sess.get("cookie")
    if not cookie:
        return {"attached": False, "reason": "replay-no-cookie"}
    status, _data = _redamon_http(
        opener, "PUT", "/api/projects/" + project_id + "/auth-profile",
        {"authType": "cookie", "authValue": cookie,
         "scopeHosts": [_host_of(target)], "reconEnabled": True})
    if status not in (200, 201):
        return {"attached": False, "reason": "auth-profile-http-%s" % status}
    return {"attached": True, "reason": "ok"}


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


def _parse_docker_netio(text):
    """Parse `docker stats` NetIO ('1.5GB / 2.3GB', '12.3kB / 45.6kB',
    '0B / 0B') to (tx_bytes, rx_bytes). Returns None when unparseable.
    Docker's units are decimal (kB=1000, MB=1e6, GB=1e9) in this output."""
    try:
        parts = str(text or "").split("/")
        if len(parts) != 2:
            return None

        def _one(s):
            s = s.strip().upper()
            for unit, mult in (("GB", 10 ** 9), ("MB", 10 ** 6),
                               ("KB", 10 ** 3), ("B", 1)):
                if s.endswith(unit):
                    return float(s[:-len(unit)]) * mult
            return None
        tx, rx = _one(parts[0]), _one(parts[1])
        if tx is None or rx is None:
            return None
        return (int(tx), int(rx))
    except Exception:
        return None


def _neo4j_password():
    """Read NEO4J_PASSWORD from the RedAmon .env (box-only file).
    The value is never logged. Returns "" when unreadable -- the
    endpoint-count signal then degrades to 'unknown' instead of
    failing the stall check."""
    try:
        for line in (REDAMON_DIR / ".env").read_text(
                encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.startswith("NEO4J_PASSWORD="):
                return line.split("=", 1)[1].strip().strip("\"'")
    except Exception as _h2_exc:
        _note_degraded("redamon env unreadable: %s" % _h2_exc)
        pass
    return ""


def _recon_output_signals(project_id, container_id, target):
    """Best-effort REAL-output signals for a running recon (E1). Each
    signal is a value or "unknown": a signal that cannot be read is
    EXCLUDED from progress -- it is never treated as 'no progress'
    and never as progress. Signals:
      container_alive -- a container for this project still runs
      container_net   -- (tx, rx) bytes summed over the project's
                         running containers (grows while the scanner
                         sends/receives traffic)
      log_tail        -- sha256 of the recon container's last log
                         lines (changes while the scanner emits output;
                         nuclei's stats lines land in the recon log --
                         that is how the orchestrator detects the
                         'Vulnerability Scanning' phase)
      endpoints       -- neo4j Endpoint count for the target host
                         (grows while discovery finds endpoints)
      findings        -- findings.json count for the target (grows
                         only at import; a weak mid-run signal, kept
                         because it is free)
    Never raises. The orchestrator's status response carries NO
    request count (ReconState has only status/phase/numbers/timestamps)
    -- that is why these signals are read from Docker and neo4j
    instead of from the status endpoint."""
    sig = {"container_alive": "unknown", "container_net": "unknown",
           "log_tail": "unknown", "endpoints": "unknown",
           "findings": "unknown"}
    # Findings count (local, always readable) -- only when a target
    # is given; with no target there is nothing to count against.
    if target:
        try:
            data = load_findings()
            sig["findings"] = sum(
                1 for f in data.get("findings", [])
                if _same_target(str(f.get("target", "")), target))
        except Exception:
            sig["findings"] = "unknown"
    # Running containers for this project (recon + siblings).
    names = []
    try:
        out = run_cmd("docker ps --format '{{.ID}} {{.Names}}'",
                      timeout=15).get("output", "")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                names.append((parts[0], parts[1]))
    except Exception:
        names = []
    if names:
        mine = [n for (cid, n) in names
                if project_id and project_id in n]
        if container_id:
            mine = mine or [n for (cid, n) in names
                            if cid.startswith(container_id[:12])]
        sig["container_alive"] = bool(mine)
        if mine:
            try:
                out = run_cmd(
                    "docker stats --no-stream --format "
                    "'{{.Name}} {{.NetIO}}' " + " ".join(mine),
                    timeout=30).get("output", "")
                tx = rx = 0
                seen = False
                for line in out.splitlines():
                    parts = line.split(None, 1)
                    if len(parts) != 2:
                        continue
                    parsed = _parse_docker_netio(parts[1])
                    if parsed is not None:
                        tx += parsed[0]
                        rx += parsed[1]
                        seen = True
                if seen:
                    sig["container_net"] = [tx, rx]
            except Exception as _h2_exc:
                _note_degraded("redamon docker probe failed: %s" % _h2_exc)
                pass
            # Recon container log tail (the first matching name is the
            # recon container itself: redamon-recon-<project_id>).
            recon_name = next(
                (n for n in mine if n.startswith("redamon-recon-")),
                mine[0])
            try:
                out = run_cmd("docker logs --tail 3 %s" % recon_name,
                              timeout=15).get("output", "")
                sig["log_tail"] = hashlib.sha256(
                    out.encode("utf-8", errors="replace")).hexdigest()[:16]
            except Exception as _h2_exc:
                _note_degraded("redamon container log probe failed: %s" % _h2_exc)
                pass
    # neo4j Endpoint count for the target host (read-only). Skipped
    # when no target (or no host) was given -- nothing to count.
    try:
        pw = _neo4j_password()
        parts = urllib.parse.urlsplit(_norm_url(target)) if target else None
        baseurl = ""
        if parts is not None and parts.hostname:
            baseurl = "%s://%s" % (parts.scheme, parts.hostname)
            if parts.port and parts.port not in (80, 443):
                baseurl += ":%d" % parts.port
        if pw and baseurl:
            q = ('MATCH (e:Endpoint) WHERE e.baseurl = %s '
                 'RETURN count(e) AS n' % json.dumps(baseurl))
            out = run_cmd(
                "docker exec redamon-neo4j cypher-shell -u neo4j -p %s "
                "--format plain %s" % (shlex.quote(pw), shlex.quote(q)),
                timeout=30).get("output", "")
            nums = [int(tok) for tok in re.findall(r"(?m)^\s*(\d+)\s*$", out)]
            if nums:
                sig["endpoints"] = nums[-1]
    except Exception:
        sig["endpoints"] = "unknown"
    return sig


def _recon_output_fingerprint(signals):
    """Fingerprint of the READABLE signals (E1). None when NO signal
    could be read -- the caller then falls back to the phase-only
    fingerprint, so a total signal failure degrades to the old
    behaviour instead of crashing or faking a stall."""
    if not isinstance(signals, dict):
        return None
    readable = {k: v for k, v in signals.items() if v != "unknown"}
    if not readable:
        return None
    return json.dumps(readable, sort_keys=True, default=str)


def _observe_recon_progress(stage, signals):
    """Feed a recon progress snapshot into the stage record (R2/R3).
    If the output fingerprint changed since the last observation, the
    stage's progress clock (lastProgressAt) is stamped -- ANY real
    output change counts as progress, not just a new endpoint (during
    the nuclei phase the endpoint count is flat while the log and
    network I/O move; stamping only on endpoint growth would falsely
    trip the no-progress timer). The endpoint counter is recorded
    alongside when it increased. If the fingerprint did not change,
    run the no-progress check (flips running -> stalled past the
    stage's limit). Returns (changed, stalled)."""
    fp = _recon_output_fingerprint(signals)
    if fp is None:
        return False, False
    data = load_stage_state()
    entry = _normalize_stage_entry(stage, data["stages"][stage])
    last_fp = entry.get("last_fingerprint")
    if fp != last_fp:
        entry["last_fingerprint"] = fp
        entry["lastProgressAt"] = _now()
        entry["updatedAt"] = _now()
        if entry.get("run_status") == "not-established":
            entry["run_status"] = "running"
            if entry.get("startedAt") is None:
                entry["startedAt"] = _now()
        data["stages"][stage] = entry
        save_stage_state(data)
        eps = signals.get("endpoints")
        if isinstance(eps, int):
            record_progress(stage, {"endpoints_found": eps})
        return True, False
    return False, check_no_progress(stage)


RECON_START_GRACE_S = 240   # 2026-11-30: a recon container may take this long to appear
RECON_GONE_MISSES = 3       # consecutive misses after a live sighting = the run died


def _container_watch(alive, seen_alive, misses, elapsed):
    """2026-11-30 (fix for the false container_gone of the 12:42 run): the watch
    decides on the recon container from the poll signal `container_alive`.
    Pure function, so it can be tested. Returns (seen_alive, misses, verdict):
      verdict None           -- keep polling (alive, unknown, or not yet started)
      verdict "gone"         -- seen alive, then missing RECON_GONE_MISSES polls in a row
      verdict "not_started"  -- never seen alive and past RECON_START_GRACE_S
    Before the first live sighting a missing container is not a death: the first
    polls run while docker does not list the new container yet."""
    if alive is True:
        return True, 0, None
    if alive is False:
        if seen_alive:
            misses += 1
            return True, misses, ("gone" if misses >= RECON_GONE_MISSES else None)
        if elapsed > RECON_START_GRACE_S:
            return False, misses, "not_started"
    return seen_alive, misses, None


def _redamon_run_recon(target, poll_seconds=None):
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
    # Authenticated crawl: attach the verified replay session before queueing.
    _auth_b = _redamon_attach_replay(opener, project_id, target)
    # R5 (Phase 1): work budget BEFORE queueing. RedAmon's full_recon
    # runs its template set per live URL (that is how the 12-hour run
    # reached ~5.8M requests), so the estimate is live URLs x 15,000.
    # Over the per-stage budget (60,000) or the per-run budget the run
    # is refused with a needs-decision dict -- never silently started.
    # The human raises the cap at the gate (budget_requests on a
    # re-run), reduces the scope, or uses the optimized per-host path
    # (hexstrike_tool nuclei, once per live host) instead.
    _liv_b = _load_liveness(target)
    _n_b = (_liv_b or {}).get("live_count") if isinstance(_liv_b, dict) else None
    _exp_b = (int(_n_b) * OPT_PER_URL_REQUESTS
              if isinstance(_n_b, int) and _n_b > 0 else None)
    if _exp_b is not None:
        _over_b = _check_request_budget("A", "redamon_recon", _exp_b, target)
        if _over_b is not None:
            _over_b["project_id"] = project_id
            return _over_b
        _over_rb = _check_run_budget("A", _exp_b)
        if _over_rb is not None:
            _over_rb["project_id"] = project_id
            _over_rb["target"] = target
            return _over_rb
    job_id, status, err = _redamon_queue_recon(opener, project_id)
    if not job_id:
        return {"ok": False, "step": "queue_recon", "status": status,
                "project_id": project_id, "reason": err}
    # R1/R2: the stage is running from here; the estimate is recorded
    # as the planned work (counter name says "estimated" -- it is the
    # budget accounting, and over-estimating is the safe direction
    # for a cap).
    set_stage_run_status("A", "running")
    if _exp_b is not None:
        _record_work("A", "requests_estimated", _exp_b)
    if poll_seconds is None:
        # Duration model (2026-11-29): size the poll window to the
        # work (live URLs x 15,000 / rate + 10 min margin); falls
        # back to the 25-min default when no liveness probe result
        # exists (run the probe first to size the run).
        poll_seconds = _stage_timeout_seconds(_n_b)
    deadline = time.time() + poll_seconds
    last = {}
    # Stall-stop (E1, Phase 1): the recon is stalled only when NO real
    # output changes -- not when the phase name sits still. The
    # fingerprint combines the orchestrator phase (status / phase /
    # phase number / group) with the real-output signals (container
    # network I/O, container log tail, neo4j endpoint count, findings
    # count). A long healthy nuclei phase whose tools are still
    # emitting requests is `running`, not stalled -- the false
    # "failed" on the 12-hour run came from watching the phase alone.
    last_fp = None
    last_change_ts = time.time()
    last_signals = {}
    seen_alive, gone_misses, loop_t0 = False, 0, time.time()
    while time.time() < deadline:
        status, last = _redamon_recon_state(opener, project_id)
        state = str((last or {}).get("status", "")).lower()
        phase_fp = (state, str((last or {}).get("current_phase", "")),
                    str((last or {}).get("phase_number", "")),
                    str((last or {}).get("current_group", "")),
                    str((last or {}).get("group_number", "")))
        signals = _recon_output_signals(
            project_id, str((last or {}).get("container_id") or ""), target)
        out_fp = _recon_output_fingerprint(signals)
        fp = (phase_fp, out_fp)
        if fp != last_fp:
            last_fp = fp
            last_change_ts = time.time()
            last_signals = signals
            # R2: keep the stage's progress clock fresh from real output.
            _observe_recon_progress("A", signals)
        if state in ("completed", "error"):
            break
        if status != 200:
            break
        # E1: the recon container dying while the orchestrator still
        # says "running" is a real failure, not a stall. 2026-11-30: judged
        # by _container_watch (seen alive, then missing for several polls).
        seen_alive, gone_misses, watch = _container_watch(
            signals.get("container_alive"), seen_alive, gone_misses,
            time.time() - loop_t0)
        if watch == "not_started":
            set_stage_run_status(
                "A", "failed",
                reason="recon container for project %s never appeared (orchestrator "
                       "reports %s)" % (project_id, state or "unknown"))
            return {"ok": False, "step": "container_not_started",
                    "project_id": project_id, "job_id": job_id,
                    "recon_status": state or "unknown",
                    "reason": ("No recon container for project %s appeared within %d s "
                               "of the start. Check the orchestrator logs, then re-run "
                               "redamon_recon." % (project_id, RECON_START_GRACE_S))}
        if watch == "gone":
            set_stage_run_status(
                "A", "failed",
                reason="recon container for project %s is gone while the "
                       "orchestrator still reports %s"
                       % (project_id, state or "running"))
            return {"ok": False, "step": "container_gone",
                    "project_id": project_id, "job_id": job_id,
                    "recon_status": state or "unknown",
                    "phase": (last or {}).get("current_phase"),
                    "progress_signals": last_signals,
                    "reason": ("The recon container for project %s stopped "
                               "while the orchestrator still reports %s -- "
                               "the run died, it is not stalled. Check the "
                               "orchestrator / container logs, then re-run "
                               "redamon_recon." % (project_id, state or "running"))}
        if time.time() - last_change_ts > OPT_STALL_SECONDS:
            stall_reason = (
                "Recon made no progress for %d minutes: no change in phase "
                "(last phase: %s), container network I/O, container log, "
                "neo4j endpoint count, or findings count. Stopped instead "
                "of polling until the timeout; check again with "
                "redamon_recon_status or re-run redamon_recon."
                % (OPT_STALL_SECONDS // 60,
                   (last or {}).get("current_phase") or state or "unknown"))
            set_stage_run_status("A", "stalled", reason=stall_reason)
            return {"ok": False, "step": "stalled", "project_id": project_id,
                    "job_id": job_id, "recon_status": state or "unknown",
                    "phase": (last or {}).get("current_phase"),
                    "progress_signals": last_signals,
                    "reason": stall_reason}
        time.sleep(REDAMON_RECON_POLL_SECONDS)
    state = str((last or {}).get("status", "")).lower()
    if state == "completed":
        imported, total = _redamon_import_triage(opener, project_id, target)
        return {"ok": True, "step": "done", "project_id": project_id,
                "job_id": job_id, "recon_status": state,
                "phase": last.get("current_phase"),
                "imported": imported, "triage_total": total, "healed": healed,
                "auth_profile": _auth_b}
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
# (Addendum 1, 2026-11-28).
# It auto-detects the connected console from the MCP initialize
# clientInfo and accepts any console with no extra config and no
# model-specific code path. Detection never fails a call: when
# clientInfo is absent it falls back to the parent process name, then
# to a non-secret env marker, then to "unknown".
_CONSOLE_STATE = {"detected": "unknown", "client_name": "",
                  "client_version": "", "source": "none", "seen": []}
_CONSOLE_LOG = PIPELINE_DIR / "mcp-server.log"


def _server_log(msg):
    """Append one line to the MCP server log. Never raises. E2 (Phase
    1): a failed log write is a DEGRADED run, never a silent drop --
    it is recorded (without logging, to avoid recursion) so the gate
    never claims a clean completion while the audit trail is broken."""
    try:
        with open(_CONSOLE_LOG, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (_now(), msg))
    except Exception as exc:
        _note_degraded("console log write failed: %s" % exc, log=False)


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


def _phase3_status_session() -> dict:
    """Current session summary for verdict_status (Phase 3). Read
    only; never raises."""
    try:
        cur = _ctx.current_session(PIPELINE_DIR)
        if not cur:
            return {"status": "none",
                    "note": "no run started yet -- use start_run to "
                            "declare a playbook and open a session record"}
        sess = _ctx.load_session(PIPELINE_DIR, cur["session_id"])
        if not sess:
            return {"status": "unknown",
                    "session_id": cur["session_id"]}
        return {"status": sess.get("status", "active"),
                "session_id": sess.get("session_id"),
                "target": sess.get("target"),
                "playbook": sess.get("playbook"),
                "playbook_version": sess.get("playbook_version"),
                "events": len(sess.get("events", []) or []),
                "verification": _ctx.verify_session_record(
                    PIPELINE_DIR, sess["session_id"]).get("valid")}
    except Exception:
        return {"status": "unknown"}


def _phase3_status_context() -> dict:
    """Context artifacts for the scope target, for verdict_status
    (Phase 3). Read only; never raises."""
    try:
        scope = load_scope()
        if not scope:
            return {"status": "not-established",
                    "reason": "no scope target"}
        target = scope[0]
        graph = _ctx.load_context_graph(PIPELINE_DIR, target)
        model = _ctx.load_threat_model(PIPELINE_DIR, target)
        cls = _ctx.load_scope_classification(PIPELINE_DIR, target)
        plan = _ctx.load_plan(PIPELINE_DIR, target)
        return {
            "target": target,
            "context_graph": {
                "exists": graph is not None,
                "version": (graph or {}).get("version"),
                "endpoints_live": len((graph or {}).get("endpoints", [])
                                      or [])},
            "threat_model": {
                "exists": model is not None,
                "version": (model or {}).get("version"),
                "status": (model or {}).get("status", "not-established"),
                "threats": len((model or {}).get("threats", []) or [])},
            "scope_classification": {
                "exists": cls is not None,
                "domains": (cls or {}).get("domains", {}),
                "suggested": _ctx.suggested_domains(PIPELINE_DIR,
                                                    target)},
            "plan": {
                "exists": plan is not None,
                "version": (plan or {}).get("version"),
                "managed_tasks": len((plan or {}).get("managed_tasks", [])
                                     or []),
                "guided_tasks": len((plan or {}).get("guided_tasks", [])
                                    or [])},
        }
    except Exception:
        return {"status": "unknown"}


def _phase4_status() -> dict:
    """Discovery + validation state for the scope target, for
    verdict_status (Phase 4). Read only; never raises."""
    try:
        scope = load_scope()
        if not scope:
            return {"status": "not-established",
                    "reason": "no scope target"}
        target = scope[0]
        reg = _dv.load_validation(PIPELINE_DIR, target)
        records = reg.get("records", {}) or {}
        validated = sum(1 for r in records.values()
                        if r.get("validation_status") == "validated")
        pers = _dv.load_personalization(PIPELINE_DIR)
        cur = _ctx.current_session(PIPELINE_DIR)
        run_id = ""
        if cur and cur.get("session_id"):
            run_id = cur["session_id"]
        collab = _dv.collaborator_callbacks(
            PIPELINE_DIR, run_id) if run_id else {"callback_count": 0,
                                                  "tokens": []}
        return {
            "target": target,
            "validation_records": len(records),
            "validated": validated,
            "personalization_edits": len(pers.get("edits", []) or []),
            "collaborator_callbacks": collab.get("callback_count", 0),
            "velocity": _dv.velocity_status(PIPELINE_DIR)["stages"],
        }
    except Exception:
        return {"status": "unknown"}


def _phase5_status() -> dict:
    """Fix loop + reporting state for the scope target, for
    verdict_status (Phase 5). Read only; never raises."""
    try:
        scope = load_scope()
        if not scope:
            return {"status": "not-established",
                    "reason": "no scope target"}
        target = scope[0]
        reval = _fx.revalidation_summary(PIPELINE_DIR, target)
        shields = _fx.active_shields(PIPELINE_DIR, target)
        leftovers = _dv.list_leftovers(PIPELINE_DIR)
        state = load_stage_state()
        cov = _fx.coverage_report(state)
        return {
            "target": target,
            "revalidation": reval,
            "active_shields": len(shields),
            "shields": [{"shield_id": s.get("shield_id"),
                         "vuln_id": s.get("vuln_id"),
                         "type": s.get("type"),
                         "expires_at": s.get("expires_at"),
                         "days_left": s.get("days_left")}
                        for s in shields],
            "coverage_complete": cov["coverage_complete"],
            "never_evaluated": cov["never_evaluated"],
            "not_applicable": cov["not_applicable"],
            "abnormal_stages": cov["abnormal"],
            "leftovers": len(leftovers),
        }
    except Exception:
        return {"status": "unknown"}


mcp = FastMCP("verdict", host="127.0.0.1", port=PORTS["unified_mcp_http"])


# Read-only liveness of every tool service this MCP drives. Localhost only; each
# probe has a short timeout. Nothing here contacts a target.
TEMPORAL_LOCAL_PORT = 7233  # Shannon's Temporal frontend (shannon-temporal container)


def _probe_http(url, verify=True, timeout=2.0):
    import ssl
    import urllib.error
    import urllib.request
    ctx = None
    if url.startswith("https://") and not verify:
        ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(url, timeout=timeout, context=ctx) as r:
            return {"state": "up", "detail": "HTTP %d" % r.status}
    except urllib.error.HTTPError as exc:
        return {"state": "up", "detail": "HTTP %d" % exc.code}
    except Exception as exc:  # connection refused, timeout, TLS
        return {"state": "down", "detail": type(exc).__name__}


def _probe_tcp(port, timeout=2.0):
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return {"state": "up", "detail": "port %d accepting" % port}
    except OSError as exc:
        return {"state": "down", "detail": "port %d: %s" % (port, type(exc).__name__)}


def live_service_status() -> dict:
    out = {
        "hexstrike_mcp": _probe_http("http://127.0.0.1:%d/health" % PORTS["hexstrike_mcp"]),
        "redamon_webapp": _probe_http("http://127.0.0.1:%d/" % PORTS["redamon_webapp"]),
        "recon_orchestrator": _probe_http("http://127.0.0.1:%d/health" % PORTS["recon_orchestrator"]),
        "redamon_agent": _probe_http("http://127.0.0.1:%d/health" % PORTS["redamon_agent"]),
        "pentagi_api": _probe_http("https://127.0.0.1:%d/" % PORTS["pentagi_ui_api"], verify=False),
        "shannon_temporal": _probe_tcp(TEMPORAL_LOCAL_PORT),
    }
    out["strix_binary"] = ({"state": "up", "detail": str(STRIX_BIN)} if STRIX_BIN.exists()
                           else {"state": "down", "detail": "missing: %s" % STRIX_BIN})
    claude_bin = shutil.which("claude") or str(HOME / ".local" / "bin" / "claude")
    out["claude_binary"] = ({"state": "up", "detail": claude_bin} if os.path.exists(claude_bin)
                            else {"state": "down", "detail": "claude not found"})
    return out


@mcp.tool()
def verdict_status() -> dict:
    """Read-only. Pipeline stage readiness, disk/RAM, findings count, scope."""
    _record_client()
    _live = live_service_status()
    disk = run_cmd("df -h / | tail -1", timeout=15).get("output", "")
    ram = run_cmd("free -h | head -2", timeout=15).get("output", "")
    dinfo = _disk_info()
    data = load_findings()
    ready, redamon_note = redamon_ready()
    _sg_state = load_stage_state()
    # R3 (Phase 1): the gate display is always current -- a running
    # stage past its no-progress limit is flipped to `stalled` here,
    # so a stall is visible at the gate even between tool calls.
    # (Only a flip saves anything; a read never rewrites the file.)
    for _s in STAGES:
        check_no_progress(_s)
    _stage_runs = {s: stage_run_record(s) for s in STAGES}
    _degraded = _degraded_state()
    _eor_complete, _eor_pending = _run_complete_state()
    return {
        "status": "ok",
        "end_of_run": (
            "ASK THE HUMAN now (call end_of_run for the question): clear "
            "credentials and session data, retest the scan, or keep "
            "everything."
            if _eor_complete else
            "pending: stages still open: %s" % ", ".join(_eor_pending)),
        "stage_gate": {
            "target": _sg_state["target"],
            "stages": {s: _sg_state["stages"][s]["status"]
                       for s in STAGES},
            "run_status": {s: _stage_runs[s]["run_status"] for s in STAGES},
            "no_output_yet": {s: _stage_runs[s]["no_output_yet"]
                              for s in STAGES},
            "next_pending": next(
                (s for s in STAGES
                 if _sg_state["stages"][s]["status"] == "pending"), None),
            "note": ("Stages run A→B→C→D→E→F→G→R. Execution is refused "
                     "while an earlier stage is pending; proposals "
                     "(approved=false) are never blocked. `run_status` is "
                     "the honest run state (running | stalled | "
                     "failed(<reason>) | waiting-for-input | complete | "
                     "complete-at-budget | complete-partial | stopped | "
                     "degraded | paused | not-established); `no_output_yet` means "
                     "the stage is running but has emitted nothing."),
        },
        # R1 (Phase 1): the full run record per stage, verbatim --
        # gate status + honest run state + timestamps + counters +
        # budget + degraded flag. The gate reads this, not the model.
        "stage_runs": _stage_runs,
        "degraded": _degraded,
        "live_services": _live,
        "stages": {
            "A redamon_recon": "not ready -- RedAmon install incomplete (see redamon_note)"
                                 if not ready else (
                                     "live" if (_live["redamon_webapp"]["state"] == "up"
                                                and _live["recon_orchestrator"]["state"] == "up")
                                     else "DOWN -- RedAmon services not answering on their ports (start: ./redamon.sh up)"),
            "B deepeye_scan": "live" if DEEP_EYE_PY.exists() else "missing",
            "C pentagi_sweep": ("LIVE (PentAGI flow on the claude-code provider; each run needs approval)"
                                if _live["pentagi_api"]["state"] == "up" else
                                "DOWN -- PentAGI API not answering on 8443 (start: cd ~/tools/pentagi && docker compose up -d)"),
            "D shannon_whitebox": ("LIVE (Shannon white-box run on the claude-code executor; needs source_dir and approval)"
                                   if _live["shannon_temporal"]["state"] == "up" else
                                   "DOWN -- Temporal not answering on 7233 (start: docker start shannon-temporal)"),
            "E strix_validate": ("LIVE (Strix quick validation of the unvalidated candidates, model = your /model choice; needs approval)"
                                 if (_live["strix_binary"]["state"] == "up" and STRIX_BIN.exists()) else
                                 "missing: Strix wrapper not installed"),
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
        "model_wiring": "REMOVED 2026-11-27 -- no Ollama model wiring, no setup.env; console is the only brain. 2026-12-01: Strix/Shannon/PentAGI headless-Claude backends installed, runtime wiring pending",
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
        "auto_detected_consoles": ("claude-code, opencode, command-code, antigravity "
                                   "(anything else is recorded as unknown). A "
                                   "disconnect/reconnect needs no restart."),
        "disk": disk.strip(), "ram": ram.strip(),
        "disk_status": {"free_gb": dinfo["disk"]["free_gb"],
                        "use_pct": dinfo["disk"]["use_pct"],
                        "build_cache_gb": dinfo["docker"]["build_cache_gb"],
                        "verdict": dinfo["verdict"],
                        "disk_error": dinfo.get("disk_error"),
                        "docker_error": dinfo.get("docker_error")},
        "human_in_the_loop": "ALL executing tools require approved=true. "
                             "Read-only tools (verdict_status, get_findings, "
                             "disk_status) need no approval.",
        # Phase 2 (Auth): per-credential states for the current scope
        # target + the authenticated-coverage assessment. Safe to log.
        "auth": _auth_summary_for_status(),
        # Phase 3 (Context + planning): current session + context
        # artifacts for the scope target. Reads only; never raises.
        "session": _phase3_status_session(),
        "context": _phase3_status_context(),
        # Phase 4 (Discovery + validation): validation registry,
        # personalization, collaborator, velocity, run config.
        # Reads only; never raises.
        "phase4": _phase4_status(),
        # Phase 5 (Fix loop + reporting): revalidation registry,
        # shields, honest coverage, leftovers. Reads only; never
        # raises.
        "phase5": _phase5_status(),
    }


def _clear_auth_failure_causes(states):
    """D6 (WS-SERVER): once every tested credential verifies, stages that failed for
    an auth cause may run again in the same run (findings and stages are kept)."""
    if not states or any(v != "Success" for v in states.values()):
        return 0
    cleared = 0
    data = load_stage_state()
    for st in STAGES:
        e = _normalize_stage_entry(st, data["stages"][st])
        if e.get("failure_cause") == "auth" and not e.get("cause_cleared"):
            e["cause_cleared"] = True
            data["stages"][st] = e
            cleared += 1
    if cleared:
        save_stage_state(data)
    return cleared


@mcp.tool()
@_lifecycle
def auth_verify(target: str, role: str = "", timeout_minutes: int = 15,
                approved: bool = False) -> dict:
    """Preflight credential verification (Phase 2, AWS model).

    Tests each stored credential for the target and records the
    per-credential state (Success / Failed with a structured reason
    code + evidence / Timed out / Unverified). The credential-test
    timeout is 15 minutes (AWS); a slow sign-in that fails the
    credential test often succeeds in-run with the 1-hour sign-in
    allowance. Unverified or stale-on-change credentials produce
    authenticated-coverage: not-established (never
    zero-findings-as-clean). Credential-test domain discovery feeds
    the redamon_recon Target / Accessible / Out-of-scope
    classification. After a sign-in failure is fixed, re-running
    auth_verify resumes the SAME run -- findings are kept, stages
    are not reset. A successful app login mints a FRESH replay
    session (prefer a fresh session per run) so the tools use it.
    NOT read-only: each app-account check POSTS a real login to the
    target (and a successful one mints a replay session). It is
    APPROVAL-GATED: a proposal is returned unless approved=true, and
    the target must be in scope. Captcha is PARKED -- no captcha
    mechanism is built or used here.
    """
    _record_client()
    target = _norm_url(target)
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "auth_verify",
                "reason": why}
    timeout_s = max(60, min(15 * 60, int(timeout_minutes or 15) * 60))
    role = (role or "").upper()
    if not approved:
        _creds_now = _creds.load_target_credentials(target)
        _roles = [role] if role else sorted(_creds_now["app_accounts"].keys())
        _roles_txt = ", ".join(_roles) if _roles else "(no stored app accounts)"
        _cmd = (f"auth_verify live login checks on {target} for roles "
                f"[{_roles_txt}] (basic-auth probe + one POST per role; "
                f"timeout {timeout_s}s)")
        _p = proposal(
            "auth", "auth_verify", target, _cmd,
            f"LIVE LOGIN to {target}: one login POST per role [{_roles_txt}]. "
            f"Each attempt sends the stored credential to the target and a "
            f"successful one mints a replay session. Nothing else is probed. "
            f"Use role=<ROLE> to test a single account.")
        if _creds._mailbox_config(target) is not None:
            # WS-AUTH (email MFA): the approval shows what the mailbox read will do.
            _p["mailbox_read"] = {r: _creds.mailbox_read_summary(target, r) for r in _roles}
        return _p
    _pause = _pause_refusal_for("auth", "auth_verify", target,
                                f"auth_verify live login checks on {target}")
    if _pause is not None:
        return _pause
    log_approval("auth", "auth_verify", target,
                 f"auth_verify live login checks on {target} roles={role or 'ALL'}",
                 "APPROVED", "trainer approved live login checks on the in-scope target")
    deadline = time.time() + timeout_s
    states, reasons, verified_at, evidence = {}, {}, {}, {}
    domains_accessible = []
    host_key = _creds.sanitize_target(target)
    # --- Basic Auth: a status-only check. A 401 means the
    # credentials were rejected; any other status means the header
    # was accepted (the app may still render its own login form --
    # that is a separate step, not a Basic failure). ---
    # The TARGET decides whether Basic Auth is required (a 401 with a Basic
    # challenge); stored credentials are used only then.
    _bstate = _creds.basic_auth_state(target)
    states["basic"] = _bstate["state"]
    if _bstate.get("reason"):
        reasons["basic"] = _bstate["reason"]
    evidence["basic"] = _bstate["evidence"]
    if _bstate["state"] == "Success":
        domains_accessible.append(host_key)
    verified_at["basic"] = time.time()
    # --- App accounts: the login flow per role. ---
    creds = _creds.load_target_credentials(target)
    roles = [role] if role else sorted(creds["app_accounts"].keys())
    for r in roles:
        if r not in creds["app_accounts"]:
            continue
        if time.time() > deadline:
            states["app:" + r] = "Timed out"
            reasons["app:" + r] = "credential-test-timeout"
            evidence["app:" + r] = "credential-test deadline reached"
            verified_at["app:" + r] = time.time()
            continue
        login = _creds.attempt_login(target, r, timeout=120)
        if login.get("ok"):
            states["app:" + r] = "Success"
            evidence["app:" + r] = login.get("evidence") or "login ok"
            domains_accessible.append(host_key)
            if login.get("session_cookie"):
                _creds.save_replay_session(
                    target, cookie=login["session_cookie"], actor=r)
        elif login.get("status") == "waiting-for-input":
            # WS-AUTH (email MFA): the login is waiting for a one-time code the human
            # submits with mfa_submit_code. Visible, never "Failed" and never "Success".
            states["app:" + r] = "waiting-for-input"
            reasons["app:" + r] = login.get("reason") or "mfa-code-required"
            evidence["app:" + r] = login.get("evidence") or ""
        else:
            states["app:" + r] = "Failed"
            reasons["app:" + r] = login.get("reason") or "login-failed"
            evidence["app:" + r] = login.get("evidence") or ""
        verified_at["app:" + r] = time.time()
    # --- Replay session: probe it at the post-login landing page
    # (a login form there means the session is dead; probing the
    # login page itself cannot tell a live session from a dead one).
    # ---
    _sess = _creds.load_replay_session(target)
    if _sess is not None:
        headers, _meta = _creds.auth_headers_for(target)
        _purl = _creds._session_probe_url(target, _sess.get("actor"))
        probe = _creds.probe_session_alive(
            target, headers, timeout=60, probe_url=_purl,
            tls_verify=_creds.session_tls_verify(target, _sess.get("actor")))
        if probe["alive"]:
            states["replay"] = "Success"
            evidence["replay"] = probe["evidence"]
            domains_accessible.append(host_key)
        else:
            states["replay"] = "Failed"
            reasons["replay"] = "replay-session-expired"
            evidence["replay"] = probe["evidence"]
        verified_at["replay"] = time.time()
    result = {
        "target": target, "verified_at": verified_at,
        "states": states, "reasons": reasons, "evidence": evidence,
        "domains_accessible": sorted(set(
            h for h in domains_accessible if h not in _scope_host_keys())),
        "timeout_seconds": timeout_s,
        "saved_at": time.time(),
    }
    _save_auth_verification(target, result)
    _clear_auth_failure_causes(result.get("states") or {})
    v2 = _creds.auth_status_v2(target, verification=result)
    return {
        "status": "ok", "tool": "auth_verify", "target": target,
        "states": states, "reasons": reasons, "evidence": evidence,
        "auth": v2, "timeout_seconds": timeout_s,
        "domain_classification": _auth_domain_classification(target),
        "resume": ("After a sign-in failure is fixed, re-run "
                   "auth_verify -- the same run resumes with findings "
                   "kept; stages are not reset."),
        "note": ("Credential-test timeout %ds (AWS 15-min limit); a "
                 "slow sign-in that fails here often succeeds in-run "
                 "with the 1-hour sign-in allowance." % timeout_s),
    }


@mcp.tool()
@_lifecycle
def mfa_submit_code(target: str, role: str, code: str = "", approved: bool = False) -> dict:
    """Submit the one-time code for a login waiting for an emailed second factor
    (WS-AUTH, email MFA). approved defaults to false: without approved=true it returns
    a proposal and sends nothing. The code is never echoed, stored or logged, and an
    approval covers this call only."""
    _record_client()
    target = _norm_url(target)
    role_u = (role or "").upper()
    if approved:
        # 2026-12-01: a paused run sends nothing, MFA codes included.
        _pause = _pause_refusal_for("auth", "mfa_submit_code", target,
                                    "submit one-time code for role %s" % role_u)
        if _pause is not None:
            return _pause
    res = _creds.submit_mfa_code(target, role_u, code=code, approved=approved)
    if not approved:
        log_approval("auth", "mfa_submit_code", target,
                     "submit one-time code for role %s" % role_u, "PROPOSED",
                     "proposal only; no code sent")
        return res
    log_approval("auth", "mfa_submit_code", target,
                 "submit one-time code for role %s" % role_u,
                 "APPROVED" if res.get("status") == "ok" else "DENIED",
                 "human-approved MFA code submit (the code itself is not logged)")
    return res


@mcp.tool()
def auth_status(target: str) -> dict:
    """Read-only auth gate (Phase 2). Per-credential states
    (present-verified / present-unverified / absent /
    failed(reason)) + login-prompt / skill-file / TOTP presence +
    the authenticated-coverage assessment. The target must be in
    scope. No approval needed (read-only)."""
    _record_client()
    target = _norm_url(target)
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "auth_status",
                "reason": why}
    verification = _load_auth_verification(target)
    v2 = _creds.auth_status_v2(target, verification=verification)
    return {"status": "ok", "tool": "auth_status", "target": target,
            "auth": v2,
            "login_prompt_templates": sorted(
                _creds.LOGIN_PROMPT_TEMPLATES.keys()),
            "never_as_policy": _creds.NEVER_AS_POLICY,
            "mfa_pending": _creds.mfa_pending(target),
            "note": ("Use auth_verify to test the stored credentials; "
                     "a credential whose file changed after its last "
                     "test is present-unverified until re-verified. "
                     "Login prompts are human-written (see the worked "
                     "templates); a learned login skill file is "
                     "recorded after a successful login and replayed "
                     "on later runs.")}


@mcp.tool()
def get_findings(severity: str = "", poc_status: str = "",
                 show_unverified: bool = False,
                 confidence: str = "") -> dict:
    """Read-only. Return findings from findings.json, optionally filtered.
    Phase 4 confidence-gated visibility (AWS model): the DEFAULT view
    shows High-confidence findings only; Medium/Low + false positives
    sit behind show_unverified=true. Every returned finding carries
    its effective confidence + validation status (from the Phase 4
    validation registry overlay -- findings.json itself is never
    rewritten) and any personalization overlay the human applied
    (most recent edit wins; the Personalization-changes section
    shows original vs personalized + reasoning). A finding the
    human marked false_positive is hidden from the default view.
    confidence= filters to one level (an explicit request overrides
    the default gate). This is a VIEW: triage_findings, the report
    generator and the envelope still read findings.json directly,
    so nothing is hidden from the pipeline itself."""
    _record_client()
    data = load_findings()
    findings = data.get("findings", [])
    if severity:
        findings = [f for f in findings
                    if f.get("severity", "").lower() == severity.lower()]
    if poc_status:
        findings = [f for f in findings
                    if f.get("poc_status", "").lower() == poc_status.lower()]
    # Per-host validation registries (loaded lazily, one per host).
    _regs = {}

    def _reg_for(target):
        host = _dv._slug(target or "")
        if host not in _regs:
            _regs[host] = _dv.load_validation(PIPELINE_DIR, target or "")
        return _regs[host]

    conf_filter = (confidence or "").strip().lower()
    if conf_filter and conf_filter not in ("high", "medium", "low",
                                          "not-established"):
        return {"status": "error",
                "reason": ("confidence must be high, medium, low or "
                           "not-established, got %r" % confidence)}
    views, hidden, changes = [], 0, []
    for f in findings:
        rec = _reg_for(f.get("target", "")).get("records", {}).get(
            _dv._vuln_key(f))
        view, change = _dv.personalized_view(PIPELINE_DIR, f)
        if change:
            changes.append({"vuln_id": _dv._vuln_key(f),
                            "finding": f.get("finding", "")[:80],
                            **change})
        view["confidence"] = _dv.effective_confidence(f, rec)
        view["validation_status"] = _dv.effective_validation_status(f, rec)
        is_fp = bool((view.get("personalized") or {}).get("edit")
                     == "false_positive")
        if conf_filter:
            if view["confidence"] != conf_filter:
                hidden += 1
                continue
        elif not show_unverified:
            if view["confidence"] != "high" or is_fp:
                hidden += 1
                continue
        views.append(view)
    return {"status": "ok", "count": len(views), "findings": views,
            "confidence_gate": {
                "default_view": "high-confidence only",
                "show_unverified": bool(show_unverified),
                "confidence_filter": conf_filter or None,
                "hidden_count": hidden,
                "personalization_changes": changes},
            "note": "poc_status=unvalidated means NO PoC has proven it yet. "
                    "A finding becomes validated only through "
                    "import_validated_findings (console-driven PoC, "
                    "human-approved). Strix cannot validate without a model "
                    "(see strix_validate). The default view hides "
                    "Medium/Low/not-established findings and human-marked "
                    "false positives -- pass show_unverified=true to see "
                    "them."}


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
    """Live disk + Docker usage. Never raises. E2 (Phase 1): a FAILED
    check never reads as "ok" -- when the disk read itself fails the
    verdict is "unknown" with the reason recorded (and the run is
    flagged degraded), instead of defaulting to 0% = "ok". When only
    the Docker read fails, the disk verdict still comes from the disk
    numbers, but the Docker failure is recorded and surfaced. Verdict:
    ok <90%, watch 90-94%, critical >=95% (the auto-prune cron fires
    at 95%); unknown when the disk check failed."""
    import shutil
    disk = {"mount": "/", "total_gb": 0.0, "used_gb": 0.0,
            "free_gb": 0.0, "use_pct": 0, "error": None}
    disk_error = None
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
                "use_pct": pct, "error": None}
    except Exception as exc:
        disk_error = "disk usage read failed: %s" % exc
        disk["error"] = disk_error
    docker = {"build_cache_gb": 0.0, "build_cache": "0B",
              "images_total": 0, "images_size_gb": 0.0,
              "images_reclaimable_gb": 0.0,
              "containers_total": 0, "containers_running": 0,
              "volumes_total": 0, "volumes_size_gb": 0.0}
    docker_error = None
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
    except Exception as exc:
        docker_error = "docker system df failed: %s" % exc
    pct = disk["use_pct"]
    if disk_error:
        verdict = "unknown"
        _note_degraded(disk_error)
    else:
        verdict = "critical" if pct >= 95 else ("watch" if pct >= 90 else "ok")
    if docker_error:
        _note_degraded(docker_error)
    return {"disk": disk, "docker": docker, "verdict": verdict,
            "disk_error": disk_error, "docker_error": docker_error}


_PRUNE_DEDUPE_SECONDS = 6 * 3600


def _prune_proposal_path():
    return PIPELINE_DIR / "runs" / "prune-proposal.json"


def _prune_proposal_recent(verdict):
    """Timestamp of an identical build-cache prune proposal logged within the
    de-dupe window, or None (2026-11-30). Same disk verdict only."""
    try:
        prev = json.loads(_prune_proposal_path().read_text(encoding="utf-8"))
    except Exception:
        return None
    if str(prev.get("verdict")) != str(verdict):
        return None
    try:
        age = time.time() - float(prev.get("epoch", 0))
    except (TypeError, ValueError):
        return None
    return prev.get("ts") if 0 <= age < _PRUNE_DEDUPE_SECONDS else None


def _prune_proposal_record(verdict):
    try:
        p = _prune_proposal_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"verdict": str(verdict), "epoch": time.time(),
                                 "ts": _now()}), encoding="utf-8")
    except Exception as exc:
        _note_degraded("prune proposal de-dupe record failed: %s" % exc)


@mcp.tool()
def disk_status() -> dict:
    """Read-only. Live disk + Docker usage of the pentest box: / total /
    free / used %, Docker build-cache size, images, containers, volumes,
    and a verdict (ok <90%, watch 90-94%, critical >=95% -- the
    auto-prune cron fires at 95%). No approval needed, no stage gate,
    no scope check: maintenance, not a pipeline stage."""
    _record_client()
    info = _disk_info()
    # E2 (Phase 1): a failed disk check reports `unknown (check failed:
    # <reason>)`, never a default "ok". The reason is in the verdict
    # note and in disk_error/docker_error.
    _note = ("Disk guard: a cron auto-prunes the Docker build cache "
             "when / reaches 95% (pentest-disk-auto-prune, every "
             "30 min); the console can also prune on demand via "
             "prune_build_cache (human-approved). Build cache only -- "
             "images, containers and volumes are never deleted.")
    if info["verdict"] == "unknown":
        _note = ("disk: unknown (check failed: %s). %s"
                 % (info.get("disk_error") or "unknown reason", _note))
    return {
        "status": "degraded" if info["verdict"] == "unknown" else "ok",
        "tool": "disk_status",
        "disk": info["disk"], "docker": info["docker"],
        "verdict": info["verdict"],
        "disk_error": info.get("disk_error"),
        "docker_error": info.get("docker_error"),
        "note": _note,
    }


@mcp.tool()
@_lifecycle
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
        # 2026-11-30 de-dupe: the 2026-11-28/29 approvals log carried 81 prune
        # proposals (source unidentified). The same disk state is logged at most
        # once per 6 h; a changed disk verdict logs again. Approval is unchanged.
        _prev_ts = _prune_proposal_recent(before["verdict"])
        if _prev_ts is not None:
            return {"status": "proposal_only", "stage": "M",
                    "tool": "prune_build_cache", "target": "", "command": cmd,
                    "note": ("A build-cache prune proposal for disk verdict %s "
                             "was already logged at %s; not logged again. "
                             "Nothing has been executed. Re-issue with "
                             "approved=true to run it."
                             % (before["verdict"], _prev_ts))}
        _prune_proposal_record(before["verdict"])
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
@_lifecycle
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
    # Phase 3: a scope replace ends the current run's session -- seal
    # the session record (append-only; it stays as the audit trail
    # for the old target). Best-effort, never blocks the replace.
    try:
        _ctx.seal_current_session(
            PIPELINE_DIR,
            "scope replaced: %s -> %s (stage state reset)"
            % (current, target))
    except Exception as _h2_exc:
        _note_degraded("session seal failed (scope replace): %s" % _h2_exc)
        pass
    # F-11: quarantine the old target's stored credentials so they can
    # never be served to the new target.
    quarantined = _creds.invalidate_shared_creds(current)
    log_approval(stage, tool, target, command, "APPROVED",
                 f"scope replaced by trainer approval: removed {current}, added {target}; stage state reset (all stages pending for {target}); stored credentials quarantined: {quarantined or 'none stored'}")
    return {"status": "ok", "stage": stage, "tool": tool, "target": target,
            "note": f"Scope replaced: removed {current}, now only {target}. Stage state reset -- all stages pending for the new target. Stored credentials quarantined: {quarantined or 'none stored'}.",
            "scope_entries": load_scope()}


@mcp.tool()
@_lifecycle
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
    # Phase 3: a scope change ends the current run's session -- seal
    # the session record. Best-effort, never blocks the removal.
    try:
        _ctx.seal_current_session(
            PIPELINE_DIR,
            "scope changed: removed %s (scope now %s)"
            % (covered, remaining if remaining else "empty"))
    except Exception as _h2_exc:
        _note_degraded("session seal failed (run end): %s" % _h2_exc)
        pass
    # F-11: quarantine the removed target's stored credentials.
    quarantined = _creds.invalidate_shared_creds(covered)
    log_approval(stage, tool, target, command, "APPROVED",
                 f"removed {covered} from scope.txt by trainer approval; stage state reset; stored credentials quarantined: {quarantined or 'none stored'}")
    return {"status": "ok", "stage": stage, "tool": tool, "target": target,
            "note": f"Removed {covered} from scope.txt. Stored credentials quarantined: {quarantined or 'none stored'}.",
            "scope_entries": load_scope()}


@mcp.tool()
@_lifecycle
def redamon_recon(target: str, scope: str = "", gvm: bool = False,
                  approved: bool = False, budget_requests: int = 0) -> dict:
    """Stage A -- RedAmon deterministic recon (no GVM by default).
    GVM is a separate solo step: gvm=true only with human approval and
    everything else stopped. Live since RedAmon 7.10.1 install finished
    2026-11-27 (marker redamon-ready.txt). budget_requests (R5): raise
    Stage A's request budget at the gate -- approve a re-run with
    budget_requests above the used amount (the recon is refused
    before queueing when its live-URL estimate exceeds the budget)."""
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
                        if gvm else "No GVM in this step. ")
                        + "What the approved run does: (1) ./redamon.sh up "
                        "starts the RedAmon stack; (2) log in to RedAmon with "
                        "its stored admin account; (3) create a RedAmon project "
                        "for this target (domain or IP mode by target, LLM "
                        "guardrail off) with the discovery profile in "
                        "discovery_spec.py: JS recon with source maps and jsluice, "
                        "katana with JS crawl, GAU archives (third-party lookups, "
                        "no target traffic), hakrawler, ffuf, kiterunner, OpenAPI "
                        "auto-discovery, GraphQL security and graphql-cop, arjun. "
                        "VHost is NOT enabled (shared-IP tenant risk); (4) queue "
                        "RedAmon full_recon and poll it; the run stops and reports "
                        "after 10 minutes with no progress; (5) import its triage "
                        "findings as UNVALIDATED candidates. No hexstrike_tool "
                        "and no probe-first step is part of this run. Request "
                        "budget: no liveness result exists for this target, so no "
                        "pre-queue request estimate is made. Run deterministic_probe "
                        "bulk liveness (stage A) first to get one; the poll window "
                        "is then sized from the live URL count, otherwise the "
                        "25-minute default applies."
                        + " Auth domain classification (Phase 2, from the "
                          "last auth_verify credential-test discovery): "
                          "Target %s; Accessible %s; Out-of-scope %s. "
                          "Run auth_verify first when no credential has "
                          "been verified for this target."
                          % (_auth_domain_classification(target)["target_hosts"],
                             _auth_domain_classification(target)["accessible"] or "none yet",
                             "none (scope only)"))
    # Stage gate (2026-11-27): A is first, so this always passes -- kept
    # for uniformity, every executing tool checks the gate.
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    # Phase 3: verified-domain check -- attack traffic only against
    # Target domains, checked against the RUN's authorization set
    # (all scope hosts' classification files -- never a file keyed
    # by the probe target's own host, which fails open: B1).
    # Fail-open when nothing is classified yet.
    _vdom = _verified_domain_check_scope(target, "attack", target)
    if not _vdom["allowed"]:
        return _domain_refusal(stage, tool, target, cmd, _vdom)
    # R5: a human-approved budget raise takes effect before the recon
    # is queued (the budget check runs inside _redamon_run_recon).
    if budget_requests:
        _ok_bud, _bud_reason = raise_stage_budget("A", budget_requests)
        if not _ok_bud:
            return {"status": "refused", "stage": stage, "tool": tool,
                    "reason": "budget raise refused: %s" % _bud_reason}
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
        _mem_ref = _memory_refusal(stage, tool, target)
        if _mem_ref is not None:
            return _mem_ref
        result = _redamon_run_recon(target)
        if result.get("ok") and result.get("project_id"):
            # Read the endpoint graph before the auto-stop removes its container.
            _n_ep, _ep_why = _capture_recon_endpoints(result["project_id"])
            result["endpoints_found"] = _n_ep
            result["endpoints_why"] = _ep_why
        _redamon_autostop(stage, tool, target,
                          "ok" if result.get("ok") else result.get("step", "unknown"))
        if result.get("ok"):
            append_run(stage, tool, target, cmd, "completed",
                       "RedAmon recon completed for %s (project %s, "
                       "imported %d new unvalidated candidate(s) from "
                       "triage, %d triage findings total)." % (
                           target, result["project_id"], result["imported"],
                           result["triage_total"]),
                       "")
            # H5: a recon that completed with 0 triage findings
            # and 0 imported candidates is NOT a clean done -- its
            # coverage is unproven (the orchestrator reports no
            # template count). Mark it done with run_status
            # complete-partial and name the shortfall, so downstream
            # stages can still run but nobody reads it as a clean
            # sweep.
            _cov_short = ""
            if result["triage_total"] == 0 and result["imported"] == 0:
                _cov_short = ("recon completed with 0 triage findings "
                              "and 0 imported candidates -- coverage "
                              "unproven (the orchestrator reports no "
                              "template count)")
                set_stage_status("A", "done",
                                 how="redamon_recon completed for %s "
                                     "(project %s)" % (
                                         target, result["project_id"]),
                                 reason=_cov_short,
                                 run_status="complete-partial")
            else:
                set_stage_status("A", "done",
                                 how="redamon_recon completed for %s (project %s)" % (
                                     target, result["project_id"]))
            # 2026-11-30 fix: the done gate must hold on EVERY completion
            # path. A recorded endpoint count of 0 (or an uncleared
            # failure) keeps A pending, whatever the triage counts say.
            # This path previously marked A done on triage counts alone,
            # so a recon that mapped 0 endpoints was accepted as done.
            _gate_ok, _gate_run, _gate_why = _recon_done_gate("A")
            if not _gate_ok:
                set_stage_status("A", "pending",
                                 how="redamon_recon completed for %s "
                                     "(project %s) but the done gate "
                                     "refused it" % (
                                         target, result["project_id"]),
                                 reason=_gate_why,
                                 run_status=_gate_run)
            _out_r = {"status": "completed", "stage": stage, "tool": tool,
                      "target": target, "project_id": result["project_id"],
                      "job_id": result["job_id"],
                      "recon_status": result["recon_status"],
                      "imported_unvalidated": result["imported"],
                      "triage_total": result["triage_total"],
                      "admin_login_healed": result.get("healed", False),
                      "coverage": ("complete-partial" if _cov_short
                                   else "ok"),
                      "coverage_shortfall": _cov_short or None,
                      "next": "Stage B (Deep Eye) needs your approval in the console."}
            return _with_scope_classification(_out_r, _vdom)
        if result.get("status") == "cap_exceeded_needs_decision":
            # R5: the budget stopped the run BEFORE it started -- this
            # is a decision point, not a failure. Return the dict
            # as-is (it names the cap, the expectation, and the
            # decision needed); nothing was executed.
            log_approval(stage, tool, target, cmd, "DENIED",
                         "request budget: %s" % result.get("reason", ""))
            result["tool"] = tool
            return result
        # R1: the run state records the failure (except poll_timeout,
        # where the run continues via redamon_recon_status, and
        # already_running, where a recon is already in flight --
        # both stay "running"). stalled / container_gone are already
        # recorded inside _redamon_run_recon.
        if result.get("step") in ("login", "create_project",
                                  "queue_recon", "recon"):
            set_stage_run_status("A", "failed",
                                 reason=result.get("reason", ""))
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
@_lifecycle
def redamon_recon_status(project_id: str, target: str = "", approved: bool = False) -> dict:
    """Read-only check of a RedAmon recon run: poll the orchestrator status
    for a project id (from redamon_recon), and import triage findings as
    unvalidated candidates once it completes. No scan is started here; the
    `approved` parameter is accepted for a uniform tool signature but is
    unused (this tool only reads status)."""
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
    # E4 (Phase 1): live per-tool tail -- the real-output signals for
    # this run, so the console can see WHAT the scanner is doing
    # (not just which phase name it sits on). Feeding the snapshot
    # into the stage record also keeps the no-progress clock honest
    # across status polls (R2/R3): a snapshot that changed stamps
    # lastProgressAt; one that did not runs the stall check.
    if state in ("starting", "running", "paused"):
        _signals = _recon_output_signals(
            project_id, str(data.get("container_id") or ""), target or "")
        _changed, _stalled = _observe_recon_progress("A", _signals)
        out["progress"] = {
            "signals": _signals,
            "fingerprint_changed": _changed,
            "run_status": stage_run_record("A")["run_status"],
            "last_progress_at": stage_run_record("A")["lastProgressAt"],
            "note": ("Progress is read from real output (container "
                     "network I/O, container log tail, neo4j endpoint "
                     "count, findings count), not from the phase name. "
                     "A phase whose name is unchanged but whose tools "
                     "are still emitting output is running, not stalled."),
        }
        if _stalled:
            out["progress"]["stalled"] = True
            out["progress"]["reason"] = stage_run_record("A")["failure_reason"]
    if state == "completed" and not approved:
        # P1 (2026-11-29): completion writes -- importing triage candidates into
        # findings.json and marking Stage A done -- need the human's approval.
        out["completed_pending_approval"] = (
            "RedAmon recon completed for project %s. Re-call with approved=true "
            "to import its triage candidates and mark Stage A done (both are "
            "writes; nothing has changed yet)." % project_id)
        return out
    if state == "completed" and target:
        ok, _ = target_in_scope(target)
        if ok:
            imported, total = _redamon_import_triage(opener, project_id, target)
            out["imported_unvalidated"] = imported
            out["triage_total"] = total
    if state == "completed" and (not target or target_in_scope(target)[0]):
        # The recon for this run finished: Stage A is done. (Read-only
        # status check -- it does not start anything.)
        # H5: when the triage import ran and produced 0 findings, the
        # coverage is unproven -- complete-partial, not a clean done.
        _imp = out.get("imported_unvalidated")
        _tot = out.get("triage_total")
        # 2026-11-30: a completed-looking recon is not automatically done.
        # The 2026-11-29 DVWA run was marked done with run_status failed
        # (container gone, 0 endpoints). The gate below keeps A open.
        # 2026-11-30: keep the endpoints RedAmon discovered as Verdict's surface
        # catalog (runs/surface-<target>.json). Before this, Stage A only counted
        # them, so the plan and the probes had no endpoint list. The count written
        # here is the real catalog size, which the done-gate below reads.
        _ex_ok, _ex_text, _ex_why = _export_redamon_endpoints(project_id)
        if not _ex_ok and _recon_export_path(project_id).exists():
            # The graph is gone (stack auto-stopped), but the export was
            # captured before the stop: use that copy, and say so.
            _ex_text = _recon_export_path(project_id).read_text(encoding="utf-8")
            _ex_ok = True
            _ex_why = "served from the export captured before the stack stopped"
        if not _ex_ok:
            set_stage_status(
                "A", "pending",
                how="redamon_recon_status observed recon completed for project %s -- "
                    "NOT marked done (endpoint export failed)" % project_id,
                reason="endpoint export from the RedAmon graph failed: %s" % _ex_why,
                run_status="failed")
            out["stage_a_done"] = False
            out["surface"] = {"status": "export-failed", "reason": _ex_why}
            out["next"] = _RECON_NEXT_HINT
            return out
        _ex_rows, _ex_unparsed_rows = _sc.parse_export_rows(_ex_text)
        _ex_recs, _ex_unparsed = _sc.build_records(_ex_rows)
        _cat_target = target or ("project:%s" % project_id)
        _cat_path = _sc.write_catalog(PIPELINE_DIR, _cat_target, project_id, _ex_recs,
                                      _ex_unparsed + _ex_unparsed_rows, _now())
        record_progress("A", {"endpoints_found": len(_ex_recs)})
        out["surface"] = {"status": "ok", "total": len(_ex_recs),
                          "unparsed_rows": _ex_unparsed + _ex_unparsed_rows,
                          "catalog_path": str(_cat_path),
                          "summary": _sc.summary(_ex_recs)}
        _gate_ok, _gate_run, _gate_why = _recon_done_gate("A")
        if _gate_ok and _imp == 0 and _tot == 0:
            _gate_run = "complete-partial"
            _gate_why = ("recon completed with 0 triage findings and 0 "
                         "imported candidates -- coverage unproven (the "
                         "orchestrator reports no template count)")
            _gate_ok = False
        if not _gate_ok:
            set_stage_status(
                "A", "pending",
                how="redamon_recon_status observed recon completed for "
                    "project %s -- NOT marked done" % project_id,
                reason=_gate_why, run_status=_gate_run)
            out["coverage"] = _gate_run
            out["coverage_shortfall"] = _gate_why
            out["stage_a_done"] = False
            out["next"] = _RECON_NEXT_HINT
            return out
        set_stage_status("A", "done",
                         how="redamon_recon_status observed recon completed for project %s" % project_id)
        out["stage_a_done"] = True
    return out


_RECON_NEXT_HINT = (
    "Stage A stays open. Options: (1) a crawl fallback -- "
    "hexstrike_tool(tool=\"katana\", target=<target>, "
    "extra_args=\"-depth 3 -js-crawl -known-files -field url\", stage=\"C\") "
    "(its own approval; katana has never run on this box for a target); "
    "(2) re-run redamon_recon for a fresh recon; (3) mark_stage_done with a "
    "written reason only if the target really has no further endpoints.")


def _export_redamon_endpoints(project_id):
    """Read the Endpoint nodes of one RedAmon project out of its Neo4j graph
    (read-only Cypher through cypher-shell, the same channel the existing
    endpoint count uses). Returns (ok, text, reason). The project id must be a
    plain identifier: it is embedded in the Cypher literal. Quoted output is
    parsed later by surface_catalog.parse_export_rows; a failure here is
    reported as a failure, never as zero endpoints."""
    if not _sc.valid_project_id(project_id):
        return False, "", "project id is not a plain identifier; nothing was queried"
    try:
        pw = _neo4j_password()
    except Exception as exc:
        return False, "", "neo4j password unavailable: %s" % exc
    if not pw:
        return False, "", "neo4j password unavailable"
    q = ('MATCH (e:Endpoint) WHERE e.project_id = %s '
         'RETURN coalesce(e.baseurl, "") + "|" + coalesce(e.method, "GET") + "|" '
         '+ coalesce(e.source, "unknown") + "|" + coalesce(e.path, "/") AS row '
         'LIMIT 50000' % json.dumps(str(project_id)))
    res = run_cmd(
        "docker exec redamon-neo4j cypher-shell -u neo4j -p %s --format plain %s"
        % (shlex.quote(pw), shlex.quote(q)), timeout=120)
    if not res.get("ok"):
        return False, "", "cypher-shell failed: %s" % str(res.get("output", ""))[-300:]
    return True, res.get("output", "") or "", ""


_NUCLEI_FP = {"at": 0.0, "value": None}


def _nuclei_template_fingerprint():
    """2026-11-30 (lightweight plan 1b): fingerprint of the nuclei template tree
    (count plus a sha256 over each file's relative path and size), cached for 10
    minutes. Two runs with the same value used the same templates, so their
    numbers can be compared."""
    now = time.time()
    if _NUCLEI_FP["value"] is not None and now - _NUCLEI_FP["at"] < 600:
        return _NUCLEI_FP["value"]
    root = str(Path.home() / "nuclei-templates")
    h = hashlib.sha256()
    n = 0
    try:
        for dp, dns, fns in os.walk(root):
            dns[:] = sorted(d for d in dns if not d.startswith("."))
            for fn in sorted(fns):
                if fn.endswith((".yaml", ".yml")):
                    fp = os.path.join(dp, fn)
                    h.update(("%s:%d\n" % (os.path.relpath(fp, root),
                                           os.path.getsize(fp))).encode("utf-8"))
                    n += 1
        value = {"templates": n, "sha256_16": h.hexdigest()[:16], "root": root}
    except OSError as exc:
        value = {"templates": None, "sha256_16": None, "root": root,
                 "error": str(exc)[:200]}
    _NUCLEI_FP.update(at=now, value=value)
    return value


def _memory_refusal(stage, tool, target):
    """2026-11-30 (lightweight plan 3d): refuse to start a run when MemAvailable is
    below VERDICT_MIN_FREE_RAM_GB (default 2.0 GiB). Same idea as the disk guard.
    If /proc/meminfo cannot be read, this returns None and the run proceeds."""
    try:
        floor = float(os.environ.get("VERDICT_MIN_FREE_RAM_GB", "2.0"))
    except ValueError:
        floor = 2.0
    kb = None
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    kb = int(line.split()[1])
                    break
    except (OSError, ValueError):
        kb = None
    if kb is None:
        return None
    free_gb = kb / (1024.0 * 1024.0)
    if free_gb >= floor:
        return None
    return {"status": "refused", "stage": stage, "tool": tool, "target": target,
            "code": "low-memory",
            "reason": "MemAvailable is %.2f GiB, below the %.2f GiB floor "
                      "(VERDICT_MIN_FREE_RAM_GB). Nothing was started." % (free_gb, floor)}


def _redamon_evidence(stage, step):
    """2026-11-30 (after the 12:26 failure): save what the RedAmon containers said
    before any stop. That run failed with container_gone, and `redamon.sh down`
    removed the orchestrator and recon logs, so nothing was left to read.
    Read-only docker calls only (ps, inspect, logs); one file under runs/live/.
    Returns the file path, or a note when it could not be written."""
    def _dock(args, timeout=60):
        try:
            p = subprocess.run(["docker"] + args, capture_output=True,
                               text=True, timeout=timeout)
            return (p.stdout or "") + (p.stderr or "")
        except Exception as e:  # docker missing or hung: record it, never raise
            return "docker %s failed: %s" % (" ".join(args[:2]), e)
    lines = ["step: %s  at %s" % (step, _now()),
             _dock(["ps", "-a", "--format", "{{.Names}}\t{{.Status}}\t{{.Image}}"])]
    for cid in _dock(["ps", "-a", "-q"]).split():
        if not re.fullmatch(r"[0-9a-f]{12,64}", cid):
            continue
        lines.append("=== " + _dock(["inspect", "-f",
                     "{{.Name}} state={{.State.Status}} exit={{.State.ExitCode}} "
                     "oom={{.State.OOMKilled}} error={{.State.Error}} "
                     "finished={{.State.FinishedAt}}", cid]).strip())
        lines.append(_dock(["logs", "--tail", "400", cid]))
    try:
        LIVE_DIR.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^A-Za-z0-9]+", "-", str(step))[:30].strip("-") or "step"
        out = LIVE_DIR / ("redamon-evidence-%s-%s-%d.log"
                          % (stage or "x", slug, int(time.time() * 1000)))
        out.write_text("\n".join(lines), encoding="utf-8")
        return str(out)
    except OSError as e:
        return "not saved: %s" % e


RECON_EXPORT_DIR = PIPELINE_DIR / "runs" / "recon-exports"


def _recon_export_path(project_id):
    return RECON_EXPORT_DIR / ("%s.txt" % re.sub(r"[^A-Za-z0-9_-]", "_",
                                                 str(project_id)))


def _capture_recon_endpoints(project_id):
    """2026-11-30 fix (generic, any target): read the RedAmon endpoint graph
    WHILE the stack is still up, record the count, and keep the export on
    disk. The auto-stop that follows a completed recon removes the Neo4j
    container, so a status check made afterwards could not read the graph
    (it failed with 'No such container: redamon-neo4j'). Returns
    (endpoint_count, reason): count is None when the export failed."""
    ok, text, why = _export_redamon_endpoints(project_id)
    if not ok:
        return None, why
    try:
        RECON_EXPORT_DIR.mkdir(parents=True, exist_ok=True)
        p = _recon_export_path(project_id)
        p.write_text(text or "", encoding="utf-8")
        os.chmod(p, 0o600)
    except Exception as exc:
        _note_degraded("recon export cache write failed: %s" % exc)
    rows, _unparsed = _sc.parse_export_rows(text or "")
    recs, _n_unparsed = _sc.build_records(rows)
    record_progress("A", {"endpoints_found": len(recs)})
    return len(recs), ""


def _redamon_autostop(stage, tool, target, step):
    """2026-11-30 (lightweight plan 3c, decision D4): stop the RedAmon stack once
    Stage A's recon has ended, so its ~2.7 GiB is not held through stages B to G.
    Only an ok recon stops the stack. Any other step (failed, container_gone,
    already_running, poll_timeout) leaves it UP so it can be inspected, after the
    container evidence is saved (_redamon_evidence). VERDICT_REDAMON_AUTOSTOP=0
    keeps it up."""
    if os.environ.get("VERDICT_REDAMON_AUTOSTOP", "1") == "0":
        return {"ran": False, "why": "VERDICT_REDAMON_AUTOSTOP=0"}
    # A fixture pipeline dir (under the system temp dir) never stops the live
    # RedAmon stack: a test must not be able to take the box's stack down.
    _tmp_root = os.path.realpath(tempfile.gettempdir())
    if os.path.realpath(str(PIPELINE_DIR)).startswith(_tmp_root + os.sep):
        return {"ran": False, "why": "fixture pipeline dir (never stops the live stack)"}
    evidence = _redamon_evidence(stage, step)
    if step != "ok":
        detail = ("RedAmon stack left UP after Stage A step '%s' (not stopped, "
                  "so it can be inspected). Container evidence: %s. Stop it "
                  "with ./redamon.sh down once read." % (step, evidence))
        append_run(stage, tool, target, "(no stop: stack left up)", "failed",
                   detail, "")
        return {"ran": False, "why": "step %s: kept up for inspection" % step,
                "evidence": evidence}
    cmd = "cd ~/tools/redamon && ./redamon.sh down"
    res = run_cmd(cmd, timeout=600, stage=stage, label="redamon-autostop")
    ok = bool((res or {}).get("ok"))
    detail = "stopped" if ok else "stop failed: %s" % str((res or {}).get("output", ""))[-200:]
    append_run(stage, tool, target, cmd, "ok" if ok else "failed",
               "RedAmon stack stop after Stage A recon (auto): " + detail, "")
    return {"ran": True, "ok": ok}


def _ingest_crawl_output(target, output_text, source="katana"):
    """Fold one crawl's URLs into the target's surface catalog (2026-11-30).
    A URL outside scope is dropped and counted, never stored. Nothing is written
    when no URL is kept. Merges with the catalog RedAmon's recon wrote, so the
    two sources land in one list (sources are kept per endpoint)."""
    recs, skipped = _sc.records_from_url_lines(output_text, source)
    kept, dropped = [], 0
    for r in recs:
        if target_in_scope(r["url"])[0]:
            kept.append(r)
        else:
            dropped += 1
    summary_out = {"added": 0, "out_of_scope_dropped": dropped,
                   "skipped_lines": skipped, "total": None}
    if not kept:
        return summary_out
    existing = _sc.read_catalog(PIPELINE_DIR, target) or {}
    base = [dict(e) for e in existing.get("endpoints", []) if isinstance(e, dict)]
    merged = _sc.merge(base + kept)
    _sc.write_catalog(PIPELINE_DIR, target, existing.get("project_id"), merged,
                      existing.get("unparsed_rows", 0), _now())
    summary_out["added"] = len(merged) - len(base)
    summary_out["total"] = len(merged)
    return summary_out


def _recon_done_gate(stage="A"):
    """Whether a completed recon may mark its stage done (2026-11-30).
    Returns (ok, run_status, reason).
      * an uncleared failure on the stage record (failure_cause set and not
        cleared) keeps it open as run_status 'failed' -- the 2026-11-29 DVWA
        run was marked done after its recon container vanished;
      * a RECORDED endpoint count of zero keeps it open as 'complete-partial'
        -- a recon that mapped no endpoints has not covered the target;
      * an endpoint count that was never recorded is not treated as zero."""
    entry = _normalize_stage_entry(stage, load_stage_state()["stages"][stage])
    if entry.get("failure_cause") and not entry.get("cause_cleared"):
        return (False, "failed",
                "recon stage has an uncleared failure (%s): %s"
                % (entry.get("failure_cause"),
                   entry.get("failure_reason") or "no reason recorded"))
    counters = entry.get("progressCounters") or {}
    if "endpoints_found" in counters and int(counters.get("endpoints_found") or 0) == 0:
        return (False, "complete-partial",
                "recon completed with 0 endpoints discovered; the target "
                "is not mapped, so the sweep has no endpoint list")
    return True, "complete", ""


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


def _auth_clause_for(has_auth, meta, auth, attached_clause, unauth_clause):
    """Phase 2 auth wording for proposals (like _auth_proposal_note,
    but driven by the central auth provider's `has_auth` -- Basic
    and/or a replay session -- instead of basic-auth alone). `meta`
    is the provider's metadata (mechanisms, sources); `auth` is the
    v1 auth_status (for the stale check)."""
    if has_auth:
        return attached_clause
    if (auth or {}).get("shared_stale"):
        return (" Stored basic-auth credentials exist but they PREDATE "
                "the current scope (stored for a previous target) -- "
                "they will NOT be sent. This run is unauthenticated; "
                "store fresh creds for this target first.")
    return unauth_clause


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


def _host_port_of(url: str):
    """(host, port-or-None) for a finding URL. Deep Eye "Open Port"
    findings carry a bare host:port URL (e.g. "10.49.186.111:22", no
    scheme) -- urlsplit needs the "//" prefix to parse those."""
    u = str(url or "").strip()
    if not u:
        return None, None
    try:
        parts = urllib.parse.urlsplit(u if "://" in u else "//" + u)
        return (parts.hostname or None), parts.port
    except Exception:
        return None, None


def _deepeye_import_filter(entries, target):
    """A7 + item 18 (2026-11-29 dry-run fix): filter a Deep Eye import
    before it is appended to findings.json. Returns
    (kept, duplicates_skipped, dropped) where dropped is a list of
    {title, reason}:
      * out-of-scope host: a finding whose URL host is not the scope
        target's host is dropped (Deep Eye reported the BOX's own
        ports -- 22 SSH, 5432 PostgreSQL, 8888 HexStrike -- as target
        findings on the fixture, where box and target share
        127.0.0.1; on a real target the box IP differs from the
        target host, so the host check catches it there);
      * out-of-scope port: an "Open Port" finding is about the port
        itself, so one on a port other than the scope target's port
        is dropped (a finding on the target's own port is kept);
      * exact duplicate: the same deterministic vuln id (or the same
        non-empty fingerprint) as an existing finding for this
        target -- any poc_status, so a re-scan never re-adds a
        validated finding as unvalidated -- or within this batch.
    Nothing is dropped on missing data: a finding with no parseable
    host/port is kept (never silently dropped for being thin)."""
    scope_host = _host_of(target)
    try:
        _sp = urllib.parse.urlsplit(_norm_url(target))
        scope_port = _sp.port or (443 if _sp.scheme == "https" else 80)
    except Exception:
        scope_port = None
    existing = load_findings().get("findings", []) or []
    seen_ids = set()
    seen_fps = set()
    for f in existing:
        if _same_target(str(f.get("target", "")), target):
            seen_ids.add(_candidate_vuln_id(f))
            if str(f.get("fingerprint", "") or "").strip():
                seen_fps.add(str(f.get("fingerprint")))
    kept, dropped = [], []
    dups = 0
    batch_ids = set()
    batch_fps = set()
    for e in entries:
        title = str(e.get("finding", "") or "")
        url = str(e.get("url", "") or "")
        host, port = _host_port_of(url)
        if host and scope_host and host != scope_host:
            dropped.append({"title": title,
                            "reason": ("finding host %s is not the "
                                       "scope target host %s"
                                       % (host, scope_host))})
            continue
        if (str(e.get("category", "") or "") == "Open Port"
                and port and scope_port and port != scope_port):
            dropped.append({"title": title,
                            "reason": ("Open Port finding on port %d, "
                                       "not the scope target port %d"
                                       % (port, scope_port))})
            continue
        vid = _candidate_vuln_id(e)
        fp = str(e.get("fingerprint", "") or "").strip()
        if (vid in seen_ids or vid in batch_ids
                or (fp and (fp in seen_fps or fp in batch_fps))):
            dups += 1
            continue
        batch_ids.add(vid)
        if fp:
            batch_fps.add(fp)
        kept.append(e)
    return kept, dups, dropped


@mcp.tool()
@_lifecycle
def deepeye_scan(target: str, approved: bool = False,
                 budget_requests: int = 0) -> dict:
    """Stage B -- Deep Eye web/API scan. Output is UNVALIDATED candidates
    only: Deep Eye has no PoC gate. Everything it finds must go to Stage E.
    budget_requests (R5): raise Stage B's request budget at the gate --
    approve a re-run with budget_requests above the used amount (the
    human raises the cap to resume after a complete-at-budget end)."""
    _record_client()
    stage, tool = "B", "deepeye_scan"
    # Deep Eye rejects scheme-less URLs outright (deep_eye.py:173) --
    # 2026-11-27 run 1 used bare '10.49.186.111' and died in ~2s with 0
    # candidates. Normalise once, here; the proposal names it.
    target = _norm_url(target)
    out_dir = PIPELINE_DIR / "runs" / ("deepeye-" +
                                       datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"))
    # Auth (2026-11-28, Phase 2 2026-11-29): the central auth
    # provider's headers (Basic and/or a replay-session Cookie) go
    # into a per-run config overlay, so Deep Eye can get past a 401
    # root page and stay logged in. The overlay is built only after
    # the human approves and is deleted when the run finishes.
    auth = _creds.auth_status(target)
    _auth_headers, _auth_meta = _creds.auth_headers_for(target)
    _has_auth = bool(_auth_headers)
    overlay_config = (out_dir / "config.yaml") if _has_auth else DEEP_EYE_CONFIG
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
                        "Measured (localhost dry run, 2026-11-29): ~867 "
                        "requests for a small 3-page app in 1m42s -- "
                        "hundreds, not millions (Deep Eye is not the "
                        "source of the millions; Nuclei x URLs was). "
                        "Output: unvalidated candidates only -- must pass "
                        "Stage E before any report or fix. A bare-IP target "
                        "is normalised to http:// first (Deep Eye rejects "
                        "scheme-less URLs outright)."
                        + _auth_clause_for(
                            _has_auth, _auth_meta, auth,
                            " Stored auth exists for this target (%s) -- a per-run config overlay carrying the auth headers is built after approval and deleted when the run finishes."
                            % ", ".join(_auth_meta["mechanisms"]),
                            " No stored credentials exist for this target -- this scan runs unauthenticated (a 401 root page stops it at the front door)."))
    # Stage gate (2026-11-27): B needs A done or na.
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    # Phase 3: verified-domain check -- attack traffic only against
    # Target domains, checked against the RUN's authorization set
    # (all scope hosts' classification files -- never a file keyed
    # by the probe target's own host, which fails open: B1).
    # Fail-open when nothing is classified yet.
    _vdom = _verified_domain_check_scope(target, "attack", target)
    if not _vdom["allowed"]:
        return _domain_refusal(stage, tool, target, cmd, _vdom)
    ok_lock, lock_msg = acquire_lock(stage, tool)
    if not ok_lock:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": lock_msg}
    overlay_built = False
    try:
        log_approval(stage, tool, target, cmd, "APPROVED", "human approved")
        # R1: the stage is running from here.
        set_stage_run_status("B", "running")
        # R5: a human-approved budget raise takes effect before the
        # budget checks below.
        if budget_requests:
            _ok_bud, _bud_reason = raise_stage_budget("B", budget_requests)
            if not _ok_bud:
                return {"status": "refused", "stage": stage, "tool": tool,
                        "reason": "budget raise refused: %s" % _bud_reason}
        out_dir.mkdir(parents=True, exist_ok=True)
        if _has_auth:
            try:
                _creds.deepeye_config_overlay(target, DEEP_EYE_CONFIG,
                                              out_dir / "config.yaml")
                overlay_built = True
            except Exception as exc:
                return {"status": "error", "stage": stage, "tool": tool,
                        "reason": "could not build the authenticated Deep Eye config overlay: %s. Refusing to run unauthenticated and pretend otherwise." % exc}
        _t0_de = time.time()
        _over_de = _check_request_budget(stage, tool,
                                         OPT_DEEPEYE_REQUESTS_SMALL, target)
        if _over_de is not None:
            return _over_de
        _over_rb = _check_run_budget("B", OPT_DEEPEYE_REQUESTS_SMALL)
        if _over_rb is not None:
            _over_rb["target"] = target
            return _over_rb
        res = run_cmd(cmd, timeout=3600, cwd=str(DEEP_EYE_DIR))
        _manifest(stage, tool, target, cmd,
                  "ok" if res["ok"] else "failed",
                  wall_time_s=round(time.time() - _t0_de, 1),
                  expected=OPT_DEEPEYE_REQUESTS_SMALL, actual=None,
                  note="Deep Eye measured ~867 requests (small app, localhost dry run); candidates are UNVALIDATED until Stage E. Requests actual: not recorded (Deep Eye reports no request count -- urls crawled/tested below are the tool-reported actuals).")
        # Deep Eye writes reports under ~/tools/deep-eye/reports/
        import glob
        reports = sorted(glob.glob(str(DEEP_EYE_DIR / "reports" / "*.json")),
                         key=os.path.getmtime)
        newest = reports[-1] if reports else ""
        entries = []
        _de_urls_crawled = None
        _de_urls_tested = None
        if newest:
            try:
                raw = json.loads(Path(newest).read_text(encoding="utf-8"))
                items = raw if isinstance(raw, list) else raw.get(
                    "findings", raw.get("vulnerabilities", []))
                if isinstance(raw, dict):
                    _de_urls_crawled = raw.get("urls_crawled")
                    _ps = raw.get("pentest_state") or {}
                    if isinstance(_ps, dict):
                        _de_urls_tested = _ps.get("urls_tested")
                for it in items if isinstance(items, list) else []:
                    if isinstance(it, dict):
                        entries.append(_deepeye_entry(it, target, newest))
            except Exception as exc:
                entries = []
                res["output"] += f"\n[findings parse warning: {exc}]"
        # A7 + item 18: dedupe on import (a re-scan never appends
        # exact duplicates) and drop out-of-scope-host findings /
        # Open-Port findings on non-target ports. The counts are
        # reported, never silent.
        _dup_skipped = 0
        _dropped = []
        if entries:
            entries, _dup_skipped, _dropped = _deepeye_import_filter(
                entries, target)
        if entries:
            append_findings(entries)
        append_run(stage, tool, target, cmd,
                   "ok" if res["ok"] else "failed",
                   f"{len(entries)} candidate findings (unvalidated)",
                   newest)
        # R2/R5: record the observable output and the work done. A
        # budget hit ends the stage complete-at-budget (findings
        # preserved, reason recorded) instead of plain "done".
        _bud = _record_work("B", "requests_sent", OPT_DEEPEYE_REQUESTS_SMALL)
        record_progress("B", {"candidates_emitted": len(entries)})
        # A5: the tool-reported actuals (urls crawled / tested) are
        # recorded on the stage counters -- the manifest entry above
        # already notes that Deep Eye reports no request count.
        if _de_urls_crawled is not None:
            try:
                record_progress("B", {"urls_crawled": int(_de_urls_crawled)})
            except Exception as _h2_exc:
                _note_degraded("deepeye progress write failed (urls_crawled): %s" % _h2_exc)
                pass
        if _de_urls_tested is not None:
            try:
                record_progress("B", {"urls_tested": int(_de_urls_tested)})
            except Exception as _h2_exc:
                _note_degraded("deepeye progress write failed (urls_tested): %s" % _h2_exc)
                pass
        if _bud == "complete-at-budget":
            _end_stage_at_budget("B", "Deep Eye request budget reached")
            return _with_scope_classification(
                {"status": "complete-at-budget", "stage": stage,
                 "tool": tool, "candidates_found": len(entries),
                 "report": newest, "output_tail": res["output"][-2000:],
                 "auth_attached": overlay_built,
                 "duplicates_skipped": _dup_skipped,
                 "out_of_scope_dropped": _dropped,
                 "budget": ("Stage B ended at its request budget; "
                            "findings preserved; raise the budget at "
                            "the gate to run more."),
                 "warning": "All findings are UNVALIDATED until Stage E."},
                _vdom)
        if (res["ok"] and _de_urls_crawled is not None
                and str(_de_urls_crawled).isdigit() and int(_de_urls_crawled) <= 1):
            # 2026-11-30: one URL crawled means no endpoint discovery ran
            # (the 2026-11-29 DVWA run: urls_crawled=1, 23 candidates from a
            # single page). Coverage is unproven, so B stays open.
            set_stage_status("B", "pending",
                             how="deepeye_scan ok for %s but crawled %s URL(s) -- NOT marked done"
                                 % (target, _de_urls_crawled),
                             reason=("Deep Eye crawled %s URL(s): no endpoint "
                                     "discovery ran, so coverage is unproven. "
                                     "Mark B done with a written reason only if "
                                     "the target is genuinely one page." % _de_urls_crawled),
                             run_status="complete-partial")
        elif res["ok"]:
            set_stage_status("B", "done",
                             how="deepeye_scan ok for %s (%d candidates%s)" % (
                                 target, len(entries),
                                 ", authenticated" if overlay_built else ", unauthenticated"))
        else:
            set_stage_run_status("B", "failed",
                                 reason="deepeye_scan failed: %s"
                                        % res["output"][-300:])
        return _with_scope_classification(
            {"status": "ok" if res["ok"] else "failed", "stage": stage,
             "tool": tool, "candidates_found": len(entries),
             "report": newest, "output_tail": res["output"][-2000:],
             "auth_attached": overlay_built,
             "duplicates_skipped": _dup_skipped,
             "out_of_scope_dropped": _dropped,
             "urls_crawled": _de_urls_crawled,
             "urls_tested": _de_urls_tested,
             "warning": "All findings are UNVALIDATED until Stage E."},
            _vdom)
    finally:
        if overlay_built:
            _creds.delete_quietly(out_dir / "config.yaml")
        release_lock()


# ------------------------------------------- the brain (2026-12-01)
# pentagi_sweep (C), strix_validate (E) and shannon_whitebox (D) use the one
# brain (console_brain.py) for their AI step. Planning sends nothing; every
# proposed request is shown with its exact text, and only an approved call with
# its action_id runs, through the gated deterministic_probe or hexstrike_tool.
BRAIN_HEX_TOOLS = {"nuclei", "sqlmap", "dalfox", "ffuf", "gobuster", "nikto",
                   "httpx", "katana", "whatweb", "wafw00f", "arjun", "gau"}
BRAIN_GOAL_C = (
    "Plan the next sweep requests for this target. Cover the parameters and "
    "endpoints listed in DATA that have no tested result yet, across these classes: "
    "SQL injection (error, boolean, time), reflected and stored XSS, command "
    "injection, file inclusion, unrestricted upload, access control. For each test, "
    "one request whose expect marker must appear only if the flaw exists, and one "
    "control request with a benign value (control=true).")
BRAIN_GOAL_E = (
    "For each candidate in DATA, propose the smallest request that proves or refutes "
    "it: same URL and parameter, one request with an expect marker that only the flaw "
    "can produce, and one control request with a benign value (control=true). A "
    "candidate that cannot be tested with one request gets no action.")
BRAIN_GOAL_D = (
    "Read the source excerpts in DATA and list candidate vulnerabilities. Reply with "
    'ONE JSON object: {"candidates":[{"file":"<path as shown>","line":<number or 0>,'
    '"class":"<class>","why":"<one line>"}]}. Propose no requests.')


def _brain_rows(target):
    """Unvalidated candidates for this target (the rows the brain may test)."""
    rows = load_findings()
    if isinstance(rows, dict):
        rows = rows.get("findings", [])
    out = []
    for f in rows or []:
        if not isinstance(f, dict) or not _same_target(str(f.get("target", "")), target):
            continue
        if str(f.get("poc_status", "unvalidated")) == "validated":
            continue
        out.append({"title": str(f.get("finding", ""))[:160],
                    "url": str(f.get("url", ""))[:400],
                    "parameter": str(f.get("parameter", ""))[:80],
                    "severity": str(f.get("severity", ""))[:20],
                    "evidence": str(f.get("evidence", ""))[:300]})
    return out[:40]


def _brain_data(target, rows):
    lines = ["target: %s" % target,
             "unvalidated candidates for this target: %d (first %d shown)"
             % (len(rows), min(len(rows), 40))]
    for i, r in enumerate(rows, 1):
        lines.append("%d. %s | url=%s | parameter=%s | severity=%s | evidence=%s"
                     % (i, r["title"], r["url"], r["parameter"], r["severity"],
                        r["evidence"]))
    return "\n".join(lines)


def _brain_scope(url):
    return target_in_scope(url)


def _brain_reply(stage, tool, target, res):
    base = {"stage": stage, "tool": tool, "target": target}
    if res["status"] != "proposal":
        return dict(base, status=res["status"], reason=res.get("reason", ""),
                    rejected=res.get("rejected", []),
                    note="Planning sent nothing.")
    return dict(base, status="proposal",
                actions=[{"action_id": a["id"], "request": BS.describe(a),
                          "hypothesis": a["hypothesis"], "why": a["why"],
                          "approve_with": "%s(target=%r, approved=True, action_id=%r)"
                                          % (tool, target, a["id"])}
                         for a in res["actions"]],
                rejected=res.get("rejected", []),
                note=("Planning sent nothing. Each action runs only when you approve it "
                      "by calling approve_with. One action per approval."))


def _brain_execute(stage, tool, target, action_id):
    record = BS.load_plan(stage, target)
    item = BS.find_action(record, action_id)
    if item is None:
        return {"status": "refused", "stage": stage, "tool": tool, "target": target,
                "reason": ("action %r is not an open proposal in the saved %s plan for "
                           "this target. Plan first, then approve an id from that plan."
                           % (action_id, stage))}
    act = item["action"]
    if act["kind"] == "probe":
        hdr = "\n".join("%s: %s" % kv for kv in act["headers"].items())
        res = deterministic_probe(target=act["base"], path=act["path"],
                                  method=act["method"], headers=hdr, body=act["body"],
                                  stage=stage, approved=True, expect=act["expect"])
    else:
        res = hexstrike_tool(tool=act["tool"], target=act["target"],
                             extra_args=act["extra_args"], approved=True, stage=stage)
    st = str(res.get("status", "?"))
    outcome = ("executed" if st in ("ok", "confirmed", "not-confirmed", "complete",
                                    "complete-at-budget", "complete-partial")
               else "refused" if st == "refused" else "failed")
    BS.set_action_status(stage, target, action_id, outcome, note=st)
    return {"status": "executed" if outcome == "executed" else outcome,
            "stage": stage, "tool": tool, "target": target, "action_id": action_id,
            "request": BS.describe(act), "gate_status": st, "result": res}


def _brain_entry(stage, tool, target, approved, action_id, goal):
    """Shared entry for the brain-wired tools. Order: scope, then (approved) the
    stage gate and a saved action id, or (not approved) the domain check and a plan.
    Planning sends nothing; execution goes only through the gated tools."""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if approved:
        gate = _check_stage_gate(stage, tool, target,
                                 "brain execute (action_id=%s)" % (action_id or "-"))
        if gate is not None:
            return gate
        if not action_id:
            return {"status": "refused", "stage": stage, "tool": tool, "target": target,
                    "reason": ("approved=true needs an action_id from a saved plan. "
                               "Plan first with approved=false, then approve one action.")}
        return _brain_execute(stage, tool, target, action_id)
    vdom = _verified_domain_check_scope(target, "attack", target)
    if not vdom["allowed"]:
        return _domain_refusal(stage, tool, target, "brain plan", vdom)
    rows = _brain_rows(target)
    res = BS.plan(stage, tool, target, goal, _brain_data(target, rows),
                  _brain_scope, BRAIN_HEX_TOOLS)
    return _brain_reply(stage, tool, target, res)


def _brain_sweep_impl(target: str, approved: bool = False, action_id: str = "") -> dict:
    """The console-brain sweep (2026-12-01). Kept as a helper: the stage C tool is
    pentagi_sweep (PentAGI), this path is the brain's planner and gated probes."""
    return _brain_entry("C", "pentagi_sweep", target, approved, action_id, BRAIN_GOAL_C)


# ------------------------------------------------ PentAGI stage C (2026-12-01)
# PentAGI runs the flow in its own containers; its agents use the claude-code
# provider (subscription login). The API is local (127.0.0.1) and authenticated
# with the token in .pentagi-token.env, which is read here and never printed.
PENTAGI_PROVIDER = "claude-code"
PENTAGI_FLOW_TIMEOUT_S = 900
PENTAGI_POLL_S = 15
PENTAGI_TOKEN_FILE = PIPELINE_DIR / ".pentagi-token.env"


def _pentagi_token():
    try:
        for line in PENTAGI_TOKEN_FILE.read_text().splitlines():
            if line.startswith("PENTAGI_API_TOKEN="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def _pentagi_gql(query, variables=None, timeout=60):
    import ssl
    import urllib.request
    tok = _pentagi_token()
    if not tok:
        raise RuntimeError("PentAGI API token is missing from .pentagi-token.env")
    body = json.dumps({"query": query, "variables": variables or {}}).encode()
    req = urllib.request.Request(
        "https://127.0.0.1:%d/api/v1/graphql" % PORTS["pentagi_ui_api"],
        data=body, method="POST",
        headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
    # Localhost only: PentAGI serves a self-signed certificate on 127.0.0.1.
    ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        data = json.loads(r.read().decode())
    if data.get("errors"):
        raise RuntimeError(str(data["errors"][0].get("message", "graphql error"))[:300])
    return data.get("data") or {}


def _pentagi_prompt(target):
    return (
        "You run the generalist web-sweep stage for this authorized target only: %s. "
        "Do not contact any other host. Test the target's visible inputs and endpoints "
        "for SQL injection, reflected and stored XSS, command injection, file inclusion, "
        "unrestricted upload and access control. Use one small, benign request per test "
        "and a control request. Do not write files. For every issue you find, put one "
        "JSON object per issue inside a single block exactly like this:\n"
        "<<findings-json>>{\"findings\":[{\"stage\":\"C\",\"tool\":\"pentagi_sweep\","
        "\"target\":\"%s\",\"finding\":\"...\",\"severity\":\"critical|high|medium|low|info\","
        "\"cve_cwe\":\"CWE-...\",\"poc_status\":\"unvalidated\",\"evidence\":\"...\"}]}"
        "<</findings-json>>\nEvery finding is an unvalidated candidate. Say so in the evidence."
        % (target, target))


def _pentagi_flow_snapshot(fid):
    """Read-only: the flow's status, task results and message results."""
    fid = int(fid)
    flow = (_pentagi_gql("{ flow(flowId: %d) { id status } }" % fid).get("flow") or {})
    tasks = _pentagi_gql("{ tasks(flowId: %d) { id status result } }" % fid).get("tasks") or []
    msgs = _pentagi_gql("{ messageLogs(flowId: %d) { type message result } }" % fid).get("messageLogs") or []
    texts = [str(t.get("result") or "") for t in tasks if t.get("result")]
    texts += [str(m.get("result") or "") for m in msgs if m.get("result")]
    return {"flow_id": str(fid), "flow_status": flow.get("status", "unknown"),
            "output": "\n\n".join(texts)[-20000:]}


def _pentagi_run(target):
    data = _pentagi_gql(
        "mutation($p: String!, $i: String!) { createFlow(modelProvider: $p, input: $i) { id status } }",
        {"p": PENTAGI_PROVIDER, "i": _pentagi_prompt(target)}, timeout=120)
    fid = str((data.get("createFlow") or {}).get("id", ""))
    if not fid:
        raise RuntimeError("PentAGI did not return a flow id")
    deadline = time.time() + PENTAGI_FLOW_TIMEOUT_S
    snap = _pentagi_flow_snapshot(fid)
    while snap["flow_status"] in ("created", "running", "waiting") and time.time() < deadline:
        time.sleep(PENTAGI_POLL_S)
        snap = _pentagi_flow_snapshot(fid)
    done = snap["flow_status"] not in ("created", "running", "waiting")
    return {"status": "complete" if done else "running", "flow_id": fid,
            "flow_status": snap["flow_status"], "output": snap["output"],
            "note": ("Print the findings envelope from output; findings stay UNVALIDATED."
                     if done else
                     "Still running after %d s. Check with pentagi_sweep(target, action_id='flow:%s')."
                     % (PENTAGI_FLOW_TIMEOUT_S, fid))}


@mcp.tool()
def pentagi_sweep(target: str, approved: bool = False, action_id: str = "") -> dict:
    """Stage C -- PentAGI generalist sweep (headless claude-code provider). Without
    approved: a proposal with the exact request, scope and PentAGI status; nothing is
    sent. With approved=true: PentAGI runs one flow for this target and returns the
    agent output. Findings are UNVALIDATED candidates to print in the findings envelope.
    action_id='flow:<id>' reads an earlier flow's status and output (read-only)."""
    _record_client()
    stage, tool = "C", "pentagi_sweep"
    if action_id.startswith("flow:"):
        try:
            return dict(_pentagi_flow_snapshot(action_id[5:]), stage=stage, tool=tool, target=target)
        except Exception as exc:
            return {"status": "failed", "stage": stage, "tool": tool,
                    "reason": str(exc)[:300]}
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if approved:
        gate = _check_stage_gate(stage, tool, target, "pentagi flow (approved)")
        if gate is not None:
            return gate
    vdom = _verified_domain_check_scope(target, "attack", target)
    if not vdom["allowed"]:
        return _domain_refusal(stage, tool, target, "pentagi flow", vdom)
    api = live_service_status()["pentagi_api"]
    if api["state"] != "up":
        return {"status": "unavailable", "stage": stage, "tool": tool, "target": target,
                "reason": ("PentAGI API is not answering (%s). Start it: "
                           "cd ~/tools/pentagi && docker compose up -d" % api["detail"])}
    cmd = "PentAGI flow (modelProvider=%s) for %s" % (PENTAGI_PROVIDER, target)
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "PentAGI runs one agent flow against this target through the "
                        "claude-code provider on the owner's login. Output is UNVALIDATED "
                        "candidates. PentAGI API: up.")
    try:
        out = _pentagi_run(target)
    except Exception as exc:
        log_approval(stage, tool, target, cmd, "FAILED", str(exc)[:200])
        return {"status": "failed", "stage": stage, "tool": tool, "target": target,
                "reason": str(exc)[:300]}
    log_approval(stage, tool, target, cmd, "EXECUTED",
                 "flow %s %s" % (out["flow_id"], out["flow_status"]))
    return dict(out, stage=stage, tool=tool, target=target)


def _brain_strix_impl(target: str, approved: bool = False, action_id: str = "") -> dict:
    """The console-brain proof planner (2026-12-01), kept as a helper. The stage E tool
    is strix_validate (Strix, headless claude-code backend)."""
    return _brain_entry("E", "strix_validate", target, approved, action_id, BRAIN_GOAL_E)


# ------------------------------------------------ Strix stage E (2026-12-01)
# STRIX_LLM=claude-code/ (no model name): the claude backend then passes no --model,
# so the model is the one picked with /model in the console. Strix runs in its own
# Docker sandbox. Output is read from strix_runs/<run>/vulnerabilities.json.
STRIX_BUDGET_USD = "5"
STRIX_TIMEOUT_S = 3600
STRIX_RUNS_DIR = PIPELINE_DIR / "runs" / "strix"
CLAUDE_CREDENTIALS = HOME / ".claude" / ".credentials.json"


def _strix_instruction(target, rows):
    lines = ["Validate ONLY these unvalidated candidates on the target %s. For each one, "
             "prove or refute it with one benign request and one control request. A candidate "
             "is proven only when the flaw's own marker appears and the control does not. "
             "Report each proven issue with its request and evidence. Do not test any other host."
             % target]
    for i, r in enumerate(rows, 1):
        lines.append("%d. %s | url=%s | parameter=%s | severity=%s"
                     % (i, r["title"], r["url"], r["parameter"], r["severity"]))
    return "\n".join(lines)


@mcp.tool()
def strix_validate(target: str, approved: bool = False, action_id: str = "") -> dict:
    """Stage E -- Strix validates this target's unvalidated candidates (headless claude-code
    backend; the model is the console's /model choice). Without approved: a proposal with
    the exact command, scope and candidates; nothing runs. With approved=true: one sandboxed
    quick Strix run; only findings Strix proves in its own vulnerabilities.json are marked
    validated. action_id='run:<name>' imports an earlier run's output (read-only)."""
    _record_client()
    stage, tool = "E", "strix_validate"
    if action_id.startswith("run:"):
        run_dir = STRIX_RUNS_DIR / action_id[4:]
        return dict(import_strix_run(run_dir, target), stage=stage, tool=tool, target=target)
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if approved:
        # Stage order first: an approved run is refused before anything else when an
        # earlier stage is still pending (the gate names the missing stages).
        gate = _check_stage_gate(stage, tool, target, "strix run (approved)")
        if gate is not None:
            return gate
    vdom = _verified_domain_check_scope(target, "attack", target)
    if not vdom["allowed"]:
        return _domain_refusal(stage, tool, target, "strix run", vdom)
    if not STRIX_BIN.exists():
        return {"status": "unavailable", "stage": stage, "tool": tool, "target": target,
                "reason": "Strix is not installed at %s" % STRIX_BIN}
    if not CLAUDE_CREDENTIALS.is_file():
        return {"status": "unavailable", "stage": stage, "tool": tool, "target": target,
                "reason": "no Claude login on this machine: run `claude` and /login first"}
    rows = _brain_rows(target)
    if not rows:
        return {"status": "refused", "stage": stage, "tool": tool, "target": target,
                "reason": "no unvalidated candidates for this target. Run stage B or C first."}
    cmd = ("STRIX_LLM=claude-code/ strix -n -t %s -m quick --max-budget %s "
           "--instruction <%d candidates>" % (target, STRIX_BUDGET_USD, len(rows)))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Strix runs one sandboxed quick validation of %d candidate(s) on this "
                        "target, model = your /model choice. Only issues Strix proves are marked "
                        "validated; the rest stay unvalidated." % len(rows))
    from console_brain import child_env
    run_dir = STRIX_RUNS_DIR / time.strftime("run-%Y%m%dT%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    env = child_env()
    env["STRIX_LLM"] = "claude-code/"
    args = [str(STRIX_BIN), "-n", "-t", target, "-m", "quick",
            "--max-budget", STRIX_BUDGET_USD, "--instruction", _strix_instruction(target, rows)]
    try:
        proc = subprocess.run(args, cwd=str(run_dir), env=env, capture_output=True,
                              text=True, timeout=STRIX_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        log_approval(stage, tool, target, cmd, "FAILED", "timed out after %d s" % STRIX_TIMEOUT_S)
        return {"status": "failed", "stage": stage, "tool": tool, "target": target,
                "reason": "Strix did not finish in %d s. Import its output later with "
                          "strix_validate(target, action_id='run:%s')." % (STRIX_TIMEOUT_S, run_dir.name)}
    outs = sorted((run_dir / "strix_runs").glob("*")) if (run_dir / "strix_runs").exists() else []
    result = import_strix_run(outs[-1], target) if outs else {
        "validated": [], "matched": 0, "appended": 0,
        "reason": "Strix wrote no strix_runs output (exit %s)" % proc.returncode}
    log_approval(stage, tool, target, cmd, "EXECUTED",
                 "exit %s; validated %d" % (proc.returncode, len(result.get("validated", []))))
    return dict(result, stage=stage, tool=tool, target=target, run=run_dir.name,
                exit_code=proc.returncode)


def _brain_shannon_impl(target: str, source_dir: str = "", approved: bool = False) -> dict:
    """The console-brain source review (2026-12-01), kept as a helper. The stage D tool is
    shannon_whitebox (Shannon, headless claude-code executor)."""
    stage, tool = "D", "shannon_whitebox"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if not source_dir:
        return {"status": "not-applicable", "stage": stage, "tool": tool, "target": target,
                "reason": "D needs the application's source directory and a staging URL in scope."}
    res = BS.review_source(stage, tool, target, source_dir, BRAIN_GOAL_D)
    return dict(res, stage=stage, tool=tool, target=target)


# ------------------------------------------------ Shannon stage D (2026-12-01)
# One Shannon run per approval: its own Temporal task queue and workflow, started in the
# background under Node 22. Results are read from <repo>/.shannon/deliverables after it
# finishes, and every item stays an UNVALIDATED candidate for stage E.
SHANNON_DIR = HOME / "tools" / "shannon"
SHANNON_NODE = HOME / ".local" / "node22" / "bin" / "node"
SHANNON_WORKER = SHANNON_DIR / "apps" / "worker" / "dist" / "temporal" / "worker.js"
SHANNON_RUNS_DIR = PIPELINE_DIR / "runs" / "shannon"
SHANNON_DELIVERABLES = ".shannon/deliverables"


def _pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError):
        return False


def _shannon_status(name, target):
    run_dir = SHANNON_RUNS_DIR / name
    try:
        meta = json.loads((run_dir / "meta.json").read_text())
    except (OSError, ValueError):
        return {"status": "refused", "reason": "no Shannon run named %s" % name}
    running = _pid_alive(meta.get("pid", 0))
    out = {"stage": "D", "tool": "shannon_whitebox", "target": target, "run": name,
           "status": "running" if running else "complete"}
    if running:
        out["note"] = "Shannon is still running. Check again later with action_id='run:%s'." % name
        return out
    dlv = Path(meta["repo"]) / SHANNON_DELIVERABLES
    items, total = [], 0
    if dlv.is_dir():
        for f in sorted(dlv.rglob("*")):
            if not f.is_file() or total > 40000:
                continue
            try:
                text = f.read_text(errors="replace")[:6000]
            except OSError:
                continue
            total += len(text)
            items.append({"file": str(f.relative_to(dlv)), "text": text})
    out["deliverables"] = items
    out["note"] = ("Candidates are UNVALIDATED. Print any findings in the findings envelope and "
                   "prove each in stage E before any report." if items else
                   "Shannon produced no deliverables. Check the run log: %s" % meta.get("log", ""))
    return out


@mcp.tool()
def shannon_whitebox(target: str, source_dir: str = "", approved: bool = False,
                     action_id: str = "") -> dict:
    """Stage D -- Shannon white-box run on the application source (headless claude-code
    executor). D needs source_dir (the repo) and the staging URL in scope; without
    source_dir D is N/A. Without approved: a proposal with the exact command; nothing runs.
    With approved=true: one Shannon run in the background. action_id='run:<name>' reads a
    run's status and its deliverables (read-only). Deliverables are UNVALIDATED candidates."""
    _record_client()
    stage, tool = "D", "shannon_whitebox"
    if action_id.startswith("run:"):
        return _shannon_status(action_id[4:], target)
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    if not source_dir:
        return {"status": "not-applicable", "stage": stage, "tool": tool, "target": target,
                "reason": ("D needs the application's source directory (source_dir) and a "
                           "staging URL in scope. Neither was given, so D is N/A for this "
                           "target. Nothing ran.")}
    src = Path(source_dir)
    if not src.is_dir():
        return {"status": "refused", "stage": stage, "tool": tool, "target": target,
                "reason": "source_dir is not a directory: %s" % source_dir}
    if not (SHANNON_WORKER.exists() and SHANNON_NODE.exists()):
        return {"status": "unavailable", "stage": stage, "tool": tool, "target": target,
                "reason": "Shannon worker or Node 22 is missing (%s, %s)" % (SHANNON_WORKER, SHANNON_NODE)}
    tmp = live_service_status()["shannon_temporal"]
    if tmp["state"] != "up":
        return {"status": "unavailable", "stage": stage, "tool": tool, "target": target,
                "reason": "Temporal is not answering (%s). Start it: docker start shannon-temporal" % tmp["detail"]}
    if approved:
        gate = _check_stage_gate(stage, tool, target, "shannon run (approved)")
        if gate is not None:
            return gate
    vdom = _verified_domain_check_scope(target, "attack", target)
    if not vdom["allowed"]:
        return _domain_refusal(stage, tool, target, "shannon run", vdom)
    tq = time.strftime("verdict-d-%Y%m%dT%H%M%S")
    cmd = ("node %s %s %s --task-queue %s --workflow-id %s"
           % (SHANNON_WORKER.name, target, src, tq, tq))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Shannon runs one white-box pass on %s with the source at %s, on "
                        "the claude-code executor (your login and /model). Output is "
                        "UNVALIDATED candidates for stage E." % (target, src))
    from console_brain import child_env
    run_dir = SHANNON_RUNS_DIR / time.strftime("run-%Y%m%dT%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    log = run_dir / "shannon.log"
    env = child_env()
    env["TEMPORAL_ADDRESS"] = "127.0.0.1:7233"
    with open(log, "ab") as fh:
        proc = subprocess.Popen(
            [str(SHANNON_NODE), str(SHANNON_WORKER), target, str(src),
             "--task-queue", tq, "--workflow-id", tq],
            cwd=str(SHANNON_DIR / "apps" / "worker"), env=env,
            stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)
    (run_dir / "meta.json").write_text(json.dumps(
        {"pid": proc.pid, "repo": str(src), "target": target, "task_queue": tq,
         "log": str(log), "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, indent=1))
    log_approval(stage, tool, target, cmd, "EXECUTED", "run %s pid %s" % (run_dir.name, proc.pid))
    return {"status": "started", "stage": stage, "tool": tool, "target": target,
            "run": run_dir.name, "log": str(log),
            "note": "Shannon is running in the background. Check with "
                    "shannon_whitebox(target, action_id='run:%s')." % run_dir.name}
def _norm_target_key(target: str) -> str:
    """Target identity for matching: scheme + trailing slash stripped,
    lowercased. 'http://203.0.113.10' and '203.0.113.10' are the same."""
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
@_lifecycle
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
    # WS-VALID S4 (#24): the PoC policy is a refusal gate. A batch with a PoC that
    # breaks the policy is refused as a whole, before anything is written.
    _policy_bad = []
    for _e in entries:
        if isinstance(_e, dict) and _e.get("poc") is not None:
            _pc = _dv.poc_policy_check(_e.get("poc"))
            if not _pc.get("ok"):
                _policy_bad.append("%s: %s" % (_e.get("title", "?"),
                                              "; ".join(_pc.get("reasons") or ["refused"])))
    if _policy_bad:
        return {"status": "refused", "stage": stage, "tool": tool, "target": target,
                "code": "poc-policy-refused",
                "reason": ("PoC policy (#24) refused %d entr%s; nothing was written: %s"
                           % (len(_policy_bad), "y" if len(_policy_bad) == 1 else "ies",
                              " | ".join(_policy_bad)[:800]))}
    matched, appended, rejected = _process_validated_entries(
        entries, target, findings)
    _must_save_findings(data)
    summary = (f"imported {len(matched) + len(appended)} validated "
               f"({len(matched)} matched, {len(appended)} new), "
               f"{len(rejected)} rejected (no evidence)")
    append_run(stage, tool, target, command, "ok", summary, "")
    # R2: record the validation output against Stage E (the import
    # tool records its runs as stage "V"; the counters belong to E).
    record_progress("E", {"poc_attempts": len(entries),
                          "validator_verdicts": len(matched) + len(appended) + len(rejected),
                          "findings_validated": len(matched) + len(appended)})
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
@_lifecycle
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
@_lifecycle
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
@_lifecycle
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
               if _same_target(str(f.get("target", "")), target)]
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
            _must_save_findings(data)
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "human approved console-driven triage")
    summary = ("triage %s: %d findings (%d validated, %d unvalidated), "
               "%d duplicate groups, %d thin entries, %d verdicts "
               "applied, %d rejected"
               % (target, analysis["total"], analysis["validated"],
                  analysis["unvalidated"], len(duplicate_groups),
                  len(thin), len(applied), len(rejected)))
    append_run(stage, tool, target, cmd, "ok", summary, "")
    # R2: record the triage output.
    record_progress("F", {"findings_triaged": analysis["total"],
                          "verdicts_applied": len(applied)})
    return {"status": "ok", "stage": stage, "tool": tool,
            "analysis": analysis, "applied": applied,
            "rejected": rejected,
            "record_completion": ("When triage is complete, call "
                                  "mark_stage_done(stage='F', "
                                  "approved=true) after the human "
                                  "approves.")}


@mcp.tool()
@_lifecycle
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
               if _same_target(str(f.get("target", "")), target)]
    matches = [f for f in entries
               if (f.get("vuln_id", "") or _candidate_vuln_id(f)) == finding]
    if not matches:
        matches = [f for f in entries
                   if finding.lower() in str(f.get("finding", "")).lower()]
    # Identical-title rows for the same target are duplicates of one finding
    # (triage records them as duplicate groups and never deletes them). The
    # earliest-recorded row is the canonical one for the draft.
    if len(matches) > 1 and len({str(m.get("finding", "")).strip().lower()
                                 for m in matches}) == 1:
        matches = matches[:1]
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
    # R2: record the fix-PR output.
    bump_progress("G", {"fixprs_drafted": 1})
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


# BUG-1 (2026-11-29 dry-run fix, CRITICAL): hexstrike_tool passed
# the target as a bare positional argument, which nuclei and httpx
# (and several other wrapped tools) IGNORE -- the sweep was a no-op
# that still recorded ~15,000 estimated requests against the stage
# budget (phantom budget consumption). Live proof on the fixture:
# nuclei bare positional, 60 s -> 0 fixture requests; nuclei
# -u http://127.0.0.1:18080, 60 s -> +775 requests. Each tool gets
# the target the way THAT tool takes it; tools whose target really
# is positional (nmap, masscan, whatweb, wafw00f, testssl.sh) keep
# the bare positional. When extra_args already carries the target
# (or the tool's target flag), nothing is added twice.
_TOOL_TARGET_ARGS = {
    # tool: (flag, value-kind) -- value-kind "url" (the full target
    # URL), "host" (target host only), "hostport" (host:port).
    "nuclei": ("-u", "url"),
    "httpx": ("-u", "url"),
    "katana": ("-u", "url"),
    "sqlmap": ("-u", "url"),
    "gobuster": ("-u", "url"),
    "ffuf": ("-u", "url-fuzz"),
    "nikto": ("-h", "url"),
    "subfinder": ("-d", "host"),
    "amass": ("-d", "host"),
    "rustscan": ("-a", "host"),
    "wpscan": ("--url", "url"),
    "arjun": ("-u", "url"),
    "graphql-cop": ("-t", "url"),
    "openssl": ("-connect", "hostport"),
    # Positional-target tools (bare positional is correct):
    # nmap, masscan, whatweb, wafw00f, testssl.sh.
}


def _quote_target_in(arg, target):
    """The target is one shell word: quote it wherever it appears in a command
    string, so the & ? = of a query string are inert."""
    if target and arg and target in arg:
        return arg.replace(target, shlex.quote(target))
    return arg


def _tool_target_arg(tool: str, target: str, extra_args: str = "") -> str:
    return _quote_target_in(_tool_target_arg_raw(tool, target, extra_args), target)


def _tool_target_arg_raw(tool: str, target: str, extra_args: str = "") -> str:
    """The target argument for one HexStrike tool (BUG-1). Returns
    "" when the tool takes a bare positional target (nmap, masscan,
    whatweb, wafw00f, testssl.sh), or when extra_args already
    carries the target / the tool's target flag (an explicit flag
    from the console always wins -- never duplicated). Otherwise
    returns e.g. "-u http://127.0.0.1:18080".
    dalfox is special: it takes a subcommand -- `dalfox url <target>`
    -- so this returns "url <target>" (positional after the url
    subcommand, which IS how dalfox takes it)."""
    args = extra_args or ""
    if target and target in args:
        return ""
    if tool == "gau":
        # 2026-11-30 (lightweight plan 3b): gau takes a bare host, as a positional.
        _gh = urllib.parse.urlsplit(_norm_url(target)).hostname or ""
        return _gh if (_gh and _gh not in args) else ""
    spec = _TOOL_TARGET_ARGS.get(tool)
    if spec is None:
        return ""
    flag, kind = spec
    # An explicit target flag already present wins.
    if re.search(r"(?:^|\s)" + re.escape(flag) + r"(?:\s|=|$)", args):
        return ""
    # amass needs its subcommand: `amass enum -d <domain>`. A bare
    # `amass -d` errors -- loudly, not silently -- but the correct
    # invocation is cheap to build when no mode was given.
    if tool == "amass" and not re.search(
            r"(?:^|\s)enum(?:\s|$)", args):
        parts = urllib.parse.urlsplit(_norm_url(target))
        host = parts.hostname or ""
        return "enum -d %s" % host if host else ""
    if kind == "url":
        return "%s %s" % (flag, target)
    if kind == "url-fuzz":
        # ffuf needs the FUZZ keyword in the URL.
        return "%s %s" % (flag, target.rstrip("/") + "/FUZZ")
    parts = urllib.parse.urlsplit(_norm_url(target))
    host = parts.hostname or ""
    if kind == "host":
        return "%s %s" % (flag, host) if host else ""
    if kind == "hostport":
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return "%s %s:%d" % (flag, host, port) if host else ""
    return ""


def _dalfox_target_arg(target: str, extra_args: str = "") -> str:
    return _quote_target_in(_dalfox_target_arg_raw(target, extra_args), target)


def _dalfox_target_arg_raw(target: str, extra_args: str = "") -> str:
    """dalfox takes `dalfox url <target>` (subcommand + positional).
    Returns "url <target>" when extra_args names no dalfox mode,
    "<target>" when it already has a mode (url/file/pipe/...), and
    "" when the target is already present."""
    args = extra_args or ""
    if target and target in args:
        return ""
    modes = ("url", "file", "pipe", "sxss", "server")
    if re.search(r"(?:^|\s)(" + "|".join(modes) + r")(?:\s|$)", args):
        return target
    return "url %s" % target


def _nuclei_leaf_text(obj) -> str:
    """Every string leaf of a HexStrike reply, joined by newlines (stdout and
    stderr arrive under different keys, possibly nested)."""
    out = []

    def walk(o):
        if isinstance(o, str):
            out.append(o)
        elif isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return "\n".join(out)


def _parse_nuclei_stats(result):
    """P7 (2026-11-29): nuclei's own executed-work measure, from the JSON stats
    lines printed by `-stats-json` (verified on nuclei v3.11.1):
      {"duration", "errors", "hosts", "matched", "percent", "requests",
       "rps", "startedAt", "templates", "total"}
    `total` is the planned request count and `requests` the completed count.
    The LAST stats line is the run's final state. Returns
    {requests_planned, requests_completed, executed_percent} or None when the
    output has no stats line -- coverage is then unmeasured, never assumed."""
    text = result if isinstance(result, str) else _nuclei_leaf_text(result)
    last = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not (line.startswith("{") and line.endswith("}")
                and '"total"' in line and '"requests"' in line):
            continue
        try:
            obj = json.loads(line)
            total = int(str(obj.get("total", "")).replace(",", ""))
            done = int(str(obj.get("requests", "")).replace(",", ""))
        except Exception:
            continue
        last = {"requests_planned": total,
                "requests_completed": done,
                "executed_percent": round(100.0 * done / total, 2)
                if total > 0 else 0.0}
    return last


def _parse_templates_loaded(result) -> int | None:
    """Measured templates-run for a nuclei result (BUG-1 / A4): the
    templates-loaded line from nuclei's own output. nuclei v3.11.1
    prints "[INF] Templates loaded for current scan: N" (older
    versions printed "Templates loaded: N") -- match both, and
    search the whole result (stdout + stderr are separate keys in
    the HexStrike reply; the [INF] lines go to stderr). None when
    the output carries no such line (not a nuclei run, or an older
    output shape) -- never guessed."""
    try:
        text = result if isinstance(result, str) else json.dumps(result)
    except Exception:
        return None
    m = re.search(r"Templates loaded for current scan:\s*([\d,]+)",
                  text or "")
    if not m:
        m = re.search(r"Templates loaded:\s*([\d,]+)", text or "")
    if m:
        try:
            return int(m.group(1).replace(",", ""))
        except Exception:
            return None
    # 2026-11-30 fix: `-silent` suppresses the [INF] "Templates loaded"
    # line, which left every silent sweep unmeasured (0 templates). The
    # -stats-json lines still carry the executed template count in their
    # "templates" field, so use that when the INF line is absent.
    raw = result if isinstance(result, str) else _nuclei_leaf_text(result)
    found = None
    for line in (raw or "").splitlines():
        s = line.strip()
        if s.startswith("{") and '"templates"' in s:
            ms = re.search(r'"templates":\s*"?([\d,]+)"?', s)
            if ms:
                found = ms.group(1)
    if found is None:
        return None
    try:
        return int(found.replace(",", ""))
    except Exception:
        return None


# B5 (2026-12-01): a HexStrike sub-tool's normal exit codes. Any other return
# code is a failed run, not coverage. dalfox exits 1 when it reported findings;
# wpscan exits 5 when it found a vulnerable component.
_HEX_OK_RC = {"dalfox": {0, 1}, "wpscan": {0, 5}}


def _hexstrike_failure(tool, result):
    """Why a HexStrike reply is a failed run, or None when it ran to a normal
    end (2026-12-01, B5). Until now every reply was logged and returned as
    "ok", so a failed sweep counted as a successful one. A failed run is not
    coverage and must not reach the stage counters."""
    if not isinstance(result, dict):
        return "HexStrike returned no structured result"
    inner = result.get("result") if isinstance(result.get("result"), dict) else result
    if result.get("success") is False or (
            isinstance(inner, dict) and inner.get("success") is False):
        return "HexStrike reported success=false"
    if isinstance(inner, dict) and inner.get("timed_out"):
        return "the command timed out on the HexStrike server"
    rc = inner.get("return_code") if isinstance(inner, dict) else None
    normal = _HEX_OK_RC.get(tool, {0})
    if rc is not None and rc not in normal:
        return "%s exited with return code %s (its normal exits: %s)" % (
            tool, rc, sorted(normal))
    return None


def _tool_measure(tool, result, target="", attached=None):
    """Per-tool execution measure for a sweep call without nuclei stats
    (2026-11-30, generic: any target, any tool).
    A session is REQUIRED only when the target has stored auth material. For
    a target that needs it, a run that did not attach it is not coverage: an
    unauthenticated sqlmap run tests the login page. A public target has no
    stored auth, so the same run counts.
      * sqlmap  -> the number of injection tests it executed (its
                   "testing '...'" lines);
      * dalfox  -> the run completed (exit 0);
      * nuclei  -> its "Scan completed in" line (the planned-request total is
                   only an upper bound; a finished scan is complete coverage).
    Anything else returns None, so the Stage C gate records it as an
    unmeasured shortfall."""
    if not isinstance(result, dict):
        return None
    inner = result.get("result") if isinstance(result.get("result"), dict) else result
    rc = inner.get("return_code") if isinstance(inner, dict) else None
    # 2026-12-01 (C3): the caller passes whether the wrapper attached auth. The
    # raw HexStrike reply never carries auth_attached, so reading it from the
    # reply alone counted every authenticated run as unauthenticated.
    attached = result.get("auth_attached") if attached is None else attached
    text = _nuclei_leaf_text(result) or ""
    tool = (tool or "").lower()
    try:
        required = bool(target) and bool(_creds.auth_headers_for(target)[0])
    except Exception:
        required = False
    if required and attached is not True:
        return None
    if tool == "sqlmap":
        n = len(re.findall(r"testing '", text))
        if n > 0 and rc in (0, None):
            return {"kind": "sqlmap-tests", "tests_run": n,
                    "auth_attached": bool(attached)}
        return None
    if tool == "dalfox":
        # dalfox exits 0 when clean and 1 when it reported findings; both
        # mean the scan ran to its end.
        if rc in (0, 1):
            return {"kind": "dalfox-completed", "exit_code": rc,
                    "auth_attached": bool(attached)}
    if tool == "nuclei":
        # A finished nuclei scan is complete coverage even when requests <
        # total (its -stats-json "total" is only an upper bound). The finish
        # is seen two ways: its "Scan completed in" line, or a normal exit
        # (return code 0, not timed out, not partial). Either alone is used,
        # because HexStrike can truncate a long stderr and lose the line.
        # A host that nuclei marked unresponsive during the run is a real
        # coverage gap, so that run stays a shortfall.
        timed_out = bool(inner.get("timed_out")) if isinstance(inner, dict) else False
        partial = bool(inner.get("partial_results")) if isinstance(inner, dict) else False
        finished = bool(re.search(r"Scan completed in", text)) or (
            rc == 0 and not timed_out and not partial)
        # Only the SCOPE TARGET's own host:port going unresponsive is a gap.
        # Templates also probe other ports on the same host (closed ports are
        # skipped normally), and those skips say nothing about the target.
        _sp = urllib.parse.urlsplit(_norm_url(target or ""))
        _port = _sp.port or (443 if _sp.scheme == "https" else 80)
        _hp = "%s:%s" % (_sp.hostname or "", _port)
        unresponsive = bool(_sp.hostname) and (
            "Skipped %s from target list as found unresponsive" % _hp in text)
        if finished and not unresponsive:
            return {"kind": "nuclei-completed", "auth_attached": bool(attached)}
    # C2 (2026-12-01): every other sweep sub-tool is measured by its own clean
    # exit: the return code is one of its normal exits (_HEX_OK_RC), the run did
    # not time out and returned no partial results. Without this, ffuf, gobuster,
    # httpx, katana, nikto and the rest could never count toward Stage C.
    if tool and tool not in ("nuclei", "sqlmap", "dalfox") and isinstance(inner, dict):
        if (rc in _HEX_OK_RC.get(tool, {0}) and not inner.get("timed_out")
                and not inner.get("partial_results")):
            return {"kind": tool + "-completed", "exit_code": rc,
                    "auth_attached": bool(attached)}
    return None


def _no_measure_reason(tool, result, target="", attached=None):
    """Why a sweep row has no execution measure (2026-11-30). Recorded on the
    manifest row so a Stage C shortfall says what was missing, for any target."""
    if not isinstance(result, dict):
        return "no structured result from the tool"
    inner = result.get("result") if isinstance(result.get("result"), dict) else result
    rc = inner.get("return_code") if isinstance(inner, dict) else None
    text = _nuclei_leaf_text(result) or ""
    tool = (tool or "").lower()
    try:
        required = bool(target) and bool(_creds.auth_headers_for(target)[0])
    except Exception:
        required = False
    _att = result.get("auth_attached") if attached is None else attached
    if required and _att is not True:
        return ("the target has stored auth but this run did not attach it "
                "(auth_attached=%s, auth_channel=%s)"
                % (_att, result.get("auth_channel")))
    if tool == "nuclei":
        if "found unresponsive" in text and "Scan completed" not in text:
            return "nuclei reported the scope target unresponsive and did not finish"
        return ("nuclei did not report a finished scan (return_code=%s, "
                "timed_out=%s, partial_results=%s)"
                % (rc, inner.get("timed_out") if isinstance(inner, dict) else None,
                   inner.get("partial_results") if isinstance(inner, dict) else None))
    if tool == "sqlmap":
        return "sqlmap reported no injection tests (return_code=%s)" % rc
    if tool == "dalfox":
        return "dalfox did not exit cleanly (return_code=%s)" % rc
    return "no execution measure is defined for tool %s" % tool


@mcp.tool()
@_lifecycle
def hexstrike_tool(tool: str, target: str, extra_args: str = "",
                   approved: bool = False, stage: str = "",
                   budget_requests: int = 0) -> dict:
    """Pass-through to the HexStrike MCP server (port from ports.json)
    for raw calls (nmap, nuclei, sqlmap, gobuster, subfinder, amass, masscan,
    nikto, dalfox, ffuf, httpx, whatweb, rustscan, wafw00f, wpscan, openssl,
    testssl.sh). wafw00f, wpscan and testssl.sh are installed by
    install_scanners.sh (2026-11-27); openssl ships with the OS. For openssl
    the target is host:port (e.g. www.kjit.org:443). Use ONLY when the stage tools
    cannot do the job. Starts the HexStrike server if it is down.
    Auth (Phase 2, 2026-11-29): the central auth provider injects the
    stored credentials into nuclei, dalfox, httpx, nikto (0600 config
    file) and ffuf, gobuster, sqlmap (per-run wrapper -- they have no
    working config-file channel; see the WRAPPER EXCEPTION in
    target_credentials.py). The command string contains only file
    paths -- no credential value. A smuggled Authorization/Cookie
    header in extra_args is refused. The HexStrike server allows
    1800s per command and this client waits 1900s -- broad nuclei
    runs over ~14k templates need that long.
    stage (R2/R5): the Verdict stage this call serves -- "C" (sweep)
    or "E" (PoC); defaults to "C". The call's work is counted against
    that stage's progress counters and request budget. budget_requests
    (R5): raise that stage's request budget at the gate -- approve a
    re-run with budget_requests above the used amount."""
    _record_client()
    _stage = (stage or "C").strip().upper()
    if _stage not in ("C", "D", "E"):
        return {"status": "refused", "stage": "HEX",
                "tool": "hexstrike_tool",
                "reason": "stage must be C, D or E (the stage this call "
                          "serves); got %r" % stage}
    stage, tool_name = "HEX", "hexstrike_tool"
    allowed = {"nmap", "nuclei", "sqlmap", "gobuster", "subfinder", "amass",
               "masscan", "nikto", "dalfox", "ffuf", "httpx", "whatweb",
               "rustscan", "wafw00f", "wpscan", "openssl", "testssl.sh",
               "katana", "arjun", "gau", "graphql-cop"}
    if tool not in allowed:
        return {"status": "refused", "stage": stage, "tool": tool_name,
                "reason": f"tool '{tool}' not in allowlist {sorted(allowed)}"}
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool_name,
                "reason": why}
    _unsafe = _unsafe_tool_input(target, extra_args)
    if _unsafe:
        return {"status": "refused", "stage": stage, "tool": tool_name,
                "target": target, "reason": _unsafe}
    # 2026-11-30: policy says the FULL nuclei template set runs on every live
    # host. The 2026-11-29 DVWA sweep was tag- and severity-filtered
    # (-tags sqli,xss,lfi,... -severity low,...) and still marked Stage C
    # done. Coverage-narrowing flags are refused, not silently allowed.
    if tool == "nuclei":
        _narrow = sorted(set(re.findall(
            r"(?:^|\s)-(tags|itags|severity|s|as|t|templates)(?=\s|=|$)",
            extra_args or "")))
        if _narrow:
            return {"status": "refused", "stage": stage, "tool": tool_name,
                    "target": target, "code": "coverage-reduced",
                    "reason": ("nuclei flag(s) %s would narrow the template "
                               "set. Policy: the full template set runs on "
                               "every live host (no -tags, -itags, -severity, "
                               "-s, -as or -t narrowing). Re-call without them."
                               % ", ".join("-" + f for f in _narrow))}
    # Auth (2026-11-28, Phase 2 2026-11-29): the central auth provider
    # injects the stored credentials into EVERY tool that has a safe
    # channel -- nuclei, dalfox, httpx, nikto via a 0600 config file;
    # ffuf, gobuster, sqlmap via a per-run wrapper (they have no
    # working config-file channel in the installed versions; see the
    # WRAPPER EXCEPTION in target_credentials.py). The channel is
    # described BEFORE approval (paths only, no files built) and the
    # files are built AFTER approval, deleted in finally. The command
    # string contains only file paths -- no credential value. A
    # smuggled Authorization / Cookie header in extra_args is
    # REFUSED (it would land in the logs); auth comes only from the
    # fresh stored creds.
    # NEVER -as (user decision, Phase 2 clarification): the full
    # template set is never reduced (no -as, no tag reduction, no
    # -severity by default). Tech-aware ROUTING is explicitly
    # allowed -- choosing the right tool/payload for a detected
    # stack -- while still running the full set. Routing is not
    # skipping. See _creds.NEVER_AS_POLICY.
    if re.search(r"(?i)\bauthorization\s*:|\bcookie\s*:",
                 extra_args or ""):
        return {"status": "refused", "stage": stage, "tool": tool_name,
                "reason": "extra_args must not contain an Authorization "
                          "or Cookie header -- auth comes only from the "
                          "fresh stored credentials"}
    # Optimized defaults (2026-11-29): inject the rate / safety flags
    # for known tools when the console did not set them explicitly.
    # Nuclei gets -rl 20 -duc -exclude-tags dos -timeout 10 -retries 1
    # -mhe 30. NEVER -as and NEVER -severity (coverage cuts -- off by
    # default by user decision). An explicit flag always wins.
    extra_args = _optimize_tool_args(tool, extra_args)
    # P7: nuclei's executed-work stats (requests completed vs planned) are
    # printed only with -stats-json; the coverage check needs them.
    if tool == "nuclei" and "-stats-json" not in (extra_args or ""):
        extra_args = ((extra_args or "") + " -stats-json -si 30").strip()
    # Request estimate for the budget check (uses the saved liveness
    # probe result when present; Nuclei is estimated per live HOST,
    # not per URL -- the full set runs once per live host).
    _liv_h = _load_liveness(target)
    _lh_h = (_liv_h or {}).get("live_hosts") if isinstance(_liv_h, dict) else None
    _lu_h = (_liv_h or {}).get("live_urls") if isinstance(_liv_h, dict) else None
    _exp_h = _estimate_requests(tool, extra_args, target,
                              live_hosts=_lh_h, live_urls=_lu_h)
    _auth_desc = _creds.auth_channel_for_tool(
        target, tool, PIPELINE_DIR / "runs")
    _auth_files = []
    # BUG-1: the target argument is tool-specific (see
    # _tool_target_arg / _dalfox_target_arg). A bare positional is
    # ignored by nuclei/httpx/katana/sqlmap/gobuster/ffuf/nikto/
    # subfinder/amass/rustscan/wpscan/arjun/openssl -- the sweep
    # was a no-op. dalfox takes `url <target>`.
    if tool == "dalfox":
        _tgt_arg = _dalfox_target_arg(target, extra_args)
    else:
        _tgt_arg = _tool_target_arg(tool, target, extra_args)
    if _auth_desc["kind"] == "config":
        command = (f"{tool} {_auth_desc['flag']} "
                   f"{_auth_desc['config_path']} {extra_args} "
                   f"{_tgt_arg}").strip()
        _auth_files = [_auth_desc["config_path"]]
    elif _auth_desc["kind"] == "wrapper":
        command = (f"bash {_auth_desc['wrapper_path']} "
                   f"{_auth_desc['header_path']} {_auth_desc['flag']} "
                   f"{tool} {extra_args} {_tgt_arg}").strip()
        _auth_files = [_auth_desc["wrapper_path"],
                       _auth_desc["header_path"]]
    elif tool == "nikto":
        # T5: the proposal names the per-run UPDATES=no config; its real path
        # is created only when the run is approved (below).
        command = ("nikto -config <per-run UPDATES=no overlay, written at run "
                   f"time> {extra_args} {_tgt_arg}").strip()
    else:
        command = f"{tool} {extra_args} {_tgt_arg}".strip()
    _hex_req = ""
    if not approved and _stored_basic_requirement(target):
        _hex_req = (" AUTH REQUIRED, NOT MET: %s. Execution will be refused by "
                    "the auth guard unless the tool can carry the credentials."
                    % _stored_basic_requirement(target))
    if not approved:
        return proposal(stage, tool_name, target,
                        f"POST http://127.0.0.1:{PORTS['hexstrike_mcp']}/api/command "
                        f"{{\"command\": \"{command}\"}}",
                        "HexStrike raw tool call. Server runs arbitrary "
                        "commands -- allowlist + scope + human approval "
                        "+ stage gate (stages A and B must be done first) "
                        "are the gates. Results are raw tool output, "
                        "NOT validated findings."
                        + _hex_req
                        + (" Estimated ~%d HTTP requests (per-stage cap "
                            "%d)." % (_exp_h, OPT_STAGE_REQUEST_CAP)
                           if _exp_h is not None else "")
                        + (" Nuclei: run the full set ONCE per live host "
                            "(root), NOT per URL; only the small tag set "
                            "(exposure, misconfig, default-login) + KEV "
                            "runs against crawled endpoints."
                           if tool == "nuclei" else "")
                        + _auth_clause_for(
                            _auth_desc["kind"] != "none",
                            {"mechanisms": _auth_desc.get("mechanisms", [])},
                            _creds.auth_status(target),
                            (" %s attaches the stored auth (%s) via a %s "
                             "(built after approval, deleted after the run)."
                             % (tool,
                                ", ".join(_auth_desc.get("mechanisms", [])),
                                "0600 config file"
                                if _auth_desc["kind"] == "config"
                                else "per-run wrapper (no config-file "
                                     "channel for this tool -- see the "
                                     "WRAPPER EXCEPTION)")),
                            " No stored credentials for this target -- %s runs unauthenticated."
                            % tool))
    # Stage gate (P2 fix, 2026-11-29): the gate follows the stage this call
    # SERVES (_stage = C, D or E), so a stage-E call needs A-D finished and a
    # stage-C call needs A and B. It used to be fixed at "C", which let a
    # stage-E call run before C and D.
    _ok_hex, _missing_hex, _sg_hex = stage_gate(_stage)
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
    # B1 (2026-12-01): the full approved-execution gate, not only the order
    # check above. It refuses a PAUSED run, a STOPPED stage, a stage that needs
    # a retry, a missing auth verification, and a tool:run capability the stage
    # does not hold. Before this, hexstrike_tool ran through none of those.
    _gate_hex = _check_stage_gate(_stage, tool_name, target, command,
                                  capability="tool:run")
    if _gate_hex is not None:
        return _gate_hex
    # Auth guard (2026-11-29, no false clean results): when the TARGET requires
    # Basic Auth and this tool has no channel that can carry the stored
    # credentials, the tool must NOT run unauthenticated -- its result would
    # look clean on a protected site. The target decides (one unauthenticated
    # detection request); an undetermined answer is treated as required.
    if _auth_desc["kind"] == "none":
        _det = _creds.detect_basic_auth(target)
        if _det["challenged"] is not False:
            if _det["challenged"] is None:
                _why = ("could not determine whether the target requires Basic "
                        "Auth (%s)" % _det["evidence"])
            else:
                _why = ("the target requires Basic Auth (realm=%s) and %s"
                        % (_det["realm"], "%s cannot receive the stored "
                           "credentials (%s)" % (tool, _auth_desc.get("reason"))))
            return {"status": "refused", "stage": stage, "tool": tool_name,
                    "reason": ("auth guard: %s -- refused so the tool does not "
                               "run unauthenticated and report a false clean "
                               "result" % _why)}
    # Phase 3: verified-domain check -- attack traffic only against
    # Target domains, checked against the RUN's authorization set
    # (all scope hosts' classification files -- never a file keyed
    # by the probe target's own host, which fails open: B1).
    # Fail-open when nothing is classified yet.
    _vdom = _verified_domain_check_scope(target, "attack", target)
    if not _vdom["allowed"]:
        return _domain_refusal(stage, tool_name, target, command, _vdom)
    # Request budget (2026-11-29, Phase 1 R5): the per-stage budget is
    # the stage's STORED budget (default 60,000; the human raises it
    # at the gate with budget_requests), minus what the stage already
    # used -- plus the per-run budget. Over the cap -> stop and ask
    # the user; never silently drop URLs or templates.
    if budget_requests:
        _ok_bud, _bud_reason = raise_stage_budget(_stage, budget_requests)
        if not _ok_bud:
            return {"status": "refused", "stage": stage, "tool": tool_name,
                    "reason": "budget raise refused: %s" % _bud_reason}
    _over_h = _check_request_budget(_stage, tool_name, _exp_h, target)
    if _over_h is not None:
        log_approval(stage, tool_name, target, command, "DENIED",
                     "request budget: expected ~%d requests over the %d cap"
                     % (_exp_h, _stage_budget(_stage)))
        return _over_h
    _over_rb = _check_run_budget(_stage, _exp_h)
    if _over_rb is not None:
        _over_rb["target"] = target
        log_approval(stage, tool_name, target, command, "DENIED",
                     "run budget: %s" % _over_rb.get("reason", ""))
        return _over_rb
    _mem_hs = _memory_refusal(stage, tool_name, target)
    if _mem_hs is not None:
        return _mem_hs
    # Ensure the HexStrike HTTP server is up.
    health = None
    try:
        with urllib.request.urlopen(
                HEXSTRIKE_SERVER_URL + "/health", timeout=5) as resp:
            health = resp.status
    except Exception:
        health = None
    # 2026-11-30: a pipeline dir under the system temp dir (a test fixture) never
    # starts HexStrike. The 2026-11-30 test run left an orphan server on the
    # production port, writing to a temp log that was then deleted.
    _tmp_root = os.path.realpath(tempfile.gettempdir())
    _is_fixture = os.path.realpath(str(PIPELINE_DIR)).startswith(_tmp_root + os.sep)
    if health != 200 and not _is_fixture:
        run_cmd(f"nohup {HEXSTRIKE_VENV_PY} "
                f"{HEXSTRIKE_DIR / 'hexstrike_server.py'} --port {PORTS['hexstrike_mcp']} "
                f"> {PIPELINE_DIR}/runs/hexstrike-server.log 2>&1 &",
                timeout=15)
        time.sleep(5)
    _auth_built = None
    if _auth_desc["kind"] != "none":
        try:
            _auth_built = _creds.auth_config_for_tool(
                target, tool, PIPELINE_DIR / "runs")
            if _auth_built["kind"] == "none":
                # Credentials vanished between proposal and approval
                # (e.g. a scope replace). Run unauthenticated and say
                # so -- never pretend otherwise.
                _auth_desc = _auth_built
                _auth_files = []
                command = (f"{tool} {extra_args} "
                           f"{_dalfox_target_arg(target, extra_args) if tool == 'dalfox' else _tool_target_arg(tool, target, extra_args)}").strip()
        except Exception as exc:
            return {"status": "error", "stage": stage, "tool": tool_name,
                    "reason": "could not build the authenticated %s channel: %s. Refusing to run unauthenticated and pretend otherwise." % (tool, exc)}
    # T5 (2026-11-29): nikto always runs with a per-run config that sets
    # UPDATES=no (the stock config raises the cirt.net update prompt). Only the
    # no-auth case is built here: an authenticated nikto run already carries its
    # own -config (kind "config"), and the Basic-auth guard above has run.
    # Built after every refusal, so a refused run leaves no file behind.
    if tool == "nikto" and _auth_desc["kind"] == "none":
        _nk_out = PIPELINE_DIR / "runs" / ("nikto-%s.conf" % os.urandom(6).hex())
        try:
            _nk_path, _nk_mech = _creds.nikto_config_for_run(target, _nk_out)
        except Exception as exc:
            return {"status": "refused", "stage": stage, "tool": tool_name,
                    "target": target,
                    "reason": ("nikto config refused: %s -- the run is refused "
                               "rather than falling back to the stock config "
                               "(UPDATES=yes)." % exc)}
        _auth_files = list(_auth_files) + [str(_nk_path)]
        command = f"nikto -config {_nk_path} {extra_args} {_tgt_arg}".strip()
    _t0_h = time.time()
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
        # B5 (2026-12-01): a failed run is recorded as failed, never as ok.
        _hex_fail = _hexstrike_failure(tool, result)
        append_run(stage, tool_name, target, command,
                   "failed" if _hex_fail else "ok",
                   ("HexStrike run failed: %s" % _hex_fail) if _hex_fail
                   else "HexStrike raw tool output (unvalidated)", "")
        if _hex_fail:
            _manifest(_stage, tool_name, target, command, "failed",
                      wall_time_s=round(time.time() - _t0_h, 1),
                      expected=_exp_h, actual=None, serving_stage=_stage,
                      tool_measure=None,
                      note="Run failed, not coverage: " + _hex_fail)
            if _exp_h is not None:
                _record_work(_stage, "requests_estimated", _exp_h)
            return _with_scope_classification(
                {"status": "failed", "stage": stage, "tool": tool_name,
                 "command": command, "result": result,
                 "reason": _hex_fail,
                 "warning": ("Failed run: not coverage. Raw output only, "
                             "NOT a validated finding.")},
                _vdom)
        # BUG-1 / A4 / A5: record what the tool ACTUALLY ran --
        # templates_run is measured from nuclei's own "Templates
        # loaded" line (never the stale constant), output_bytes is
        # the raw output size, and the manifest stage is the
        # SERVING stage (A3: the 912 s nuclei run lands on C).
        # requests_actual_derived (nuclei only) is templates x live
        # hosts -- a labelled lower-bound estimate, never an actual
        # (the dry-run fixture counted ~1.3x that: 11,586 templates
        # -> 14,926 requests).
        # 2026-11-30: a katana crawl's in-scope URLs go into the surface catalog.
        _surface_update = None
        # C3 (2026-12-01): whether the wrapper attached stored auth to this run.
        _auth_attached_h = _auth_desc["kind"] != "none"
        if tool in ("katana", "gau") and isinstance(result, dict) and result.get("output"):
            _surface_update = _ingest_crawl_output(target, result.get("output"), source=tool)
        if tool == "nuclei" and isinstance(result, dict):
            result["template_fingerprint"] = _nuclei_template_fingerprint()
        _templates_run = (_parse_templates_loaded(result)
                          if tool == "nuclei" else None)
        _nstats = _parse_nuclei_stats(result) if tool == "nuclei" else None
        try:
            _out_text = (result.get("output") if isinstance(result, dict)
                         else None) or json.dumps(result)
            _output_bytes = len(str(_out_text).encode("utf-8"))
        except Exception:
            _output_bytes = None
        _derived = None
        if tool == "nuclei" and _templates_run is not None:
            _n_hosts = len(_lh_h) if isinstance(_lh_h, list) and _lh_h \
                else 1
            _derived = int(_templates_run) * max(1, _n_hosts)
        _manifest(_stage, tool_name, target, command, "ok",
                  wall_time_s=round(time.time() - _t0_h, 1),
                  expected=_exp_h, actual=None,
                  templates_run=_templates_run,
                  requests_completed=(_nstats or {}).get("requests_completed"),
                  requests_planned=(_nstats or {}).get("requests_planned"),
                  serving_stage=_stage,
                  output_bytes=_output_bytes,
                  requests_actual_derived=_derived,
                  tool_measure=_tool_measure(tool, result, target,
                                             attached=_auth_attached_h),
                  tool_measure_skipped=(None if _tool_measure(
                      tool, result, target, attached=_auth_attached_h)
                      else _no_measure_reason(tool, result, target,
                                              attached=_auth_attached_h)),
                  note=("Raw tool output only -- NOT a validated "
                        "finding." + (" Templates loaded (measured): "
                                      "%d." % _templates_run
                                      if _templates_run is not None
                                      else "")))
        # R2/R5: record the call against the stage it serves (a sweep
        # task for C, a PoC attempt for E) and the estimated requests
        # against its budget. A budget hit ends the stage
        # complete-at-budget (findings preserved, reason recorded);
        # a single failed call does NOT fail the stage -- the console
        # retries or moves on.
        _counters = {}
        if _stage == "C":
            _counters["tasks_executed"] = 1
        else:
            _counters["poc_attempts"] = 1
        if _templates_run is not None:
            # Absolute (per-run max) -- the manifest keeps the
            # per-run entries for the coverage sum (H5).
            record_progress(_stage,
                            {"templates_executed": int(_templates_run)})
        _bud = None
        if _exp_h is not None:
            _bud = _record_work(_stage, "requests_estimated", _exp_h)
        bump_progress(_stage, _counters)
        if _bud == "complete-at-budget":
            _end_stage_at_budget(
                _stage, "HexStrike request budget reached")
            return _with_scope_classification(
                {"status": "complete-at-budget", "stage": stage,
                 "tool": tool_name, "command": command,
                 "result": result,
                 "auth_attached": _auth_desc["kind"] != "none",
                 "auth_channel": _auth_desc["kind"],
                 "budget": ("Stage %s ended at its request budget; "
                            "findings preserved; raise the budget at "
                            "the gate to run more." % _stage),
                 "warning": "Raw tool output only -- NOT a validated finding."},
                _vdom)
        return _with_scope_classification(
            {"status": "ok", "stage": stage, "tool": tool_name,
             "command": command, "result": result,
             "auth_attached": _auth_desc["kind"] != "none",
             "auth_channel": _auth_desc["kind"],
             "surface_update": _surface_update,
             "warning": "Raw tool output only -- NOT a validated finding."},
            _vdom)
    except Exception as exc:
        return {"status": "failed", "stage": stage, "tool": tool_name,
                "reason": f"HexStrike server call failed: {exc}. Is the "
                          "server running? Check "
                          "~/tools/verdict/runs/hexstrike-server.log"}
    finally:
        for _f in _auth_files:
            _creds.delete_quietly(_f)



def _probe_budget_refusal(stage, tool, n_requests, target):
    """S1 (2026-11-29 bug hunt): the pre-execution budget check for
    deterministic_probe (single + bulk). Consults the per-stage
    request budget AND the per-run budget BEFORE any request is sent
    (like redamon_recon / deepeye_scan / hexstrike_tool do). Returns
    None when both caps allow the call, else the refusal dict. When
    the velocity cap ALSO applies, the refusal names it too -- one
    refusal, all breached caps named, zero requests sent."""
    refusals = []
    _rb = _check_request_budget(stage, tool, n_requests, target)
    if _rb is not None:
        refusals.append(_rb)
    _run = _check_run_budget(stage, n_requests)
    if _run is not None:
        _run = dict(_run)
        _run["target"] = target
        refusals.append(_run)
    if not refusals:
        return None
    out = dict(refusals[0])
    out["status"] = "cap_exceeded_needs_decision"
    out["stage"] = stage
    out["tool"] = tool
    out["target"] = target
    out["budget_refusals"] = refusals
    out["reason"] = " ; ".join(
        str(r.get("reason", "")) for r in refusals)
    _vel = _dv.check_velocity(PIPELINE_DIR, stage, n_requests)
    if not _vel.get("allowed"):
        out["velocity"] = _vel
        out["velocity_code"] = "velocity-exceeded"
        out["reason"] += (" ALSO velocity-exceeded: %s"
                          % _vel.get("reason", ""))
    return out


def _auth_guard_probe(target, st, tool):
    """Auth guard for deterministic_probe. Returns a refusal dict when the
    target requires Basic Auth and no credential is attached to this probe, or
    None when the probe may proceed. Called only after every scope, budget and
    velocity check, right before the first request, so refused calls send
    nothing. One unauthenticated detection request, only for a valid target."""
    _ph, _pm = _creds.auth_headers_for(target)
    if _ph.get("Authorization"):
        return None
    # A FRESH auth_verify result (under an hour old) answers the question
    # without another request to the target.
    _rec = _load_auth_verification(target) or {}
    _rb = (_rec.get("states") or {}).get("basic")
    _rts = (_rec.get("verified_at") or {}).get("basic") or 0
    _fresh = (time.time() - float(_rts)) < 3600
    if _fresh and _rb == "Not required":
        return None
    if _fresh and _rb == "Failed" and (_rec.get("reasons") or {}).get("basic") \
            == "basic-auth-required-no-credentials":
        return {"status": "refused", "stage": st, "tool": tool, "target": target,
                "reason": ("auth guard: the target requires Basic Auth (per the "
                           "fresh auth_verify result) but no credentials are "
                           "stored -- refused so the probe does not run "
                           "unauthenticated and report a false clean result")}
    _det = _creds.detect_basic_auth(target)
    if _det["challenged"] is False:
        return None
    if _det["challenged"]:
        _why = ("the target requires Basic Auth (realm=%s) but no credentials "
                "are stored" % _det["realm"])
    else:
        _why = ("could not determine whether the target requires Basic Auth "
                "(%s)" % _det["evidence"])
    return {"status": "refused", "stage": st, "tool": tool, "target": target,
            "reason": ("auth guard: %s -- refused so the probe does not run "
                       "unauthenticated and report a false clean result" % _why)}


def _marker_escaped_only(marker, text):
    """True when every occurrence of `marker` in `text` sits in an
    HTML-escaped context: an entity (&lt; &quot; &#...) appears within the
    60 characters before it, with no raw '<' between that entity and the
    marker. False as soon as one occurrence is in raw markup."""
    for m in re.finditer(re.escape(marker), text):
        window = text[max(0, m.start() - 60):m.start()]
        last_lt = window.rfind("<")
        last_esc = max(window.rfind("&lt;"), window.rfind("&quot;"),
                       window.rfind("&#"))
        if last_esc == -1 or last_esc < last_lt:
            return False
    return True


def _judge_probe(expect, text, header_items):
    """Judgement for one probe response (2026-11-30). A probe that only
    returns a response is NOT a finding: the transport call succeeding says
    nothing about the vulnerability (the 2026-11-29 DVWA command-injection
    probe was logged 'ok' with nothing recorded about its marker). With an
    `expect` marker the judgement is 'confirmed' only when the marker appears
    in the body or a response header; otherwise 'not-confirmed' -- which does
    NOT prove the issue is absent. Without a marker: 'unjudged'."""
    marker = str(expect or "")
    if not marker:
        return ("unjudged", "no expect marker supplied; the response is "
                            "returned as data and is not a finding")
    hay = "\n".join("%s: %s" % (k, v) for k, v in header_items)
    # 2026-11-30 fix (generic, any target): a marker that appears only inside
    # HTML-escaped output (&lt;img ... onerror=MARK&gt;) is text the page
    # displays, not markup the browser runs. It must not confirm an XSS or
    # injection. A marker in a header, or after a raw '<' in the body, counts.
    if marker not in hay and marker in text and _marker_escaped_only(marker, text):
        return ("not-confirmed", "marker appears only inside HTML-escaped "
                                 "output (&lt;...&gt;): displayed as text, not "
                                 "executed. Not a confirmed XSS.")
    if marker in text or marker in hay:
        return ("confirmed", "expect marker found in the response")
    return ("not-confirmed", "expect marker NOT found in the response body "
                             "or headers (this does not prove the issue is "
                             "absent)")


@mcp.tool()
@_lifecycle
def deterministic_probe(target: str, path: str = "/", method: str = "GET",
                        headers: str = "", body: str = "", timeout: int = 30,
                        stage: str = "", approved: bool = False,
                        endpoints: str = "", expect: str = "") -> dict:
    """Scoped deterministic HTTP probe (F-10) -- the headless console's
    curl replacement for stages C/D/E. Uses http.client, NOT a shell.
    `expect` (2026-11-30, single probe only): a marker string the probe
    looks for in the response body or headers. The response gets a
    `judgement` -- confirmed / not-confirmed when a marker is given,
    unjudged when not. A transport 'ok' is never a finding by itself.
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
    _bulk = bool(endpoints)
    _allowed = ("A", "B", "C", "D", "E") if _bulk else ("C", "D", "E")
    if st not in _allowed:
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "stage must be %s (the probe is the "
                          "console's working tool for the sweep, "
                          "white-box, and validation stages%s)"
                          % (", ".join(_allowed),
                             "; bulk liveness is also allowed in A/B" if _bulk else "")}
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
    if expect and len(str(expect)) > 200:
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "expect marker must be <= 200 characters"}
    if expect and endpoints:
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "expect applies to a single probe; it is not "
                          "supported with the bulk endpoints parameter"}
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
    # Phase 2: the central auth provider's headers (Basic and/or a
    # replay-session Cookie), in-memory only.
    _ph, _pm = _creds.auth_headers_for(target)
    if _ph.get("Authorization"):
        hdrs["Authorization"] = _ph["Authorization"]
        auth_attached = True
        auth_note = "fresh stored basic-auth attached (in-memory only)"
    elif auth.get("shared_stale"):
        auth_note = ("stored basic-auth exists but PREDATES the current "
                     "scope -- refused, probe ran unauthenticated")
    if _ph.get("Cookie"):
        hdrs["Cookie"] = _ph["Cookie"]
        auth_attached = True
        auth_note = ((auth_note + "; replay-session cookie attached")
                     if auth_note else "replay-session cookie attached")
    parts = urllib.parse.urlsplit(_norm_url(target))
    scheme, host = parts.scheme, parts.hostname or ""
    port = parts.port
    if scheme not in ("http", "https"):
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "only http/https targets are allowed"}
    if not host:
        return {"status": "refused", "stage": st, "tool": tool,
                "reason": "could not parse a host from the target"}
    # Bulk liveness probe (2026-11-29 optimization; scope-smart
    # 2026-11-29): when `endpoints` is given (JSON list of {url,
    # method} or {path, method}), probe each endpoint. A {url}
    # endpoint is a FULL URL and is probed exactly as given -- never
    # re-prefixed with the target's path (the /login-prefix bug: a
    # scope target with a path must not be joined onto root
    # endpoints). A {path} endpoint is joined onto the target, for
    # when the target IS the correct base for those paths. Liveness:
    # 404 is DEAD (path does not exist); 200/301/401/403/405/5xx
    # count as live (endpoint exists, protected, or erroring).
    # Dead URLs are skipped; that is not a coverage cut (they cannot
    # return a finding). The result is saved
    # (runs/liveness-<host>.json) so the duration model can size
    # later stages to the live URL count.
    if _bulk:
        try:
            _eps = json.loads(endpoints)
        except Exception as exc:
            return {"status": "refused", "stage": st, "tool": tool,
                    "reason": "endpoints must be a JSON list of "
                              "{url, method} or {path, method} "
                              "objects: %s" % exc}
        if not isinstance(_eps, list) or not _eps:
            return {"status": "refused", "stage": st, "tool": tool,
                    "reason": "endpoints must be a non-empty JSON "
                              "list of {url, method} or {path, method} "
                              "objects"}
        for _ep in _eps:
            _ep = _ep or {}
            _m = str(_ep.get("method", "GET") or "GET").upper()
            if _m not in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
                return {"status": "refused", "stage": st, "tool": tool,
                        "reason": "endpoint method must be GET, HEAD, "
                                  "POST, PUT, DELETE or OPTIONS: %r" % _m}
            _u = _ep.get("url")
            if _u:
                _pu = urllib.parse.urlsplit(_norm_url(str(_u)))
                if _pu.scheme not in ("http", "https") or not _pu.hostname:
                    return {"status": "refused", "stage": st, "tool": tool,
                            "reason": "endpoint url must be an http/https "
                                      "URL with a host: %r" % _u}
                if ".." in (_pu.path or "/").split("/"):
                    return {"status": "refused", "stage": st, "tool": tool,
                            "reason": "endpoint url path must not contain "
                                      "'..': %r" % _u}
            else:
                _p = str(_ep.get("path", "") or "")
                if not _p.startswith("/") or ".." in _p.split("/"):
                    return {"status": "refused", "stage": st, "tool": tool,
                            "reason": "endpoint path must start with '/' "
                                      "and not contain '..': %r" % _p}
        # Per-endpoint scope enforcement (scope-smart 2026-11-29):
        # EACH endpoint's full URL must be in scope (host-based).
        # The brain decides which endpoints to probe given the scope;
        # the MCP executes them correctly and enforces authorization
        # per endpoint. If ANY endpoint is out of scope, refuse the
        # whole call -- never silently drop it (the console must
        # know).
        for _ep in _eps:
            _ep = _ep or {}
            _eu = str(_ep.get("url") or "") or \
                (target.rstrip("/") + str(_ep.get("path", "/") or "/"))
            _ok_e, _why_e = target_in_scope(_eu)
            if not _ok_e:
                return {"status": "refused", "stage": st, "tool": tool,
                        "reason": "endpoint %s is out of scope -- "
                                  "refusing the whole probe: %s"
                                  % (_eu, _why_e)}
            # Phase 3: verified-domain check per endpoint. The purpose
            # follows the endpoint's recorded method (B2 fix,
            # 2026-11-29): GET/HEAD is navigation (liveness), anything
            # else is attack traffic -- a POST endpoint to an
            # Accessible host must be refused, never executed. The
            # check consults the run's authorization set (all scope
            # hosts' classification files), never a file keyed by the
            # endpoint's own host (B1). Refuse the whole call if any
            # endpoint is blocked, like the scope check above.
            _em = str(_ep.get("method", "GET") or "GET").upper()
            _vpurpose = ("navigation" if _em in ("GET", "HEAD")
                         else "attack")
            _vc = _verified_domain_check_scope(_eu, _vpurpose, target)
            if not _vc["allowed"]:
                return {"status": "refused", "stage": st, "tool": tool,
                        "reason": "endpoint %s is blocked by the scope "
                                  "classification: %s" % (_eu, _vc["reason"]),
                        "code": _vc["code"]}
        _bulk_cmd = ("liveness probe: %d endpoints at %d rps on %s "
                     "(404 = dead; 200/301/401/403/405/5xx = live)"
                     % (len(_eps), OPT_PROBE_RATE_RPS, target))
        if not approved:
            return proposal(st, tool, target, _bulk_cmd,
                            "Bulk liveness probe (Stage %s): %d endpoints "
                            "at %d rps (about %d requests, under a minute). "
                            "Counts 200/301/401/403/405/5xx as live (a "
                            "response means the endpoint exists) and 404 "
                            "as dead (the path does not exist); uses each "
                            "endpoint's recorded method and probes full "
                            "URLs exactly as given. Dead URLs are skipped "
                            "(not a coverage cut). Result is saved for the "
                            "duration model."
                            % (st, len(_eps), OPT_PROBE_RATE_RPS, len(_eps)))
        _gate = _check_stage_gate(st, tool, target, _bulk_cmd)
        if _gate is not None:
            return _gate
        # S1: pre-execution budget check -- the stage + run budgets
        # are consulted BEFORE any request is sent. A probe that
        # would breach them is refused as cap_exceeded_needs_decision
        # (naming every breached cap, velocity included); the budget
        # is no longer post-hoc only.
        _bud_b = _probe_budget_refusal(st, tool, len(_eps), target)
        if _bud_b is not None:
            log_approval(st, tool, target, _bulk_cmd, "DENIED",
                         "request budget: %s" % _bud_b.get("reason", ""))
            return _bud_b
        # Phase 4 (R13): velocity guardrail -- the batch must fit
        # the stage's per-minute cap, or it is refused (split the
        # work or wait for the window to roll over).
        _vel = _dv.check_velocity(PIPELINE_DIR, st, len(_eps))
        if not _vel["allowed"]:
            return {"status": "refused", "stage": st, "tool": tool,
                    "target": target, "code": "velocity-exceeded",
                    "reason": _vel["reason"], "velocity": _vel}
        _ag_b = _auth_guard_probe(target, st, tool)
        if _ag_b is not None:
            log_approval(st, tool, target, _bulk_cmd, "DENIED", _ag_b["reason"])
            return _ag_b
        # Phase 3: target-level domain check, for the result
        # annotation (per-endpoint checks ran above, in the scope
        # loop -- any out-of-scope endpoint already refused the call).
        _vdom_b = _verified_domain_check_scope(target, "navigation", target)
        _t0 = time.time()
        _res = _liveness_probe(target, _eps, rate_rps=OPT_PROBE_RATE_RPS)
        _dv.record_velocity(PIPELINE_DIR, st, _res["requests"])
        _save_liveness(target, _res)
        log_approval(st, tool, target, _bulk_cmd, "APPROVED",
                     "human approved bulk liveness probe")
        append_run(st, tool, target, _bulk_cmd, "ok",
                   "liveness probe: %d/%d live (%d requests, %.1fs)"
                   % (_res["live_count"], _res["total"], _res["requests"],
                      _res["duration_s"]), "")
        _manifest(st, tool, target, _bulk_cmd, "ok",
                  wall_time_s=round(time.time() - _t0, 1),
                  expected=_res["requests"], actual=_res["requests"],
                  note="liveness probe: %d/%d live; live URLs size later stages" % (_res["live_count"], _res["total"]))
        # R2/R5: record the observable output and the work done. A
        # budget hit ends the stage complete-at-budget (the probe is a
        # stage-level operation for A/B); the probe data is still
        # returned so the console can use it.
        _bud = _record_work(st, "requests", _res["requests"])
        record_progress(st, {"endpoints_found": _res["live_count"],
                             "urls_live": _res["live_count"]})
        _out = {"status": "ok", "stage": st, "tool": tool,
                "target": target, "live_count": _res["live_count"],
                "dead_count": _res["dead_count"], "total": _res["total"],
                "requests": _res["requests"],
                "duration_s": _res["duration_s"],
                "live": _res["live"], "dead": _res["dead"],
                "live_urls": _res["live_urls"],
                "live_hosts": _res["live_hosts"],
                "status_breakdown": _res["status_breakdown"],
                "saved_to": str(_liveness_probe_path(target)),
                "next": "Use live_count to size the next stage: timeout = "
                        "live_urls x 15,000 / rate + 10 min margin."}
        if _bud == "complete-at-budget":
            _end_stage_at_budget(st, "liveness probe request budget reached")
            _out["status"] = "complete-at-budget"
            _out["budget"] = ("Stage %s ended at its request budget; "
                              "findings preserved; raise the budget at "
                              "the gate to run more." % st)
        return _with_scope_classification(_out, _vdom_b)
    cmd = "%s %s" % (method, _origin_join(target, path))
    # Proposals: a probe is an execution -- it needs the human gate
    # (approved=false returns the proposal, approved=true runs it).
    _req_note = ""
    if not approved and not _ph.get("Authorization") and _stored_basic_requirement(target):
        _req_note = (" AUTH REQUIRED, NOT MET: %s. Execution will be refused by "
                     "the auth guard until credentials are stored and auth_verify "
                     "passes." % _stored_basic_requirement(target))
    _req_note += (" Expect marker %r: judgement is 'confirmed' only if it "
                  "appears in the response." % expect) if expect else (
                  " No expect marker: the response is returned unjudged "
                  "(judgement 'unjudged'); a transport 'ok' is not a finding.")
    if not approved:
        return proposal(st, tool, target, cmd,
                        "Scoped HTTP probe (no shell, no file writes, "
                        "redirects not followed, timeout %ds). %s"
                        % (timeout,
                           auth_note or ("fresh stored basic-auth will be "
                                         "attached (in-memory only)"
                                         if auth["basic_auth"]
                                         else "unauthenticated"))
                        + _req_note)
    _gate = _check_stage_gate(st, tool, target, cmd,
                              capability=("probe:read" if method in ("GET", "HEAD") else "probe:payload"))
    if _gate is not None:
        return _gate
    # BUG-A1: the session-expiry check (a live probe and a re-login POST) runs only
    # after the approval gate and the stage gate, never for an unapproved call.
    # Phase 2 (session-expiry, single probe only -- bulk liveness
    # does not need a live session): when a replay session is
    # present, ensure it is alive first. An expired session gets ONE
    # re-login; when that fails the probe fails with the named
    # failure session-expired-relogin-failed (never a silent
    # unauthenticated probe pretending to be authenticated).
    if not _bulk and _ph.get("Cookie"):
        _sess = _creds.load_replay_session(target)
        _actor = (_sess or {}).get("actor")
        _h2, _s2, _e2 = _creds.ensure_session(target, _actor)
        if _s2 == "session-expired-relogin-failed":
            return {"status": "failed", "stage": st, "tool": tool,
                    "target": target, "path": path, "method": method,
                    "reason": "session-expired-relogin-failed",
                    "auth_attached": False, "auth_note": _e2}
        if _s2 in ("ok", "relogged-in"):
            hdrs.update(_h2)
            auth_attached = True
            if _s2 == "relogged-in":
                auth_note = ((auth_note + "; session expired, one "
                              "re-login succeeded")
                             if auth_note else
                             "session expired, one re-login succeeded")
    # Phase 3: verified-domain check. A GET/HEAD with no body is
    # navigation (allowed on Target + Accessible); anything else is
    # attack traffic (Target only). The check is method-based: the
    # MCP cannot know intent, so the console must not smuggle attack
    # payloads into GETs -- the classification layer is a guardrail,
    # not a semantic analyzer.
    _purpose = ("navigation" if method in ("GET", "HEAD") and not body
                else "attack")
    _vdom = _verified_domain_check_scope(target, _purpose, target)
    if not _vdom["allowed"]:
        return _domain_refusal(st, tool, target, cmd, _vdom)
    # S1: pre-execution budget check -- one request, refused BEFORE
    # it is sent when the stage or run budget is already exhausted.
    _bud1 = _probe_budget_refusal(st, tool, 1, target)
    if _bud1 is not None:
        log_approval(st, tool, target, cmd, "DENIED",
                     "request budget: %s" % _bud1.get("reason", ""))
        return _bud1
    # Phase 4 (R13): velocity guardrail -- one request, refused
    # when the stage already blew its per-minute cap.
    _vel1 = _dv.check_velocity(PIPELINE_DIR, st, 1)
    if not _vel1["allowed"]:
        return {"status": "refused", "stage": st, "tool": tool,
                "target": target, "code": "velocity-exceeded",
                "reason": _vel1["reason"], "velocity": _vel1}
    _ag1 = _auth_guard_probe(target, st, tool)
    if _ag1 is not None:
        log_approval(st, tool, target, cmd, "DENIED", _ag1["reason"])
        return _ag1
    try:
        conn_cls = (http.client.HTTPSConnection if scheme == "https"
                    else http.client.HTTPConnection)
        _tp = _target_parts(target)
        if _tp is None or _tp[1] != (host or "").lower():
            return {"status": "refused", "stage": st, "tool": tool, "target": target,
                    "code": "connect-host-mismatch",
                    "reason": "the host that would be connected (%s) is not the host that was checked (%s); nothing was sent." % (host, _tp[1] if _tp else "unparseable")}
        _tls_kw = ({"context": ssl._create_unverified_context()}
                   if scheme == "https" and not _probe_tls_verify(target) else {})
        conn = conn_cls(host, port or (443 if scheme == "https" else 80),
                        timeout=timeout, **_tls_kw)
        conn.request(method, path, body=body or None, headers=hdrs)
        _peer = _connected_ip(conn)   # read before the response: http.client drops the socket after the body
        resp = conn.getresponse()
        raw = resp.read(1024 * 1024)
        conn.close()
    except Exception as exc:
        _dv.record_velocity(PIPELINE_DIR, st, 1)
        append_run(st, tool, target, cmd, "failed", "probe error: %s" % exc,
                   "")
        return {"status": "failed", "stage": st, "tool": tool,
                "target": target, "path": path, "method": method,
                "reason": "probe error: %s" % exc,
                "auth_attached": auth_attached, "auth_note": auth_note}
    _dv.record_velocity(PIPELINE_DIR, st, 1)
    text = raw.decode("utf-8", errors="replace")
    _judgement, _judge_note = _judge_probe(expect, text, resp.getheaders())
    log_approval(st, tool, target, cmd, "APPROVED",
                 "human approved scoped probe")
    summary = "%s %s -> %d (%d bytes) judgement=%s" % (
        method, path, resp.status, len(raw), _judgement)
    append_run(st, tool, target, cmd, "ok", summary, "")
    # R2/R5: one request of work against the stage's budget. A budget
    # hit is surfaced here (the stage's budget is exhausted; the human
    # must raise it) but the stage itself is not ended by a single
    # sub-step probe -- the next stage-level call enforces the cap.
    _bud = _record_work(st, "requests", 1)
    # 2026-11-30 fix (generic, any target): a request that carried the stored
    # session and was bounced to a login page means the SERVER rejected that
    # session, whatever its stored expiry says (the DVWA session was reported
    # "valid" while the server had expired it). Record it, so later checks
    # refuse the session until a fresh login replaces it.
    if _ph.get("Cookie") and resp.status in (301, 302, 303, 307):
        _loc = resp.getheader("Location") or ""
        if "login" in _loc.lower():
            _creds.mark_replay_rejected(
                target, "probe %s %s -> %d Location=%s"
                % (method, path, resp.status, _loc))
    _out = {"status": "ok", "stage": st, "tool": tool, "target": target,
            "path": path, "method": method, "status_code": resp.status,
            "headers": {k: v for k, v in resp.getheaders()},
            "body": text[:8000], "body_truncated": len(text) > 8000,
            "auth_attached": auth_attached, "auth_note": auth_note,
            "server_ip": _peer,
            "expect": expect or None,
            "judgement": _judgement, "judgement_note": _judge_note}
    # 2026-11-30: parse what this response already carries (robots.txt,
    # sitemap, openid-configuration, HTML forms). No extra request is sent.
    _out.update(_ds.postprocess_probe(
        path, resp.status, _out["headers"], text,
        "%s://%s%s" % (scheme, parts.netloc, path)))
    if _bud == "complete-at-budget":
        _out["budget"] = ("Stage %s has reached its request budget; "
                          "raise the budget at the gate to run more."
                          % st)
    return _with_scope_classification(_out, _vdom)


def _report_count_check(target, summary):
    """R15 (Phase 1): the report must not declare "no findings" until
    all upstream stages report a terminal state AND their output has
    been consumed. Checks:
      (a) count check -- the generator's validated count must equal
          the validated findings in findings.json for the target, and
          its unvalidated count must equal the unvalidated ones
          (poc_status in unvalidated/inconclusive/failed_to_validate,
          the generator's own PENDING_STATUSES; false positives are
          excluded from both sides);
      (b) abnormal stages -- any upstream stage (A-G) whose run state
          is stalled/failed means coverage is incomplete;
      (c) honest zero -- validated==0 and unvalidated==0 is only an
          honest "no findings" when every upstream stage is terminal
          (complete/complete-at-budget/complete-partial) or na.
    Returns (status, detail): "ok" | "ok-partial" | "degraded".
    "degraded" = the counts do not reconcile (never silently
    accepted); "ok-partial" = coverage is incomplete (abnormal
    stage, or a stage that never ran -- a zero-finding count then
    means 'never evaluated', not 'found nothing'); "ok" = clean,
    including an honest zero."""
    data = load_findings()
    t_findings = ([f for f in data.get("findings", [])
                   if _same_target(str(f.get("target", "")), target)]
                  if target else data.get("findings", []))
    exp_validated = sum(
        1 for f in t_findings
        if str(f.get("poc_status", "")).strip().lower() == "validated")
    exp_unvalidated = sum(
        1 for f in t_findings
        if str(f.get("poc_status", "")).strip().lower()
        in ("unvalidated", "inconclusive", "failed_to_validate"))
    got_validated = int(summary.get("validated", 0) or 0)
    got_unvalidated = int(summary.get(
        "unvalidated", summary.get("unvalidated_excluded", 0)) or 0)
    exp_false_pos = sum(
        1 for f in t_findings
        if str(f.get("poc_status", "")).strip().lower()
        == "false_positive")
    got_false_pos = int(summary.get("false_positive_human_reviewed",
                                    0) or 0)
    unknown_status = [
        f for f in t_findings
        if str(f.get("poc_status", "")).strip().lower() not in (
            "validated", "unvalidated", "inconclusive",
            "failed_to_validate", "false_positive")]
    state = load_stage_state()
    abnormal = []
    not_terminal = []
    still_running = []
    for s in "ABCDEFG":
        entry = _normalize_stage_entry(s, state["stages"][s])
        rs = entry.get("run_status")
        if rs in ("stalled", "failed", "degraded"):
            abnormal.append("%s (%s)" % (s, rs))
        # H9 (2026-11-29 dry-run fix): terminality must be read from
        # the RUN state, not the gate status. A stage whose gate says
        # done while its run is still running (or waiting/paused) has
        # not finished -- its counts are provisional, never clean ok.
        # (An na stage has run_status not-established by design --
        # that is terminal for a stage that never ran.)
        if entry.get("status") == "done" and rs in (
                "running", "waiting-for-input", "paused"):
            still_running.append("%s (gate done, run still %s)"
                                 % (s, rs))
        # Phase 5 (2026-11-29) honest-zero enforcement: the old code
        # promised (c) in its docstring but never checked it -- a
        # report with zero findings returned "ok" even when stages
        # had never run. A stage whose gate status is still pending
        # never ran, so its coverage is missing whether the counts
        # are zero or not.
        if entry.get("status") not in ("done", "na"):
            not_terminal.append(s)
    if got_validated != exp_validated or got_unvalidated != exp_unvalidated or got_false_pos != exp_false_pos:
        return ("degraded",
                "count mismatch: report says %d validated / %d "
                "unvalidated / %d false-positive, findings.json has "
                "%d validated / %d unvalidated / %d false-positive "
                "for %s. The report was generated but its counts do "
                "not reconcile -- do not trust its totals until the "
                "mismatch is explained."
                % (got_validated, got_unvalidated, got_false_pos,
                   exp_validated, exp_unvalidated, exp_false_pos,
                   target or "all targets"))
    if unknown_status:
        return ("ok-partial",
                "coverage incomplete: %d finding(s) for %s have an "
                "unrecognised poc_status (%s) and appear in NO report "
                "section -- triage them before trusting the totals."
                % (len(unknown_status), target or "all targets",
                   ", ".join(sorted({str(f.get("poc_status", ""))
                                     for f in unknown_status}))))
    if abnormal:
        return ("ok-partial",
                "coverage incomplete: stage(s) %s ended abnormally. The "
                "report covers what exists; findings from the abnormal "
                "stage(s) may be missing." % ", ".join(abnormal))
    if still_running:
        return ("ok-partial",
                "coverage provisional: stage(s) %s -- the gate says "
                "done but the run is still in flight, so the report's "
                "counts may change. Wait for the run to reach a "
                "terminal state, then regenerate."
                % ", ".join(still_running))
    if not_terminal:
        return ("ok-partial",
                "coverage incomplete: stage(s) %s never ran. The "
                "report covers what exists; a zero-finding count "
                "here means 'never evaluated', not 'found nothing'."
                % ", ".join(not_terminal))
    if exp_validated == 0 and exp_unvalidated == 0:
        return ("ok",
                "honest zero: no findings -- all upstream stages terminal, "
                "scope fully evaluated for %s." % (target or "all targets"))
    return ("ok", "counts reconcile: %d validated / %d unvalidated."
            % (exp_validated, exp_unvalidated))


@mcp.tool()
@_lifecycle
def generate_report(target: str = "", approved: bool = False,
                    allow_partial: bool = False) -> dict:
    """Report stage -- generate the HTML security assessment report from
    findings.json in the reference-style format: cover + document control,
    contents and list of figures, 1.0 Executive Summary, 2.0 Scope &
    Methodology, 2.8 Architecture & Trust Boundaries, 2.9 Risk Overview
    (matrix + register), 3.0 Detailed Findings (per-finding screenshot
    figures, raw request/response, numbered reproduction, executable PoC,
    impact, detection, remediation, retest, references), 4.0 Unvalidated
    Candidates (marked UNVALIDATED — NOT CONFIRMED), 5.0 Attack Path
    Analysis, 6.0 Controls & Coverage, 7.0 Version & CVE Review, 8.0
    Remediation Roadmap, 9.0 Conclusion and appendices A-E. Only findings
    with poc_status=validated appear in Section 3; unvalidated candidates
    go to Section 4.0 only. Screenshots are captured headlessly for the
    target and each validated finding URL and embedded in the report.
    Writing a report is an action, so it needs the same human approval as
    every other executing tool."""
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
    # Phase 5 (2026-11-29): honest coverage -- the generator gets
    # the stage state (for §2.4 Coverage: evaluated vs never
    # evaluated) and the validation registry (for per-finding
    # validation rows). Both are read-only inputs; a missing
    # registry file is an empty one, never an error.
    cmd += f" --stage-state {STAGE_STATE_FILE}"
    # Reference-style report: capture headless-Chrome screenshots of the
    # target and each validated finding URL and embed them. Read-only GETs
    # to in-scope URLs; bounded (8 URLs, 15 s each) so R cannot run away.
    cmd += " --screenshots --screenshot-timeout 15"
    if target:
        cmd += f" --validation-registry {_dv.validation_path(PIPELINE_DIR, target)}"
        # A6 (2026-11-29 dry-run fix): the report must surface each
        # finding's latest revalidation outcome (Active / Resolved /
        # inconclusive / closed) -- findings.json is intentionally
        # untouched by revalidation, so the generator reads the
        # revalidation registry (registries/, live state -- A8).
        cmd += f" --revalidation-registry {_fx.revalidation_path(PIPELINE_DIR, target)}"
    if target:
        ok, why = target_in_scope(target)
        if not ok:
            return {"status": "refused", "stage": stage, "tool": tool,
                    "reason": why}
    # H9/P3 (2026-11-29): the generator decides the terminal state before it
    # writes anything. --require-terminal makes a non-terminal run refuse
    # (exit 3, nothing written). The proposal shows this exact command.
    if not allow_partial:
        cmd += " --require-terminal"
    # 2026-11-30 preflight: the generator refuses when run_state != complete
    # (a stage ended abnormally or never finished). The 2026-11-29 approval was
    # refused 0.17 s after it was granted, so the proposal now says so up front
    # and the human is not asked to approve a call bound to be refused.
    # Advisory only: it reads state, changes nothing.
    _preflight = ""
    if not approved and not allow_partial:
        try:
            _pf_state = load_stage_state()
            _pf_run = _fx.run_state(_pf_state, t_findings)
            if _pf_run != "complete":
                _pf_cov = _fx.coverage_report(_pf_state)
                _pf_why = (list(_pf_cov.get("abnormal", []))
                           + ["%s (not finished)" % s
                              for s in _pf_cov.get("incomplete", [])]
                           + ["%s (never ran)" % s
                              for s in _pf_cov.get("never_evaluated", [])])
                if not _pf_why:
                    # Coverage is clean, so the generator is refusing on the
                    # count check (F triage vs findings emitted). Say that.
                    _pf_why = list(_fx.count_check(_pf_state, t_findings)
                                   .get("reasons", []))
                _preflight = ("PREFLIGHT: the generator will REFUSE this call "
                              "(run_state=%s: %s). Nothing is written and R is "
                              "marked not-established. Finish those stages "
                              "first, or pass allow_partial=true for a "
                              "banner-marked partial report. "
                              % (_pf_run, ", ".join(_pf_why) or "unknown"))
        except Exception as _pf_exc:
            _note_degraded("generate_report preflight unavailable: %s" % _pf_exc)
    if not approved:
        return proposal(
            stage, tool, target or "N/A", cmd,
            _preflight +
            f"Generates the reference-style HTML report from findings.json, "
            f"filtered to target {target or 'N/A'}: cover, document control, "
            f"contents, executive summary, scope, architecture, risk matrix "
            f"and register, attack paths, controls/coverage, CVE review, "
            f"remediation roadmap, conclusion and appendices. "
            f"{len(t_validated)} validated finding(s) will appear in "
            f"Section 3 with screenshot figures, raw request/response and "
            f"executable PoC; {len(t_findings) - len(t_validated)} "
            f"unvalidated candidate(s) go to Section 4.0 only. Screenshots "
            f"are captured headlessly for the target and validated finding "
            f"URLs (read-only GETs, bounded to 8 URLs x 15 s). No scan runs; "
            f"findings.json is only read, never written. "
            + ("allow_partial=true: if the run is not terminal the report "
               "is still written, with a PARTIAL banner; stage R is then "
               "marked complete-partial, never done."
               if allow_partial else
               "Without allow_partial the generator refuses (nothing "
               "written) while any stage is still running; pass "
               "allow_partial=true for a banner-marked partial report."))
    # Stage gate (2026-11-27): the report is the last stage (R) -- it
    # needs A, B, C, D, E, F and G done or na. A partial report
    # (2026-11-30 allow_partial) is written with a banner and does not
    # mark R done, so it is not blocked by the gate.
    if not allow_partial:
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
                except Exception as _h2_exc:
                    _note_degraded("REPORT_JSON line unreadable: %s" % _h2_exc)
                    pass
        # R15 (Phase 1): the generator's summary uses "unvalidated",
        # not "unvalidated_excluded" -- the old key read 0 forever
        # (fixed here, with a fallback for an older generator).
        if str(summary.get("status", "")) == "refused":
            # H9/P3: refused before any write -- the run is not terminal-complete.
            log_approval(stage, tool, target or "N/A", cmd, "DENIED",
                         "report refused by the generator: run_state=%s"
                         % summary.get("run_state", "unknown"))
            # 2026-11-30: a refused report is a failed R run with a reason,
            # not a stage left 'stalled' while a proposal sits open (the
            # 2026-11-29 DVWA R stage stalled for ~9 h after this refusal).
            set_stage_run_status(
                "R", "not-established",
                reason=("report refused: run_state=%s. Nothing was written. "
                        "Re-run with allow_partial=true for a banner-marked "
                        "partial report, or finish the partial stages."
                        % summary.get("run_state", "unknown")))
            return {"status": "refused", "stage": stage, "tool": tool,
                    "target": target or "N/A",
                    "run_state": summary.get("run_state", "unknown"),
                    "terminal": False, "reason": summary.get("reason", ""),
                    "summary": summary}
        _gen_unvalidated = summary.get(
            "unvalidated", summary.get("unvalidated_excluded", 0))
        append_run(stage, tool, target or "N/A", cmd,
                   "ok" if res["ok"] and report_path else "failed",
                   f"report: {report_path or 'not generated'} "
                   f"({summary.get('validated', 0)} validated, "
                   f"{_gen_unvalidated} unvalidated "
                   f"in Section 4.0)",
                   report_path)
        if (res["ok"] and report_path and summary.get("terminal") is not True
                and not allow_partial):
            # H9/P3: a report whose generator did not confirm a terminal run is
            # not accepted, and stage R is not marked done.
            return {"status": "refused", "stage": stage, "tool": tool,
                    "report_path": report_path,
                    "run_state": summary.get("run_state", "unknown"),
                    "terminal": False, "summary": summary,
                    "reason": ("generator did not confirm a terminal run; "
                               "stage R is not marked done")}
        if res["ok"] and report_path and summary.get("terminal") is not True:
            # 2026-11-30 allow_partial: the banner-marked partial report exists.
            # Its run is not terminal, so R is complete-partial and stays open.
            record_progress("R", {"findings_reported": int(summary.get("validated", 0) or 0) + int(_gen_unvalidated or 0)})
            set_stage_run_status(
                "R", "complete-partial",
                reason=("partial report written (run_state=%s): stage R is "
                        "not marked done" % summary.get("run_state", "unknown")))
            return {"status": "ok-partial", "stage": stage, "tool": tool,
                    "report_path": report_path, "summary": summary,
                    "run_state": summary.get("run_state", "unknown"),
                    "terminal": False,
                    "output_tail": res["output"][-2000:],
                    "warning": ("PARTIAL report: the run is not terminal. "
                                "The report carries a banner; stage R is "
                                "not marked done.")}
        if res["ok"] and report_path:
            # R2: record the report output.
            record_progress("R", {"findings_reported": int(summary.get("validated", 0) or 0) + int(_gen_unvalidated or 0)})
            # R15: the count check -- the report's counts must equal
            # findings.json's, and no upstream stage may have ended
            # abnormally. A mismatch is "degraded" (never silently
            # accepted); abnormal coverage is "ok-partial".
            _rc_status, _rc_detail = _report_count_check(target or "", summary)
            if _rc_status == "degraded":
                set_stage_run_status("R", "degraded", reason=_rc_detail)
                return {"status": "degraded", "stage": stage, "tool": tool,
                        "report_path": report_path, "summary": summary,
                        "count_check": _rc_detail,
                        "output_tail": res["output"][-2000:]}
            set_stage_status("R", "done",
                             how="generate_report ok: %s" % report_path)
            if _rc_status == "ok-partial":
                return {"status": "ok-partial", "stage": stage, "tool": tool,
                        "report_path": report_path, "summary": summary,
                        "count_check": _rc_detail,
                        "output_tail": res["output"][-2000:]}
            return {"status": "ok", "stage": stage, "tool": tool,
                    "report_path": report_path, "summary": summary,
                    "run_state": summary.get("run_state", "complete"),
                    "terminal": True,
                    "count_check": _rc_detail,
                    "count_check_status": _rc_status,
                    "output_tail": res["output"][-2000:]}
        return {"status": "failed",
                "stage": stage, "tool": tool, "report_path": report_path,
                "summary": summary,
                "output_tail": res["output"][-2000:]}
    finally:
        release_lock()


def _stage_coverage_check(stage, target):
    """H5 (2026-11-29 dry-run fix): templates-run vs planned coverage
    at completion. Returns (verdict, detail) with verdict "ok" |
    "partial" | "refuse":
      * refuse -- no coverage evidence at all (a bare run record with
        0 findings / 0 templates); the stage cannot be marked done.
      * partial -- real work ran but far below the planned coverage;
        the stage is marked done with run_status complete-partial and
        the shortfall named (never a clean done).
      * ok -- coverage is at or above the bar.
    Stage C (nuclei): planned = OPT_NUCLEI_TEMPLATES x live hosts
    (the full set runs once per live host); actual = the measured
    "Templates loaded" counts summed from the manifest's per-run
    entries (+ the stage's templates_executed counter). Below 50%
    of planned is partial; 0 templates with no C findings and no
    probe runs at all is refuse. 0 templates with a sweep/probe
    record (or manifest row) but no measured templates_run is
    refuse too -- a sweep that measured 0 templates is not coverage.
    Stage A (recon): the orchestrator does not report a template
    count, so the coverage signal is its triage/imported numbers
    (see _stage_evidence) -- a 0/0 recon with no liveness record is
    refuse. Other stages: the evidence gate already decides."""
    target = target or _stage_state_target() or ""
    data = load_findings()
    started = _run_started_at()
    runs = [r for r in (data.get("runs", []) or [])
            if isinstance(r, dict) and _in_current_run(r.get("ts"), started)]
    findings = [f for f in (data.get("findings", []) or [])
                if isinstance(f, dict)
                and _in_current_run(f.get("seen_at"), started)]

    def _tgt(v):
        return bool(target) and _same_target(str(v or ""), target)

    if stage == "A":
        a_runs = [r for r in runs
                  if _tgt(r.get("target", "")) and r.get("stage") == "A"]
        a_finds = [f for f in findings
                   if _tgt(f.get("target", ""))
                   and str(f.get("stage", "")).upper() == "A"]
        imported = 0
        triage = 0
        liveness = False
        for r in a_runs:
            summ = str(r.get("summary", "") or "")
            m1 = re.search(r"imported (\d+) new", summ)
            m2 = re.search(r"(\d+) triage findings total", summ)
            if m1:
                imported += int(m1.group(1))
            if m2:
                triage += int(m2.group(1))
            if summ.startswith("liveness probe:"):
                liveness = True
        if not a_finds and imported == 0 and triage == 0 and not liveness:
            return ("refuse",
                    "no Stage A coverage: recon completed with 0 triage "
                    "findings and 0 imported candidates, no A finding, "
                    "no liveness probe record for %s" % target)
        return ("ok", "Stage A coverage: %d triage finding(s), %d "
                       "imported, %d A finding(s)"
                       % (triage, imported, len(a_finds)))
    if stage == "C":
        actual = 0            # templates LOADED (measured): refusal logic only
        manifest_c_rows = 0
        plan_req = 0          # P7: requests nuclei PLANNED (its -stats-json total)
        done_req = 0          # P7: requests nuclei COMPLETED (its -stats-json)
        measured_rows = 0     # sweep rows that carry nuclei execution stats
        _skip_why = ""       # first recorded reason a sweep row had no measure
        _nuclei_rows = 0     # sweep rows that carry a nuclei plan (requests_planned)
        try:
            _mlines = (PIPELINE_DIR / "runs" / "manifest.jsonl").read_text(
                    encoding="utf-8").splitlines()
            _sub_re = re.compile(r"\b(nuclei|sqlmap|dalfox|ffuf|gobuster|katana|nikto|httpx|arjun)\b")

            def _sub_key(_r):
                _m = _sub_re.search(str(_r.get("command", "")))
                return (str(_r.get("tool", "")), str(_r.get("target", "")),
                        _m.group(1) if _m else "")

            def _was_measured(_r):
                return bool(_r.get("tool_measure")) or _r.get("requests_planned") is not None

            _last_measured = {}
            for _i, _l in enumerate(_mlines):
                try:
                    _rr = json.loads(_l)
                except Exception:
                    continue
                if _was_measured(_rr):
                    _last_measured[_sub_key(_rr)] = _i
            for _i, line in enumerate(_mlines):
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                # 2026-12-01 fix: an unmeasured attempt (unauthenticated or
                # failed) is superseded by a later measured run of the same
                # sub-tool on the same target. Measured rows are never dropped.
                if (not _was_measured(row)
                        and _last_measured.get(_sub_key(row), -1) > _i):
                    continue
                if not _in_current_run(row.get("ts"), started):
                    continue
                st = str(row.get("serving_stage")
                         or row.get("stage", "") or "").upper()
                if st in ("C", "HEX"):
                    manifest_c_rows += 1
                    try:
                        actual += int(row.get("templates_run") or 0)
                    except Exception:
                        pass
                    if row.get("tool_measure_skipped") and not _skip_why:
                        _skip_why = str(row.get("tool_measure_skipped"))
                    if row.get("requests_planned") is not None:
                        _nuclei_rows += 1
                        try:
                            plan_req += int(row.get("requests_planned") or 0)
                            _tm = row.get("tool_measure") or {}
                            if _tm.get("kind") == "nuclei-completed":
                                # The scan finished; planned-but-unsent requests
                                # are not a shortfall (see _tool_measure).
                                done_req += int(row.get("requests_planned") or 0)
                            else:
                                done_req += int(row.get("requests_completed") or 0)
                            measured_rows += 1
                        except Exception:
                            pass
                    elif row.get("tool_measure"):
                        # 2026-11-30: a non-nuclei sweep row (sqlmap tests run,
                        # dalfox completed) is measured by its own tool measure.
                        measured_rows += 1
        except Exception as _h2_exc:
            _note_degraded("coverage manifest unreadable, coverage counted from findings only: %s" % _h2_exc)
            pass
        counters = stage_run_record("C").get("progressCounters") or {}
        try:
            actual = max(actual, int(counters.get("templates_executed") or 0))
        except Exception:
            pass
        c_finds = [f for f in findings
                   if _tgt(f.get("target", ""))
                   and str(f.get("stage", "")).upper() == "C"]
        c_runs = [r for r in runs
                  if _tgt(r.get("target", ""))
                  and (r.get("stage") == "C"
                       or r.get("tool") in ("hexstrike_tool",
                                            "deterministic_probe"))]
        if actual == 0 and not c_finds and not c_runs \
                and manifest_c_rows == 0:
            return ("refuse",
                    "no Stage C coverage: 0 templates executed, no C "
                    "finding, no sweep/probe run for %s" % target)
        if actual == 0 and (c_runs or manifest_c_rows):
            return ("refuse",
                    "Stage C coverage unmeasured: %d sweep/probe "
                    "run record(s) and %d manifest row(s) for %s, "
                    "but 0 templates executed were measured "
                    "(templates_run missing/0) -- a sweep that "
                    "measured 0 templates is not coverage; "
                    "re-run the sweep so the measured count is "
                    "recorded before marking C done"
                    % (len(c_runs), manifest_c_rows, target))
        if actual > 0 and measured_rows == 0:
            # P7: templates were LOADED but nothing proves they EXECUTED.
            return ("partial",
                    "Stage C coverage not measured: %d template(s) loaded for "
                    "%s but no nuclei execution stats (-stats-json) were "
                    "recorded, so the executed count is unproven -- recorded "
                    "as a shortfall, never a clean done"
                    % (actual, target))
        if measured_rows < manifest_c_rows:
            return ("partial",
                    "Stage C coverage not fully measured: %d of %d sweep "
                    "row(s) for %s carry nuclei execution stats; the rest is "
                    "unproven -- recorded as a shortfall"
                    % (measured_rows, manifest_c_rows, target))
        if manifest_c_rows and measured_rows >= manifest_c_rows and _nuclei_rows == 0:
            # 2026-11-30: every sweep row carries its own tool measure (sqlmap
            # tests run, dalfox completed) and there is no nuclei plan to
            # compare against, so the sweep is fully measured.
            return ("ok", "Stage C coverage: all %d sweep row(s) for %s carry "
                          "a tool execution measure" % (manifest_c_rows, target))
        if measured_rows:
            if plan_req <= 0:
                return ("partial",
                        "Stage C coverage unproven: nuclei reported 0 planned "
                        "requests for %s" % target)
            if done_req < plan_req:
                return ("partial",
                        "Stage C coverage shortfall: %d of %d planned requests "
                        "executed (%.1f%%) across %d nuclei run(s) for %s -- "
                        "the sweep did not reach full coverage%s"
                        % (done_req, plan_req,
                           100.0 * done_req / plan_req, measured_rows, target,
                           (" (a sweep row had no measure: %s)" % _skip_why)
                           if _skip_why else ""))
            return ("ok", "Stage C coverage: %d of %d planned requests executed "
                          "(100%%) across %d nuclei run(s) for %s"
                          % (done_req, plan_req, measured_rows, target))
        return ("ok", "Stage C coverage: no nuclei sweep in this run; C "
                      "evidence is probe/finding work for %s" % target)
    return ("ok", "no coverage check for stage %s" % stage)


@mcp.tool()
@_lifecycle
def mark_stage_done(stage: str, approved: bool = False,
                    accept_partial: bool = False) -> dict:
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
    if stage == "E":
        # Nothing pending in E: every unvalidated candidate must carry a recorded
        # disposition (validated, or reproduction steps with a disposition).
        _undisp = _undispositioned_candidates(_end_of_run_target())
        if _undisp:
            return {"status": "refused", "stage": stage, "tool": "mark_stage_done",
                    "reason": ("Stage E cannot be marked done: %d unvalidated candidate(s) "
                               "have no recorded disposition. Record each one with "
                               "record_reproduction (refuted_by_control / needs_manual_test / "
                               "observed / inconclusive) or validate it. First: %s"
                               % (len(_undisp), "; ".join(
                                   "%s %s" % (str(f.get("fingerprint", ""))[:12],
                                              str(f.get("finding", ""))[:60])
                                   for f in _undisp[:3])))}
    state = load_stage_state()
    cur = state["stages"][stage]["status"]
    if cur == "done":
        # 2026-12-01 fix: a stage recorded done with PARTIAL coverage is
        # re-evaluated on every mark, so a later measured rerun can upgrade it.
        # A stage that is complete, or still short, is left as it is.
        _rs = state["stages"][stage].get("run_status")
        if _rs == "complete-partial":
            _cv, _cd = _stage_coverage_check(stage, _stage_state_target())
            if _cv == "ok":
                set_stage_status(stage, "done",
                                 how="mark_stage_done re-evaluated: coverage complete",
                                 reason=None, run_status="complete")
                log_approval(stage, "mark_stage_done", "", cmd, "APPROVED",
                             "coverage re-evaluated complete: %s" % _cd)
                state = load_stage_state()
                return {"status": "ok", "stage": stage, "tool": "mark_stage_done",
                        "note": f"Stage {stage} upgraded from partial to complete: {_cd}",
                        "stage_state": {s: state["stages"][s]["status"]
                                        for s in STAGES}}
            return {"status": "ok", "stage": stage, "tool": "mark_stage_done",
                    "note": (f"Stage {stage} is done with PARTIAL coverage and is "
                             f"unchanged: {_cd}"),
                    "stage_state": {s: state["stages"][s]["status"]
                                    for s in STAGES}}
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
    # H5 coverage check (templates-run vs planned): a bare record
    # with 0 coverage is refused; a sweep/probe record with no
    # measured templates_run at all (0/missing/null) is refused
    # too -- the 0-measured case is caught, never passed through
    # to ok; a real run far below plan is marked done with
    # run_status complete-partial and the shortfall named --
    # never a clean done on a short sweep.
    cov_verdict, cov_detail = _stage_coverage_check(
        stage, _stage_state_target())
    if cov_verdict == "refuse":
        log_approval(stage, "mark_stage_done", "", cmd, "DENIED",
                     "coverage gate: %s" % cov_detail)
        return {"status": "refused", "stage": stage,
                "tool": "mark_stage_done",
                "reason": ("Stage %s cannot be marked done yet: %s"
                           % (stage, cov_detail)),
                "stage_state": {s: state["stages"][s]["status"]
                                for s in STAGES}}
    if cov_verdict == "partial" and not accept_partial:
        # A short sweep is NOT done. Refuse unless the human explicitly
        # accepts the shortfall (accept_partial=true at the gate).
        log_approval(stage, "mark_stage_done", "", cmd, "DENIED",
                     "partial coverage not accepted: %s" % cov_detail)
        return {"status": "refused", "stage": stage,
                "tool": "mark_stage_done",
                "reason": ("Stage %s is PARTIAL (%s), so it is not marked "
                           "done. Rerun the stage to finish its coverage. "
                           "Only if the human accepts the shortfall, call "
                           "again with accept_partial=true."
                           % (stage, cov_detail)),
                "stage_state": {s: state["stages"][s]["status"]
                                for s in STAGES}}
    if cov_verdict == "partial":
        set_stage_status(stage, "done",
                         how="mark_stage_done, human-approved",
                         reason=cov_detail,
                         run_status="complete-partial")
        log_approval(stage, "mark_stage_done", "", cmd, "APPROVED",
                     "human approved; stage marked done (partial "
                     "coverage): %s" % cov_detail)
        state = load_stage_state()
        return {"status": "ok-partial", "stage": stage,
                "tool": "mark_stage_done",
                "note": ("Stage %s recorded done with PARTIAL coverage: "
                         "%s" % (stage, cov_detail)),
                "coverage": cov_detail,
                "stage_state": {s: state["stages"][s]["status"]
                                for s in STAGES}}
    set_stage_status(stage, "done",
                     how="mark_stage_done, human-approved")
    log_approval(stage, "mark_stage_done", "", cmd, "APPROVED",
                 "human approved; stage marked done")
    state = load_stage_state()
    # E2 (Phase 1): a degraded run (a failed manifest/log/disk write)
    # never claims a clean completion -- the stage is still marked
    # done (the work happened), but the response flags the degraded
    # audit trail so the human knows the record is incomplete.
    _deg = _degraded_state()
    if stage in ("C", "E"):
        try:
            _ctx.refresh_guided_tasks(PIPELINE_DIR, (load_scope() or [""])[0])
        except Exception as _exc:
            _note_degraded("guided-task refresh failed after stage %s (%s)" % (stage, _exc))
    _out = {"status": "ok", "stage": stage, "tool": "mark_stage_done",
            "note": f"Stage {stage} ({STAGE_NAMES[stage]}) recorded done. "
                    f"Next pending stage: "
                    f"{next((s for s in STAGES if state['stages'][s]['status'] == 'pending'), 'none -- all stages done or na')}.",
            "stage_state": {s: state["stages"][s]["status"]
                            for s in STAGES}}
    if _deg["degraded"]:
        _out["degraded"] = True
        _out["degraded_reasons"] = _deg["reasons"]
        _out["note"] += (" WARNING: this run is DEGRADED -- %s. The stage "
                         "is recorded done, but the audit trail is "
                         "incomplete; do not treat this as a clean "
                         "completion." % "; ".join(_deg["reasons"]))
    return _out


@mcp.tool()
@_lifecycle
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


# ---------------------------------------------------------------- Phase 3: context + planning
# (2026-11-29, Perception/Continuum research). These tools build and
# use the per-target context graph, STRIDE threat model, scope
# classification, test plan, playbook session record. Artifact tools
# (build_context_graph, generate_threat_model, generate_plan) need
# human approval (approved=true) but no stage gate: they build
# artifacts from existing data and run nothing against a target.
# classify_scope_domain is a human decision (proposal first). The
# plan bookkeeping tools (update_plan_task, add_guided_task,
# record_session_event) need no approval -- they are the console's
# working record, like append_run. Captcha is PARKED -- no captcha
# mechanism of any kind is built here.


@mcp.tool()
@_lifecycle
def build_context_graph(target: str, endpoints: str = "",
                        approved: bool = False, openapi_json: str = "") -> dict:
    """Build the per-target context graph (Phase 3, AWS model) from
    the saved liveness probe, the console's recon endpoint list
    (JSON, same {url, method} / {path, method} shape as
    deterministic_probe's bulk input), and findings.json. No re-scan:
    the graph is built from what exists. Proposal first; writes
    runs/context-<host>.json on approval. Stage label A (recon
    output). When nothing exists the graph says so instead of
    inventing topology."""
    _record_client()
    stage, tool = "A", "build_context_graph"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    eps = []
    if (endpoints or "").strip():
        try:
            eps = json.loads(endpoints)
            if not isinstance(eps, list):
                raise ValueError("endpoints must be a JSON list")
        except Exception as exc:
            return {"status": "refused", "stage": stage, "tool": tool,
                    "reason": "endpoints must be a JSON list of "
                              "{url, method} or {path, method} objects: %s"
                              % exc}
    cmd = ("build context graph for %s from liveness + %d recon "
           "endpoints + findings.json" % (target, len(eps)))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Build the persisted context graph "
                        "(runs/context-<host>.json): endpoints, assets "
                        "with deployed/reachable/production-path/"
                        "business-impact answers, identity chains, "
                        "network paths, code dependencies. Built from "
                        "existing data only -- no scan, no new requests.")
    _oa = None
    if openapi_json:
        if len(openapi_json) > 2000000:
            return {"status": "refused", "tool": "build_context_graph", "target": target,
                    "code": "openapi-too-large",
                    "reason": "openapi_json is %d bytes; the limit is 2000000. No graph was built." % len(openapi_json)}
        try:
            _oa = json.loads(openapi_json)
        except Exception as exc:
            return {"status": "refused", "tool": "build_context_graph", "target": target,
                    "code": "openapi-parse-failed",
                    "reason": "openapi_json is not valid JSON (%s). No graph was built." % exc}
        if not isinstance(_oa, dict):
            return {"status": "refused", "tool": "build_context_graph", "target": target,
                    "code": "openapi-not-object",
                    "reason": "openapi_json must be a JSON object (an OpenAPI document). No graph was built."}
    graph = _ctx.build_context_graph(PIPELINE_DIR, target, endpoints=eps, openapi=_oa)
    ok_save, where = _ctx.save_context_graph(PIPELINE_DIR, target, graph)
    if not ok_save:
        return {"status": "failed", "stage": stage, "tool": tool,
                "target": target, "reason": where}
    summary = _ctx.context_summary(graph)
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "context graph built: %d endpoints, %d assets"
                 % (len(graph["endpoints"]), len(graph["assets"])))
    append_run(stage, tool, target, cmd, "ok",
               "context graph: %d live endpoints, %d assets (%d "
               "critical), %d identity chains"
               % (len(graph["endpoints"]), len(graph["assets"]),
                  len(summary["critical_assets"]),
                  len(graph["identity_chains"])), where)
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "saved_to": where, "summary": summary}


@mcp.tool()
@_lifecycle
def generate_threat_model(target: str, docs: str = "",
                          approved: bool = False, code_path: str = "") -> dict:
    """Generate the STRIDE threat model (Phase 3, AWS model). docs is
    an optional JSON object {components, trust_boundaries, data_flows}
    -- the console's reading of the design docs / code. With no docs
    the model is honestly 'not-established' with zero threats (never
    invented). With docs, one hypothesis per applicable STRIDE
    category per component. Re-runnable: each run versions the model
    and diffs the threat list. Proposal first; writes
    runs/threat-model-<host>.json on approval. Stage label B."""
    _record_client()
    stage, tool = "B", "generate_threat_model"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    docs_obj = None
    if (docs or "").strip():
        try:
            docs_obj = json.loads(docs)
            if not isinstance(docs_obj, dict):
                raise ValueError("docs must be a JSON object")
        except Exception as exc:
            return {"status": "refused", "stage": stage, "tool": tool,
                    "reason": "docs must be a JSON object {components, "
                              "trust_boundaries, data_flows}: %s" % exc}
    cmd = ("generate STRIDE threat model for %s%s"
           % (target, " from provided docs" if docs_obj else
              " (no docs -- recon-derived overview only)"))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Generate the STRIDE threat model "
                        "(runs/threat-model-<host>.json): system overview "
                        "(components, trust boundaries, data flows) + "
                        "STRIDE-classified threats with severity + "
                        "recommendations. Without docs the model is "
                        "'not-established' with zero threats -- nothing "
                        "is invented. With docs, threats are HYPOTHESES "
                        "for the plan, not confirmed findings.")
    model = _ctx.generate_threat_model(PIPELINE_DIR, target, docs=docs_obj,
                                       code_path=(code_path or None))
    if isinstance(model, dict) and model.get("status") == "refused":
        return dict(model, tool="generate_threat_model", target=target)
    if not model.get("save_ok"):
        return {"status": "failed", "stage": stage, "tool": tool,
                "target": target,
                "reason": "could not write the threat model file"}
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "threat model v%d: %s, %d threats"
                 % (model["version"], model["status"],
                    len(model["threats"])))
    append_run(stage, tool, target, cmd, "ok",
               "threat model v%d: %s, %d threats (%d components)"
               % (model["version"], model["status"],
                  len(model["threats"]), len(model["components"])),
               model.get("saved_to", ""))
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "saved_to": model.get("saved_to", ""),
            "threat_model": {
                "version": model["version"], "status": model["status"],
                "status_reason": model["status_reason"],
                "docs_coverage": model["docs_coverage"],
                "components": len(model["components"]),
                "trust_boundaries": len(model["trust_boundaries"]),
                "data_flows": len(model["data_flows"]),
                "threats": len(model["threats"]),
                "diff_vs_previous": model["diff_vs_previous"]}}


@mcp.tool()
@_lifecycle
def classify_scope_domain(target: str, domain: str, classification: str,
                          path: str = "", approved: bool = False) -> dict:
    """Record a human scope classification for one domain (Phase 3,
    AWS model): Target / Accessible / Out of scope, optionally
    path-scoped. This is a HUMAN decision: proposal first, writes
    runs/scope-classification-<host>.json on approval. Out-of-scope
    wins on ties; unlisted hosts are Out-of-scope by default. Once a
    classification exists, the verified-domain check enforces it in
    every attack-traffic tool. Stage label 'scope' (cross-cutting,
    like add_scope_target -- no stage gate)."""
    _record_client()
    stage, tool = "scope", "classify_scope_domain"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    classification = (classification or "").strip().lower()
    cmd = ("classify %s as %s%s for target %s"
           % (domain, classification,
              (" (path %s)" % path) if path else "", target))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Record that domain %s is %s%s in this run. "
                        "Target = attacked. Accessible = login/navigation "
                        "only. Out-of-scope = never probed. Out-of-scope "
                        "wins on ties; unlisted hosts are Out-of-scope "
                        "by default. Once recorded, the verified-domain "
                        "check enforces it in every attack-traffic tool."
                        % (domain, classification,
                           (" (path %s)" % path) if path else ""))
    ok_c, res = _ctx.classify_domain(PIPELINE_DIR, target, domain,
                                     classification, path=path)
    if not ok_c:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "reason": res}
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "%s -> %s" % (domain, classification))
    append_run(stage, tool, target, cmd, "ok",
               "classified %s as %s%s" % (domain, classification,
                                         (" (path %s)" % path)
                                         if path else ""), "")
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "domain": _ctx._host_of(domain),
            "classification": classification, "path": path,
            "scope_classification": _ctx.load_scope_classification(
                PIPELINE_DIR, target)}


@mcp.tool()
def get_scope_classification(target: str) -> dict:
    """Read-only: the run's scope classification for a target, plus
    Suggested domains (hosts a verified credential can reach, from
    Phase 2 auth_verify discovery) awaiting human review."""
    _record_client()
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused",
                "tool": "get_scope_classification", "reason": why}
    cls = _ctx.load_scope_classification(PIPELINE_DIR, target)
    _out = {"status": "ok", "tool": "get_scope_classification",
            "target": target,
            "classification": (cls or {}).get("domains", {}),
            "suggested_domains": _ctx.suggested_domains(PIPELINE_DIR,
                                                        target),
            "note": "Suggested domains are NOT classified -- the human "
                    "decides Target / Accessible / Out of scope. "
                    "Unlisted hosts are Out-of-scope by default."}
    # S3: surface a vanished classification here too, so the console
    # sees it without having to attempt attack traffic first.
    if not (cls or {}).get("domains") and _ctx.classification_was_seen(
            PIPELINE_DIR, target):
        _out["warning"] = (
            "classification-vanished: a scope classification EXISTED "
            "for this target but its file is gone (deleted or moved "
            "mid-run) -- attack traffic and replays are refused until "
            "the domains are re-classified with "
            "classify_scope_domain.")
    return _out


@mcp.tool()
@_lifecycle
def generate_plan(target: str, approved: bool = False) -> dict:
    """Generate the contextual test plan (Phase 3, AWS model) from the
    context graph + threat model + discovered endpoints + validated
    findings: managed tasks (the static per-risk-type coverage floor)
    then guided tasks (unexplored resources + vulnerability chains,
    derived -- never invented). Proposal first; writes
    runs/plan-<host>.json on approval. Stage label B. No stage gate:
    the plan is an artifact; the console executes it through the
    gated stage tools."""
    _record_client()
    stage, tool = "B", "generate_plan"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = "generate contextual test plan for %s" % target
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Generate the test plan (runs/plan-<host>.json): "
                        "managed tasks (9 risk types -- SQLi, XSS, IDOR, "
                        "SSRF, JWT, SSTI, XXE, auth, business-logic -- "
                        "the coverage floor) then guided tasks "
                        "(unexplored resources + vulnerability chains, "
                        "derived from the context graph + threat model + "
                        "validated findings). Without a context graph the "
                        "plan is managed-tasks only, and says so.")
    plan = _ctx.generate_plan(PIPELINE_DIR, target)
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "plan v%d: %d managed + %d guided tasks"
                 % (plan["version"], len(plan["managed_tasks"]),
                    len(plan["guided_tasks"])))
    append_run(stage, tool, target, cmd, "ok",
               "plan v%d: %d managed + %d guided tasks"
               % (plan["version"], len(plan["managed_tasks"]),
                  len(plan["guided_tasks"])),
               plan.get("saved_to", ""))
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "saved_to": plan.get("saved_to", ""),
            "plan": {
                "version": plan["version"],
                "playbook": plan["playbook"],
                "context_graph_version": plan["context_graph_version"],
                "threat_model_version": plan["threat_model_version"],
                "threat_model_status": plan["threat_model_status"],
                "threat_hypotheses": plan["threat_hypotheses"],
                "scope_classification": plan["scope_classification"],
                "managed_tasks": [t["id"]
                                 for t in plan["managed_tasks"]],
                "guided_tasks": [{"id": t["id"], "kind": t["kind"],
                                  "title": t["title"]}
                                 for t in plan["guided_tasks"]],
                "notes": plan["notes"]}}


@mcp.tool()
def update_plan_task(target: str, task_id: str, status: str,
                     note: str = "") -> dict:
    """Update one plan task's status (console bookkeeping while it
    executes the plan -- no approval needed, like append_run).
    Terminal states (done/failed/skipped) cannot re-open; skipped
    needs a reason (a skipped task with no reason is a silent
    coverage cut)."""
    _record_client()
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "update_plan_task",
                "reason": why}
    ok_u, res = _ctx.update_plan_task(PIPELINE_DIR, target, task_id,
                                      status, note=note)
    if not ok_u:
        return {"status": "refused", "tool": "update_plan_task",
                "target": target, "reason": res}
    return {"status": "ok", "tool": "update_plan_task",
            "target": target, "task": res}


@mcp.tool()
def add_guided_task(target: str, title: str, kind: str, refs: str = "",
                    description: str = "", timeout_seconds: int = 0) -> dict:
    """Add a guided task to the plan (console bookkeeping as guided
    exploration evolves -- no approval needed). Every ref must cite a
    real graph node (endpoint URL / finding title / asset id) or the
    task is refused with the bad ref named. refs is a JSON object
    {endpoints: [...], findings: [...], assets: [...]}.
    timeout_seconds is the R10 per-worker timeout (60-7200 s;
    default 900 -- the Phase 4 per-worker timeout)."""
    _record_client()
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "add_guided_task",
                "reason": why}
    ok_a, res = _ctx.add_guided_task(PIPELINE_DIR, target, title, kind,
                                     refs, description=description,
                                     timeout_seconds=timeout_seconds)
    if not ok_a:
        return {"status": "refused", "tool": "add_guided_task",
                "target": target, "reason": res}
    return {"status": "ok", "tool": "add_guided_task",
            "target": target, "task": res}


# ------------------------------------------------ GVM solo step (2026-12-01)
# GVM needs most of this machine (4 cores, about 10 GB RAM), so it runs solo:
# RedAmon restarts with GVM and Shannon's Temporal stops. The human decides at start.
GVM_QUESTION = ("Do you want GVM for this run? GVM is the network and service "
                "scanner (170,000+ checks). yes: RedAmon restarts with GVM and "
                "Shannon's Temporal stops, solo, as the GVM procedure requires. "
                "no: GVM stays off.")
GVM_CHOICE_FILE = PIPELINE_DIR / "runs" / "gvm-choice.json"
GVM_LOG_DIR = PIPELINE_DIR / "runs" / "gvm-solo"
REDAMON_DIR = HOME / "tools" / "redamon"
GVM_MIN_FREE_GB = 25.0
SOLO_STOP_OK = ("shannon-temporal",)  # stopped as part of the solo start


def _gvm_choice_read():
    try:
        return json.loads(GVM_CHOICE_FILE.read_text())
    except (OSError, ValueError):
        return None


def _gvm_choice_write(choice, note):
    GVM_CHOICE_FILE.parent.mkdir(parents=True, exist_ok=True)
    GVM_CHOICE_FILE.write_text(json.dumps(
        {"choice": choice, "note": note,
         "at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, indent=1))


def _docker_names():
    r = run_cmd("docker ps --format '{{.Names}}'", timeout=30)
    return [n.strip() for n in r.get("output", "").splitlines() if n.strip()]


def _gvm_preflight():
    free_gb = shutil.disk_usage("/").free / 1e9
    running = _docker_names()
    others = [n for n in running
              if not n.startswith("redamon-") and n not in SOLO_STOP_OK]
    blockers = []
    if free_gb < GVM_MIN_FREE_GB:
        blockers.append("only %.1f GB free on /, GVM needs at least %.0f GB"
                        % (free_gb, GVM_MIN_FREE_GB))
    if others:
        blockers.append("containers outside the solo set are running: %s"
                        % ", ".join(others))
    return {"free_gb": round(free_gb, 1), "running": running, "blockers": blockers,
            "gvm_running": [n for n in running if "gvm" in n.lower()]}


@mcp.tool()
def gvm_solo(answer: str = "", approved: bool = False) -> dict:
    """GVM solo step. answer='' asks the human yes or no. 'no' keeps GVM off (recorded).
    'yes' starts GVM solo: Shannon's Temporal stops, RedAmon goes down, RedAmon comes
    up with GVM (first feed sync about 30 min). 'stop' ends GVM solo: RedAmon down,
    Temporal back up. 'status' is read-only. 'yes' and 'stop' are proposals first;
    nothing runs without approved=true."""
    _record_client()
    stage, tool, tgt = "gvm", "gvm_solo", "gvm"
    ans = (answer or "").strip().lower()
    if ans == "":
        return {"status": "question", "stage": stage, "tool": tool,
                "question": GVM_QUESTION, "options": ["yes", "no"],
                "current_choice": _gvm_choice_read()}
    if ans == "status":
        return {"status": "ok", "stage": stage, "tool": tool,
                "current_choice": _gvm_choice_read(), "running": _docker_names()}
    if ans == "no":
        _gvm_choice_write("off", "answered no")
        log_approval(stage, tool, tgt, "GVM off", "DECIDED", "human answered no")
        pre = _gvm_preflight()
        return {"status": "off", "stage": stage, "tool": tool,
                "gvm_running": pre["gvm_running"],
                "note": "GVM stays off for this run."}
    if ans == "yes":
        pre = _gvm_preflight()
        cmd = ("docker stop shannon-temporal ; cd ~/tools/redamon && "
               "./redamon.sh down ; cd ~/tools/redamon && ./redamon.sh up --gvm")
        if not approved:
            return proposal(stage, tool, tgt, cmd,
                            "GVM solo start. Preflight: %.1f GB free; running: %s; "
                            "blockers: %s. Shannon's Temporal stops; RedAmon restarts "
                            "with GVM; first feed sync about 30 min. This step only "
                            "starts GVM. Scans are still run from RedAmon."
                            % (pre["free_gb"], ", ".join(pre["running"]) or "none",
                               "; ".join(pre["blockers"]) or "none"))
        if pre["blockers"]:
            log_approval(stage, tool, tgt, cmd, "REFUSED", "; ".join(pre["blockers"]))
            return {"status": "refused", "stage": stage, "tool": tool,
                    "reason": "; ".join(pre["blockers"])}
        GVM_LOG_DIR.mkdir(parents=True, exist_ok=True)
        log = GVM_LOG_DIR / ("up-%s.log" % time.strftime("%Y%m%dT%H%M%S"))
        run_cmd("docker stop shannon-temporal", timeout=180)
        down = run_cmd("./redamon.sh down", timeout=900, cwd=str(REDAMON_DIR))
        if not down.get("ok"):
            log_approval(stage, tool, tgt, cmd, "FAILED", "redamon down failed")
            return {"status": "failed", "stage": stage, "tool": tool,
                    "reason": "redamon.sh down failed: %s" % str(down.get("output", ""))[-300:]}
        with open(log, "ab") as fh:
            subprocess.Popen(["./redamon.sh", "up", "--gvm"], cwd=str(REDAMON_DIR),
                             stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)
        _gvm_choice_write("yes", "solo start; log %s" % log)
        log_approval(stage, tool, tgt, cmd, "EXECUTED", "log %s" % log)
        return {"status": "started", "stage": stage, "tool": tool, "log": str(log),
                "note": "GVM is starting solo. First feed sync about 30 min. "
                        "Check with gvm_solo(answer='status')."}
    if ans == "stop":
        cmd = "cd ~/tools/redamon && ./redamon.sh down ; docker start shannon-temporal"
        if not approved:
            return proposal(stage, tool, tgt, cmd,
                            "End GVM solo: RedAmon goes down, Shannon's Temporal comes back.")
        down = run_cmd("./redamon.sh down", timeout=900, cwd=str(REDAMON_DIR))
        run_cmd("docker start shannon-temporal", timeout=120)
        _gvm_choice_write("off", "stopped after solo run")
        log_approval(stage, tool, tgt, cmd, "EXECUTED", "gvm stopped")
        return {"status": "stopped" if down.get("ok") else "failed",
                "stage": stage, "tool": tool}
    return {"status": "refused", "stage": stage, "tool": tool,
            "reason": "answer must be yes, no, stop or status"}


@mcp.tool()
@_lifecycle
def start_run(target: str, playbook: str = "verdict-standard",
              playbook_version: str = "", approved: bool = False) -> dict:
    """Start a run (Phase 3, Perception playbook-input contract):
    declare the playbook (name + version) and run the readiness
    preflight (target, scope_authorization, tools_ready,
    auth_status_known, playbook). Proposal first -- the proposal
    INCLUDES the preflight result, so the human sees what is missing
    before approving. On approval with a failing preflight the run is
    refused with the missing inputs named. On approval with a passing
    preflight, any active session is sealed (superseded) and a new
    immutable session record is created. Stage label 'run'
    (cross-cutting -- no stage gate)."""
    _record_client()
    stage, tool = "run", "start_run"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    readiness = _ctx.check_run_readiness(PIPELINE_DIR, target, playbook,
                                         playbook_version)
    cmd = ("start run for %s with playbook %s v%s"
           % (target, playbook,
              readiness.get("playbook_version") or playbook_version
              or "latest"))
    if not approved:
        _p = proposal(stage, tool, target, cmd,
                        "Start a run with playbook %s v%s. Readiness "
                        "preflight: %s. %s"
                        % (playbook, readiness.get("playbook_version"),
                           "; ".join("%s: %s" % (c["input"], c["status"])
                                    for c in readiness["checks"]),
                           ("Missing: %s -- fix these before approving."
                            % ", ".join(readiness["missing"]))
                           if readiness["missing"] else
                           "All inputs satisfied."))
        _p["gvm_question"] = GVM_QUESTION
        return _p
    # Safety self-check is part of readiness (it was dry_run-only).
    _safety = _dv.safety_self_check(
        PIPELINE_DIR, target,
        classify_url_fn=lambda _pd, _t, u, p:
        _verified_domain_check_scope(u, p, target))
    if not _safety.get("passed"):
        readiness["ready"] = False
        readiness["missing"] = list(readiness["missing"]) + [
            "safety_self_check"]
        readiness["checks"] = list(readiness["checks"]) + [{
            "input": "safety_self_check", "status": "fail",
            "detail": "safety self-check failed: %s" % _safety}]
    else:
        readiness["checks"] = list(readiness["checks"]) + [{
            "input": "safety_self_check", "status": "pass",
            "detail": "safety self-check passed"}]
    if not readiness["ready"]:
        log_approval(stage, tool, target, cmd, "DENIED",
                     "readiness preflight failed: missing %s"
                     % ", ".join(readiness["missing"]))
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target,
                "reason": ("Readiness preflight failed -- missing "
                           "inputs: %s"
                           % ", ".join(readiness["missing"])),
                "missing": readiness["missing"],
                "checks": readiness["checks"]}
    # Seal any active session (superseded by the new run).
    try:
        _ctx.seal_current_session(
            PIPELINE_DIR, "superseded by a new run (start_run)")
    except Exception as _h2_exc:
        _note_degraded("session seal failed (end of run): %s" % _h2_exc)
        pass
    session = _ctx.create_session(PIPELINE_DIR, target, playbook,
                                  readiness["playbook_version"], readiness)
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "run started: session %s" % session["session_id"])
    append_run(stage, tool, target, cmd, "ok",
               "run started: session %s, playbook %s v%s"
               % (session["session_id"], playbook,
                  readiness["playbook_version"]),
               session.get("saved_to", ""))
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "session_id": session["session_id"],
            "playbook": playbook,
            "playbook_version": readiness["playbook_version"],
            "readiness": readiness,
            "saved_to": session.get("saved_to", "")}


@mcp.tool()
def get_session_record(session_id: str = "") -> dict:
    """Read-only: a session record (the immutable process log) plus
    its hash-chain verification. With no session_id, the current
    session. The record is append-only: events are never edited, and
    verify_session_record recomputes the chain -- tampering breaks
    it. Reading a record needs no scope check (it is the audit trail,
    not target access)."""
    _record_client()
    if not session_id:
        cur = _ctx.current_session(PIPELINE_DIR)
        if not cur:
            return {"status": "not-established",
                    "tool": "get_session_record",
                    "reason": "no run started yet -- use start_run to "
                              "open a session record"}
        session_id = cur["session_id"]
    sess = _ctx.load_session(PIPELINE_DIR, session_id)
    if sess is None:
        return {"status": "refused", "tool": "get_session_record",
                "reason": "no session %r" % session_id}
    return {"status": "ok", "tool": "get_session_record",
            "session": sess,
            "verification": _ctx.verify_session_record(PIPELINE_DIR,
                                                       session_id)}


@mcp.tool()
def verify_domain(target: str, url: str = "",
                  purpose: str = "attack") -> dict:
    """Read-only: the verified-domain ownership check for one URL
    (Phase 3). Returns allowed/refused + the named reason code, so
    the console can check BEFORE proposing attack traffic. url
    defaults to the target. purpose: 'attack' (Target only) or
    'navigation' (Target + Accessible)."""
    _record_client()
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "verify_domain",
                "reason": why}
    check = _verified_domain_check(target, url or target, purpose)
    return {"status": "ok", "tool": "verify_domain", "target": target,
            "url": url or target, "purpose": purpose, **check}


@mcp.tool()
def record_session_event(session_id: str, event_type: str,
                         summary: str, stage: str = "",
                         tool: str = "") -> dict:
    """Record a process-log event in a session record (console
    reasoning summaries, decisions, observations -- the human-visible
    reasoning Perception's process log shows). No approval needed
    (bookkeeping, like append_run). event_type: reasoning | decision
    | observation | redirect | note. Refused when the session does
    not exist or is sealed."""
    _record_client()
    allowed_types = ("reasoning", "decision", "observation", "redirect",
                     "note")
    if event_type not in allowed_types:
        return {"status": "refused", "tool": "record_session_event",
                "reason": "event_type must be one of %s, got %r"
                          % (", ".join(allowed_types), event_type)}
    if not (summary or "").strip():
        return {"status": "refused", "tool": "record_session_event",
                "reason": "a session event needs a summary"}
    ok_e, reason = _ctx.append_session_event(
        PIPELINE_DIR, session_id, event_type, summary,
        actor="console", stage=stage, tool=tool)
    if not ok_e:
        return {"status": "refused", "tool": "record_session_event",
                "reason": reason}
    return {"status": "ok", "tool": "record_session_event",
            "session_id": session_id, "event_type": event_type}


# ------------------------------------------------------- Phase 4 helpers
def _find_finding(target: str, vuln_id: str = "", title: str = "",
                  url: str = ""):
    """Find one finding for a target in findings.json by vuln_id
    (stored or deterministic), title, or URL. Returns
    (finding, vuln_key) or (None, reason). Ambiguous (several
    matches) is a refusal, never a guess."""
    data = load_findings()
    tkey = _norm_target_key(target)
    entries = [f for f in data.get("findings", [])
               if _norm_target_key(f.get("target", "")) == tkey]
    if not entries:
        return None, ("no findings for target %s in findings.json"
                      % target)
    hits = []
    if vuln_id:
        vid = str(vuln_id).strip().lower()
        hits = [f for f in entries
                if _dv._vuln_key(f) == vid
                or str(f.get("vuln_id", "")).strip().lower() == vid]
    elif title:
        key = _norm_title(title)
        hits = [f for f in entries
                if _norm_title(f.get("finding", "")) == key]
    elif url:
        ukey = _norm_target_key(url)
        hits = [f for f in entries
                if _norm_target_key(f.get("url", "")) == ukey]
    else:
        return None, ("identify the finding: vuln_id, title or url")
    if len(hits) == 1:
        return hits[0], _dv._vuln_key(hits[0])
    if not hits:
        return None, "no finding matches that identity for this target"
    return None, ("%d findings match -- refine the identity (vuln_id "
                  "is unambiguous)" % len(hits))


def _prove_timeout_ceiling() -> int:
    """T4 (2026-11-29): the prove-stage per-step timeout ceiling was a hardcoded
    300 s. VERDICT_PROVE_TIMEOUT_MAX (seconds) sets it; bounded 30-3600, default
    900 (the discovery class default)."""
    try:
        v = int(os.environ.get("VERDICT_PROVE_TIMEOUT_MAX", "900"))
    except ValueError:
        v = 900
    return max(30, min(3600, v))


PROVE_TIMEOUT_MAX_S = _prove_timeout_ceiling()
# T4: stable reason codes for a finished prove run (the free-text evaluation
# reason is kept alongside them).
PROVE_REASON_CODES = ("proven", "not-proven", "step-timeout", "step-error")


def _prove_reason_code(results, evidence_level) -> str:
    """Map a finished prove run to one of PROVE_REASON_CODES."""
    errs = [str(r.get("error") or "") for r in (results or []) if r.get("error")]
    if any("timed out" in e.lower() or "timeout" in e.lower() for e in errs):
        return "step-timeout"
    if errs:
        return "step-error"
    if _dv.normalize_evidence_level(evidence_level) == _dv.PROVEN_LEVEL:
        return "proven"
    return "not-proven"


def _prove_step_execute(target: str, step: dict, timeout: int):
    """Execute ONE prove step through the MCP's scoped HTTP client
    (the prove sandbox: no shell, no arbitrary code -- every
    request goes through the same scope + domain checks as
    deterministic_probe). step: {method, path, headers, body}.
    Returns {status, headers, body, error?, attempts}. Caller
    handles domain checks + velocity + retry."""
    method = str(step.get("method", "GET") or "GET").upper()
    path = str(step.get("path", "/") or "/")
    if not path.startswith("/"):
        return {"error": "prove step path must start with '/'",
                "status": None, "headers": {}, "body": ""}
    if ".." in path.split("/"):
        return {"error": "prove step path must not contain '..'",
                "status": None, "headers": {}, "body": ""}
    hdrs = {}
    for name, value in (step.get("headers") or {}).items():
        if str(name).lower() in ("authorization", "cookie", "host"):
            return {"error": ("prove step header %r is refused -- auth "
                              "comes only from fresh stored creds" % name),
                    "status": None, "headers": {}, "body": ""}
        hdrs[str(name)] = str(value)
    auth = _creds.auth_status(target)
    if auth.get("basic_auth"):
        hdrs["Authorization"] = _creds.basic_auth_header(target)
    body = str(step.get("body", "") or "")
    if len(body.encode("utf-8")) > 8192:
        return {"error": "prove step body must be <= 8 KB",
                "status": None, "headers": {}, "body": ""}
    parts = urllib.parse.urlsplit(_norm_url(target))
    scheme, host = parts.scheme, parts.hostname or ""
    port = parts.port
    if scheme not in ("http", "https") or not host:
        return {"error": "prove target must be an http/https URL",
                "status": None, "headers": {}, "body": ""}
    try:
        conn_cls = (http.client.HTTPSConnection if scheme == "https"
                    else http.client.HTTPConnection)
        conn = conn_cls(host, port or (443 if scheme == "https" else 80),
                        timeout=max(5, min(PROVE_TIMEOUT_MAX_S, int(timeout or 30))))
        conn.request(method, path, body=body or None, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read(1024 * 1024)
        conn.close()
    except Exception as exc:
        return {"error": "probe error: %s" % exc,
                "status": None, "headers": {}, "body": ""}
    return {"status": resp.status,
            "headers": {k: v for k, v in resp.getheaders()},
            "body": raw.decode("utf-8", errors="replace")[:8000]}


def _session_events_for(vuln_id: str, title: str = ""):
    """Trace events from the current session record mentioning a
    finding (by vuln_id or title) -- the trace for the evidence
    package. Read-only; [] when no session exists."""
    try:
        cur = _ctx.current_session(PIPELINE_DIR)
        if not cur or not cur.get("session_id"):
            return []
        sess = _ctx.load_session(PIPELINE_DIR, cur["session_id"])
        if not sess:
            return []
        out = []
        for ev in sess.get("events", []) or []:
            blob = json.dumps(ev, default=str)
            if (vuln_id and vuln_id in blob) or \
                    (title and title[:40] in blob):
                out.append({"seq": ev.get("seq"), "ts": ev.get("ts"),
                            "type": ev.get("type"),
                            "summary": ev.get("summary", "")[:200]})
        return out
    except Exception:
        return []


@mcp.tool()
@_lifecycle
def audit_finding(target: str, vuln_id: str = "", title: str = "",
                  url: str = "", approved: bool = False) -> dict:
    """Stage E bookkeeping -- assign the specialist auditor for one
    finding (MDASH auditor shape). The auditor record is the
    per-class prompt + toolset + stop criterion + deterministic
    check + assertions. ROUTING, not skipping: it says which tool
    to use next; the full template set still runs. No approval
    needed (bookkeeping, like update_plan_task)."""
    _record_client()
    if not approved:
        return proposal("E", "audit_finding", target,
                        "assign auditor for %s" % (vuln_id or title),
                        "Writes the auditor assignment into the run's record. "
                        "Nothing changes until approved=true.")
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "audit_finding",
                "reason": why}
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "tool": "audit_finding",
                "target": target, "reason": key}
    cls, auditor = _dv.classify_vuln(finding)
    rec = _dv._update_record(PIPELINE_DIR, target, key, auditor=auditor,
                             vuln_class=cls)
    return {"status": "ok", "tool": "audit_finding", "target": target,
            "vuln_id": key,
            "finding": finding.get("finding", "")[:120],
            "vuln_class": cls, "auditor": auditor,
            "next": ("Run the auditor's toolset (%s), then "
                     "debate_finding, then prove_finding; the "
                     "validation itself is recorded with "
                     "validate_finding." % ", ".join(auditor["toolset"])),
            "record": rec}


@mcp.tool()
@_lifecycle
def debate_finding(target: str, vuln_id: str = "", title: str = "",
                   url: str = "", positions: str = "", approved: bool = False) -> dict:
    """Stage E bookkeeping -- record the debater cohort's positions
    for one finding (MDASH debate shape). The console plays the
    debaters: each position is {debater, reachable, exploitable,
    reasoning}. Unanimous-not-exploitable means the finding cannot
    be validated; a SPLIT (contested) debate MUST be resolved by
    the prove stage -- and a contested debate that passes prove is
    MORE credible than unanimous agreement alone. No approval
    needed (bookkeeping)."""
    _record_client()
    if not approved:
        return proposal("E", "debate_finding", target,
                        "record debate for %s" % (vuln_id or title),
                        "Writes debater positions and the recomputed confidence "
                        "into the run's record. Nothing changes until approved=true.")
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "debate_finding",
                "reason": why}
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "tool": "debate_finding",
                "target": target, "reason": key}
    try:
        pos = json.loads(positions or "[]")
    except Exception as exc:
        return {"status": "error", "tool": "debate_finding",
                "reason": "positions is not valid JSON: %s" % exc}
    res = _dv.debate_record(pos)
    if not res["ok"]:
        return {"status": "error", "tool": "debate_finding",
                "target": target, "reason": res["reason"]}
    rec = _dv._update_record(PIPELINE_DIR, target, key,
                             debate=res["record"])
    conf = _dv.compute_confidence(rec)
    _dv._update_record(PIPELINE_DIR, target, key,
                       confidence=conf["confidence"],
                       validation_status=conf["validation_status"])
    return {"status": "ok", "tool": "debate_finding", "target": target,
            "vuln_id": key, "debate": res["record"],
            "confidence": conf["confidence"],
            "validation_status": conf["validation_status"],
            "next": ("contested debate -- prove_finding must resolve "
                     "it" if res["record"]["outcome"] == "contested"
                     else ("unanimous-not-exploitable -- this finding "
                           "cannot be validated"
                           if res["record"]["outcome"] ==
                           "unanimous-not-exploitable"
                           else "proceed to prove_finding"))}


@mcp.tool()
@_lifecycle
def prove_finding(target: str, vuln_id: str = "", title: str = "",
                  url: str = "", poc_steps: str = "",
                  expected: str = "", timeout_seconds: int = 0,
                  approved: bool = False) -> dict:
    """Stage E -- the prove stage (MDASH prove shape): execute a PoC
    in the sandbox and grade the evidence. The sandbox is the MCP's
    own scoped probe executor (no shell, no arbitrary code): each
    poc_step is {method, path, headers, body} run through the same
    scope + verified-domain + velocity checks as
    deterministic_probe. expected is a JSON list of markers
    ({body_contains?, status?, header?}) that must be observed.
    Per-step timeout defaults to the class timeout (R10); a
    transient failure retries once (R11, cause-based retry).
    Evidence levels: proven (every marker observed) / observed /
    inferred / not-established."""
    _record_client()
    stage, tool = "E", "prove_finding"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    try:
        steps = json.loads(poc_steps or "[]")
        markers = json.loads(expected or "[]")
    except Exception as exc:
        return {"status": "error", "stage": stage, "tool": tool,
                "reason": "poc_steps/expected must be valid JSON: %s"
                          % exc}
    if not isinstance(steps, list) or not steps:
        return {"status": "error", "stage": stage, "tool": tool,
                "reason": "poc_steps must be a non-empty JSON list of "
                          "{method, path, headers, body} steps"}
    if not isinstance(markers, list):
        return {"status": "error", "stage": stage, "tool": tool,
                "reason": "expected must be a JSON list of markers"}
    cmd = ("prove %s: %d PoC steps on %s"
           % (vuln_id or title or url or "finding", len(steps), target))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Sandboxed PoC execution (Stage E): %d probe "
                        "steps against the in-scope target, each "
                        "domain-checked and velocity-checked, with "
                        "cause-based retry (transient causes only). "
                        "No shell, no arbitrary code -- every request "
                        "goes through the MCP's scoped probe executor."
                        % len(steps))
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "reason": key}
    # A finding the human marked false_positive is never proved.
    _pers = _dv.apply_personalization(PIPELINE_DIR, finding)
    if _pers and _pers.get("kind") == "false_positive":
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("this finding was marked false_positive by "
                           "the human (%s) -- it is not proved"
                           % _pers.get("reason", ""))}
    cls, _aud = _dv.classify_vuln(finding)
    try:
        timeout = int(timeout_seconds or 0) or \
            _dv.TASK_TIMEOUTS.get(cls, _dv.TASK_TIMEOUT_DEFAULT)
    except Exception:
        timeout = _dv.TASK_TIMEOUT_DEFAULT
    timeout = max(5, min(PROVE_TIMEOUT_MAX_S, timeout))
    # Velocity guardrail (R13): all steps must fit the stage cap.
    _vel = _dv.check_velocity(PIPELINE_DIR, stage, len(steps))
    if not _vel["allowed"]:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "code": "velocity-exceeded",
                "reason": _vel["reason"], "velocity": _vel}
    # Per-step verified-domain check (attack purpose for non-GET
    # steps, navigation for GET/HEAD without a body).
    base = _norm_url(target)
    for s in steps:
        if not isinstance(s, dict):
            return {"status": "error", "stage": stage, "tool": tool,
                    "reason": "each poc step must be an object"}
        _m = str(s.get("method", "GET") or "GET").upper()
        _purp = ("navigation" if _m in ("GET", "HEAD")
                 and not (s.get("body") or "") else "attack")
        _u = base.rstrip("/") + str(s.get("path", "/") or "/")
        _chk = _verified_domain_check_scope(_u, _purp, target)
        if not _chk["allowed"]:
            return _domain_refusal(stage, tool, target, cmd, _chk)
    results = []
    for i, s in enumerate(steps):
        attempts = 0
        res = None
        while attempts < _dv.RETRY_MAX_ATTEMPTS:
            attempts += 1
            res = _prove_step_execute(target, s, timeout)
            if not res.get("error"):
                break
            cause = _dv.classify_failure(res["error"])
            if not cause["retry"] or attempts >= _dv.RETRY_MAX_ATTEMPTS:
                break
            time.sleep(1)
        res = dict(res or {})
        res["step"] = i + 1
        res["attempts"] = attempts
        results.append(res)
    _dv.record_velocity(PIPELINE_DIR, stage, len(steps))
    evaluation = _dv.evaluate_proof(results, markers)
    reason_code = _prove_reason_code(results, evaluation["evidence_level"])
    rec = _dv._update_record(
        PIPELINE_DIR, target, key,
        prove={"steps": results, "expected": markers,
               "poc_steps": steps,
               "evidence_level": evaluation["evidence_level"],
               "reason": evaluation["reason"],
               "reason_code": reason_code,
               "timeout_seconds": timeout, "at": _now()})
    conf = _dv.compute_confidence(rec)
    _dv._update_record(PIPELINE_DIR, target, key,
                       confidence=conf["confidence"],
                       validation_status=conf["validation_status"])
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "prove %s: %s" % (key, evaluation["evidence_level"]))
    append_run(stage, tool, target, cmd, "ok",
               "prove %s: %s (%s)" % (key, evaluation["evidence_level"],
                                      evaluation["reason"]), "")
    record_progress("E", {"poc_attempts": 1,
                          "poc_proven": 1 if _dv.normalize_evidence_level(
                              evaluation["evidence_level"]) == _dv.PROVEN_LEVEL
                          else 0})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "vuln_id": key,
            "evidence_level": evaluation["evidence_level"],
            "reason": evaluation["reason"],
            "reason_code": reason_code,
            "markers_observed": evaluation["markers_observed"],
            "steps": results,
            "confidence": conf["confidence"],
            "validation_status": conf["validation_status"],
            "next": ("feed this record to import_validated_findings "
                     "(human-approved) to flip poc_status, or run "
                     "validate_finding to complete the three layers"
                     if _dv.normalize_evidence_level(
                         evaluation["evidence_level"]) == _dv.PROVEN_LEVEL
                     else "evidence is %s -- the finding is not "
                          "validated yet" % evaluation["evidence_level"])}


@mcp.tool()
@_lifecycle
def validate_finding(target: str, vuln_id: str = "", title: str = "",
                     url: str = "", llm_verdict: str = "",
                     assertions_proof: str = "",
                     probe_evidence: str = "",
                     approved: bool = False) -> dict:
    """Stage E -- three-layer validation (AWS shape): deterministic
    checks FIRST, then the LLM validator attempting active
    exploitation, then expert assertion-based proof. The console IS
    the LLM: it attempts the exploitation and passes llm_verdict
    {verdict, reasoning, attempts} -- the MCP records + shape-checks
    it (an 'exploitable' verdict without attempts is REJECTED).
    probe_evidence is the console's probe result for the
    deterministic layer {status, headers, body, url, marker,
    expected, as_other_role, as_own_role, object_id}. assertions_proof
    maps assertion id -> proof fields. A finding is 'validated' ONLY
    when deterministic is not disproved AND the LLM says exploitable
    AND every assertion is satisfied AND prove passed -- anything
    less is 'not validated yet'. A STATIC (Stage D) finding with no
    linked runtime test is never validated (validate the deployed
    app, not just the code). The record accumulates across calls:
    run the deterministic layer first, then add the LLM + assertion
    layers."""
    _record_client()
    stage, tool = "E", "validate_finding"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = ("validate %s on %s (three-layer: deterministic + LLM + "
           "assertions)" % (vuln_id or title or url or "finding", target))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Three-layer validation (Stage E): deterministic "
                        "checks first (from the console's probe "
                        "evidence), then the LLM validator's verdict, "
                        "then expert assertion proof. Nothing is marked "
                        "validated unless all three layers pass AND "
                        "prove_finding passed -- a partial result is "
                        "recorded as 'not validated yet', never as a "
                        "fake ok.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "reason": key}
    _pers = _dv.apply_personalization(PIPELINE_DIR, finding)
    if _pers and _pers.get("kind") == "false_positive":
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("this finding was marked false_positive by "
                           "the human (%s) -- it is not validated"
                           % _pers.get("reason", ""))}
    try:
        probe_ev = json.loads(probe_evidence) if probe_evidence else {}
        llm_v = json.loads(llm_verdict) if llm_verdict else None
        ass_p = json.loads(assertions_proof) if assertions_proof else None
    except Exception as exc:
        return {"status": "error", "stage": stage, "tool": tool,
                "reason": "llm_verdict/assertions_proof/probe_evidence "
                          "must be valid JSON: %s" % exc}
    cls, auditor = _dv.classify_vuln(finding)
    rec = _dv.validation_record(PIPELINE_DIR, target, key) or {}
    # Static findings (Stage D) need a linked runtime test.
    static = str(finding.get("stage", "") or "").upper() == "D"
    has_runtime = bool(probe_ev) or bool(rec.get("deterministic")) or \
        bool(rec.get("prove")) or bool(
            isinstance(finding.get("poc"), dict)
            and finding["poc"].get("output"))
    if static and not has_runtime:
        _dv._update_record(
            PIPELINE_DIR, target, key, vuln_class=cls, auditor=auditor,
            confidence="not-established",
            validation_status="not validated yet")
        return {"status": "ok", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "confidence": "not-established",
                "validation_status": "not validated yet",
                "reason": ("STATIC finding with no linked runtime test "
                           "-- it is NOT validated until a runtime test "
                           "confirms it in the deployed app (validate "
                           "the deployed app, not just the code)")}
    # Layer 1: deterministic (first -- before any LLM work).
    collab = None
    if cls == "ssrf":
        try:
            cur = _ctx.current_session(PIPELINE_DIR)
            rid = (cur or {}).get("session_id") or "default"
            collab = _dv.collaborator_callbacks(PIPELINE_DIR, rid)
            collab = {"token": "", "callbacks": collab.get("callbacks", [])}
            toks = _dv._read_json(_dv.collaborator_path(PIPELINE_DIR, rid),
                              {}) or {}
            if (toks.get("tokens") or []):
                collab["token"] = toks["tokens"][-1].get("token", "")
        except Exception:
            collab = None
    det = _dv.deterministic_validate(cls, finding, probe_ev, collab)
    updates = {"vuln_class": cls, "auditor": auditor,
               "deterministic": det}
    # Layer 2: LLM validator (console-performed, MCP shape-checks).
    if llm_v is not None:
        llm_res = _dv.llm_validate_record(llm_v)
        if not llm_res["ok"]:
            return {"status": "error", "stage": stage, "tool": tool,
                    "target": target, "vuln_id": key,
                    "reason": llm_res["reason"]}
        updates["llm"] = llm_res["record"]
    # Layer 3: assertion-based proof.
    if ass_p is not None:
        updates["assertions"] = _dv.assertion_validate(cls, ass_p)
    rec = _dv._update_record(PIPELINE_DIR, target, key, **updates)
    conf = _dv.compute_confidence(rec)
    rec = _dv._update_record(PIPELINE_DIR, target, key,
                             confidence=conf["confidence"],
                             validation_status=conf["validation_status"])
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "validate %s: %s (%s)"
                 % (key, conf["validation_status"], conf["reason"]))
    append_run(stage, tool, target, cmd, "ok",
               "validate %s: %s (%s)"
               % (key, conf["validation_status"], conf["reason"]), "")
    record_progress("E", {"validations_recorded": 1,
                          "validated": 1 if conf["validation_status"]
                          == "validated" else 0})
    open_layers = []
    if not rec.get("llm"):
        open_layers.append("llm_verdict")
    if not rec.get("assertions"):
        open_layers.append("assertions_proof")
    if _dv.normalize_evidence_level(
            (rec.get("prove") or {}).get("evidence_level")) != _dv.PROVEN_LEVEL:
        open_layers.append("prove_finding (evidence_level proven)")
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "vuln_id": key,
            "vuln_class": cls,
            "deterministic": det,
            "llm": rec.get("llm"),
            "assertions": rec.get("assertions"),
            "prove": rec.get("prove"),
            "confidence": conf["confidence"],
            "validation_status": conf["validation_status"],
            "reason": conf["reason"],
            "open_layers": open_layers,
            "next": ("feed this record to import_validated_findings "
                     "(human-approved) to flip poc_status"
                     if conf["validation_status"] == "validated"
                     else ("still open: %s" % ", ".join(open_layers)
                           if open_layers else conf["reason"]))}


@mcp.tool()
def get_evidence_package(target: str, vuln_id: str = "", title: str = "",
                         url: str = "") -> dict:
    """Evidence package (AWS review-findings bar) -- description + risk
    reasoning (CVSS breakdown when recorded, never invented) + steps to
    reproduce (requests/responses, triggering parameters) + verification
    script (confirmed findings only, env vars redacted, 'review before
    running') + trace actions & logs. A static finding with no linked
    runtime test is flagged, not validated. This writes the verification
    script artifact to runs/ (never findings.json or stage state)."""
    _record_client()
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "get_evidence_package",
                "reason": why}
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "tool": "get_evidence_package",
                "target": target, "reason": key}
    rec = _dv.validation_record(PIPELINE_DIR, target, key)
    events = _session_events_for(key, finding.get("finding", ""))
    pkg = _dv.evidence_package(PIPELINE_DIR, target, finding, rec,
                               events)
    saved_to = ""
    if pkg["verification_script"]:
        path = (PIPELINE_DIR / "runs" /
                ("%s%s.sh" % (_dv.VERIFY_SCRIPT_PREFIX, key)))
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(pkg["verification_script"],
                            encoding="utf-8")
            os.chmod(path, 0o644)
            saved_to = str(path)
        except Exception as exc:
            return {"status": "error",
                    "tool": "get_evidence_package",
                    "reason": "could not write the verification script: "
                              "%s" % exc}
    return {"status": "ok", "tool": "get_evidence_package",
            "target": target, "vuln_id": key,
            "evidence_package": pkg, "saved_to": saved_to}


@mcp.tool()
def dedup_findings(target: str = "") -> dict:
    """Read-only analysis: patch-based dedup (MDASH) -- collapse
    semantically equivalent findings by the FIX that would resolve
    them. The fix signature is (vuln class, URL path template,
    parameter). This is IN ADDITION to the existing fingerprint
    dedup in triage_findings (never a replacement); nothing is
    deleted, ever."""
    _record_client()
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "dedup_findings",
                "reason": why}
    data = load_findings()
    tkey = _norm_target_key(target)
    entries = [f for f in data.get("findings", [])
               if _norm_target_key(f.get("target", "")) == tkey]
    groups = _dv.patch_dedup_groups(entries)
    return {"status": "ok", "tool": "dedup_findings", "target": target,
            "total": len(entries),
            "patch_groups": groups,
            "groups": len(groups),
            "findings_in_groups": sum(g["count"] for g in groups),
            "note": ("Groups share one fix (same class + path "
                     "template + parameter). The canonical entry is "
                     "the highest severity in the group. Fingerprint "
                     "dedup still lives in triage_findings.")}


@mcp.tool()
@_lifecycle
def record_personalization(target: str = "", vuln_id: str = "",
                           fingerprint: str = "", kind: str = "",
                           reason: str = "", new_value: str = "",
                           original_value: str = "",
                           vuln_class: str = "",
                           path_template: str = "",
                           parameter: str = "",
                           approved: bool = False) -> dict:
    """Stage F -- learn from a human edit (Findings Personalization).
    kind: false_positive | severity_change | accepted_risk | note.
    The edit applies to the named finding AND to similar findings
    in future runs (same class + path template + parameter); the
    most recent edit wins. The Personalization-changes section in
    get_findings shows original vs personalized + reasoning.
    findings.json is NEVER modified -- the edit is an overlay.
    Proposal first; the human's edit is recorded on approval."""
    _record_client()
    stage, tool = "F", "record_personalization"
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = ("record personalization: %s on %s"
           % (kind or "edit", vuln_id or fingerprint or
              (vuln_class + " " + path_template)))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Record a human edit (%s) for %s: %s. It will "
                        "apply to this finding and to similar findings "
                        "in future runs (same class + path template + "
                        "parameter); the most recent edit wins. "
                        "findings.json is never modified -- this is an "
                        "overlay shown in get_findings."
                        % (kind or "edit",
                           vuln_id or fingerprint or path_template,
                           reason or "(no reason given -- a reason is "
                           "required on approval)"))
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    finding = None
    if vuln_id:
        finding, key = _find_finding(target, vuln_id, "", "")
        if finding is None:
            return {"status": "refused", "stage": stage, "tool": tool,
                    "target": target, "reason": key}
    elif fingerprint:
        data = load_findings()
        tkey = _norm_target_key(target)
        hits = [f for f in data.get("findings", [])
                if _norm_target_key(f.get("target", "")) == tkey
                and str(f.get("fingerprint", "")).strip() == fingerprint.strip()]
        if len(hits) != 1:
            return {"status": "refused", "stage": stage, "tool": tool,
                    "target": target,
                    "reason": ("fingerprint %r matches %d findings for "
                               "this target -- use vuln_id"
                               % (fingerprint, len(hits)))}
        finding = hits[0]
    if finding is not None:
        cls, _ = _dv.classify_vuln(finding)
        vuln_class = vuln_class or cls
        path_template = path_template or _dv._path_template(
            str(finding.get("url", "") or ""))
        parameter = parameter or finding.get("parameter", "")
        if not original_value:
            original_value = (finding.get("severity", "unknown")
                              if kind == "severity_change" else
                              finding.get("finding", "")[:80])
    edit = {"kind": kind, "reason": reason, "new_value": new_value,
            "original_value": original_value,
            "vuln_id": vuln_id or None,
            "fingerprint": fingerprint or None,
            "vuln_class": vuln_class or None,
            "path_template": path_template or None,
            "parameter": parameter or None}
    res = _dv.record_personalization_edit(PIPELINE_DIR, edit)
    if not res["ok"]:
        return {"status": "error", "stage": stage, "tool": tool,
                "target": target, "reason": res["reason"]}
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "personalization %s recorded" % kind)
    append_run(stage, tool, target, cmd, "ok",
               "personalization %s recorded (%s)"
               % (kind, res["edit"].get("at", "")), "")
    record_progress("F", {"personalization_edits": 1})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "edit": res["edit"],
            "note": ("Applies to this finding and to similar findings "
                     "in future runs; most recent edit wins; see "
                     "get_findings (show_unverified=true) for the "
                     "Personalization-changes section.")}


@mcp.tool()
@_lifecycle
def build_attack_paths(target: str = "",
                       approved: bool = False) -> dict:
    """Stage F -- chain findings into attack paths (from the Phase 3
    context graph): an edge A -> B exists when A and B share a path
    prefix AND A's class enables B's class. Chains run to length 4
    and are scored by length + max severity + proximity to a
    critical asset. Saved to runs/attack-paths-<host>.json."""
    _record_client()
    stage, tool = "F", "build_attack_paths"
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = "build attack paths for %s" % target
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Chain the target's findings into attack paths "
                        "using the context graph (assets + endpoints): "
                        "edges need a shared path prefix AND a class "
                        "that enables the next class. Chains score by "
                        "length + severity + proximity to critical "
                        "assets. Saved to runs/attack-paths-<host>.json.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    data = load_findings()
    tkey = _norm_target_key(target)
    entries = [f for f in data.get("findings", [])
               if _norm_target_key(f.get("target", "")) == tkey]
    paths = _dv.build_attack_paths(PIPELINE_DIR, target, entries)
    path = (PIPELINE_DIR / "runs" /
            ("%s%s.json" % (_dv.ATTACK_PATHS_PREFIX,
                            _dv._slug(target))))
    paths["target"] = target
    saved = _dv._write_json(path, paths)
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "attack paths: %d chains" % paths["chains_total"])
    append_run(stage, tool, target, cmd, "ok",
               "attack paths: %d chains (%d findings)"
               % (paths["chains_total"], len(entries)), "")
    record_progress("F", {"attack_paths_built": paths["chains_total"]})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "chains_total": paths["chains_total"],
            "chains": paths["chains"],
            "proximity": paths["proximity"],
            "saved_to": str(path) if saved else ""}


@mcp.tool()
@_lifecycle
def prioritize_findings(target: str = "",
                        approved: bool = False) -> dict:
    """Stage F -- rank findings by reachability + exploitability +
    asset criticality + attack-path proximity (not CVSS alone).
    Each entry carries a 'why prioritized' explanation naming the
    contributing factors. Saved to runs/prioritization-<host>.json."""
    _record_client()
    stage, tool = "F", "prioritize_findings"
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = "prioritize findings for %s" % target
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Rank the target's findings by reachability "
                        "(live endpoint?) + exploitability (validated "
                        "? ) + asset criticality (on/near a critical "
                        "asset?) + attack-path proximity (in a chain?) "
                        "+ severity -- not CVSS alone. Each entry gets "
                        "a 'why prioritized' explanation. Saved to "
                        "runs/prioritization-<host>.json.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    data = load_findings()
    tkey = _norm_target_key(target)
    entries = [f for f in data.get("findings", [])
               if _norm_target_key(f.get("target", "")) == tkey]
    ranked = _dv.prioritize_findings(PIPELINE_DIR, target, entries)
    path = (PIPELINE_DIR / "runs" /
            ("%s%s.json" % (_dv.PRIORITIZATION_PREFIX,
                            _dv._slug(target))))
    saved = _dv._write_json(path, {"target": target, "ranked": ranked,
                               "generated_at": _now()})
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "prioritized %d findings" % len(ranked))
    append_run(stage, tool, target, cmd, "ok",
               "prioritized %d findings" % len(ranked), "")
    record_progress("F", {"findings_prioritized": len(ranked)})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "ranked": ranked,
            "saved_to": str(path) if saved else ""}


@mcp.tool()
@_lifecycle
def mint_collaborator_token(target: str = "", run_id: str = "",
                            approved: bool = False) -> dict:
    """Stage C -- mint a per-run collaborator token for out-of-band
    detection (SSRF / blind XSS / etc.) and start the loopback
    listener (127.0.0.1, ephemeral port) that records callbacks.
    The token is recorded in the run record. The listener is
    loopback-only: a target that cannot reach this box's loopback
    must use an external collaborator service with this token and
    report callbacks via collaborator_callbacks. The token itself
    is never written to approvals.log or findings.json runs[]."""
    _record_client()
    stage, tool = "C", "mint_collaborator_token"
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    if not run_id:
        cur = _ctx.current_session(PIPELINE_DIR)
        run_id = (cur or {}).get("session_id") or "default"
    cmd = "mint collaborator token for run %s" % run_id
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Mint a per-run collaborator token (SSRF / "
                        "blind-XSS out-of-band detection) and start the "
                        "loopback listener that records callbacks. The "
                        "token is recorded in runs/collaborator-"
                        "<run>.json. The listener is loopback-only.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    minted = _dv.mint_collaborator_token(PIPELINE_DIR, run_id)
    listener = _dv.start_collaborator_listener(PIPELINE_DIR, run_id)
    templates = dict(minted.get("payload_templates") or {})
    if listener.get("running") and listener.get("port"):
        # The module mints the token before the listener exists, so
        # its template URL carries port None -- rebuild it with the
        # real loopback port so the console can use it directly.
        templates["url"] = ("http://127.0.0.1:%d/%s"
                            % (listener["port"], minted["token"]))
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "collaborator token minted for run %s" % run_id)
    append_run(stage, tool, target, cmd, "ok",
               "collaborator token minted for run %s (listener %s)"
               % (run_id, "up on 127.0.0.1:%s" % listener.get("port")
                  if listener.get("running") else "not running: %s"
                  % listener.get("reason", "")),
               minted.get("saved_to", ""))
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "run_id": run_id,
            "token": minted["token"],
            "listener": listener,
            "payload_templates": templates,
            "saved_to": minted.get("saved_to", ""),
            "note": ("Use this token in SSRF / blind-XSS payloads. "
                     "Callbacks are listed with "
                     "collaborator_callbacks; SSRF findings are proven "
                     "only when a callback is recorded.")}


@mcp.tool()
@_lifecycle
def collaborator_callbacks(target: str = "", run_id: str = "",
                           evidence: str = "", stop: bool = False, approved: bool = False) -> dict:
    """Read + record collaborator callbacks for a run. With no
    evidence: list the callbacks the loopback listener recorded.
    With evidence (JSON {token, ...}): record a callback observed
    via an external collaborator service -- the evidence must name
    the token that called back (a bare 'it worked' is refused).
    stop=true stops the listener. No approval needed (bookkeeping)."""
    _record_client()
    if (evidence or stop) and not approved:
        return proposal("E", "collaborator_callbacks", target,
                        "record/stop collaborator callbacks for run %s" % run_id,
                        "Writes collaborator callback evidence or stops the "
                        "listener for this run. Nothing changes until approved=true.")
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "collaborator_callbacks",
                "reason": why}
    if not run_id:
        cur = _ctx.current_session(PIPELINE_DIR)
        run_id = (cur or {}).get("session_id") or "default"
    recorded = None
    if evidence:
        try:
            ev = json.loads(evidence)
        except Exception as exc:
            return {"status": "error",
                    "tool": "collaborator_callbacks",
                    "reason": "evidence must be valid JSON: %s" % exc}
        res = _dv.record_collaborator_callback(PIPELINE_DIR, run_id, ev)
        if not res["ok"]:
            return {"status": "error",
                    "tool": "collaborator_callbacks",
                    "reason": res["reason"]}
        recorded = res["callback"]
    stopped = None
    if stop:
        stopped = _dv.stop_collaborator_listener(run_id)
    cbs = _dv.collaborator_callbacks(PIPELINE_DIR, run_id)
    return {"status": "ok", "tool": "collaborator_callbacks",
            "target": target, "run_id": run_id,
            "callbacks": cbs["callbacks"],
            "callback_count": cbs["callback_count"],
            "tokens": cbs["tokens"],
            "listener": cbs["listener"],
            "recorded": recorded, "stopped": stopped}


def _human_stop_or_redirect(session_id, target, mode, note, approved):
    """R7 (WS-SERVER). Human Stop is terminal and labelled: the stage command trees
    are killed, running stages become `stopped`, and the session is sealed as its
    immutable record. Human Redirect pauses the run with the human's note; stages in
    progress wait for the redirect (waiting-for-input, for=redirect) and
    resume_run(mode="current") takes the re-planned version. Proposal first:
    approved=false changes nothing."""
    running = [s for s in STAGES if stage_run_record(s).get("run_status") == "running"]
    note = str(note or "").strip()
    if mode == "redirect" and not note:
        return {"status": "refused", "tool": "pause_run", "target": target,
                "reason": "redirect needs a note that says the new direction; it is recorded in the session"}
    cmd = "%s run %s" % (mode, session_id)
    if not approved:
        if mode == "stop":
            return proposal("R", "pause_run", target, cmd + " (stop)",
                            "STOP run %s: kill the running command(s) of stage(s) [%s], mark them "
                            "stopped (terminal, labelled 'stopped by human') and seal the session "
                            "record. A stopped run cannot continue. Nothing is killed until you "
                            "approve." % (session_id, ", ".join(running) or "none"))
        return proposal("R", "pause_run", target, cmd + " (redirect)",
                        "REDIRECT run %s: pause the run and record your note (%s). Stages in progress "
                        "wait for the redirect; resume_run(mode=current) then runs the re-planned "
                        "version. Nothing changes until you approve." % (session_id, note[:200]))
    if mode == "stop":
        killed = {}
        for s in STAGES:
            labels = stop_active_process(s)
            if labels:
                killed[s] = labels
        for s in running:
            set_stage_run_status(s, "stopped", reason="stopped by human")
        ok_seal, _sealed = _ctx.seal_session(PIPELINE_DIR, session_id,
                                             "human STOP (stages: %s)" % (", ".join(running) or "none"))
        log_approval("R", "pause_run", target, cmd + " (stop)", "APPROVED",
                     "human stopped run %s (stages: %s)" % (session_id, ", ".join(running) or "none"))
        append_run("R", "pause_run", target, cmd + " (stop)", "ok",
                   "run %s stopped by human" % session_id, "")
        return {"status": "ok", "tool": "pause_run", "mode": "stop", "target": target,
                "stopped_stages": running, "killed": killed,
                "session_sealed": bool(ok_seal), "terminal": True}
    ok_p, sess_or_reason = _ctx.pause_session(PIPELINE_DIR, session_id)
    if not ok_p:
        return {"status": "refused", "tool": "pause_run", "target": target,
                "reason": sess_or_reason}
    for s in running:
        set_stage_run_status(s, "paused")
        _set_waiting(s, "redirect", "pause_run", cmd, note=note)
    log_approval("R", "pause_run", target, cmd + " (redirect)", "APPROVED",
                 "human redirected run %s: %s" % (session_id, note[:160]))
    append_run("R", "pause_run", target, cmd + " (redirect)", "ok",
               "run %s paused for redirect" % session_id, "")
    return {"status": "ok", "tool": "pause_run", "mode": "redirect", "target": target,
            "paused_stages": running, "note": note, "waiting_for": "redirect",
            "resume": "resume_run(mode=current) runs the re-planned version"}


@mcp.tool()
@_lifecycle
def pause_run(session_id: str = "",
              approved: bool = False, mode: str = "pause",
              note: str = "") -> dict:
    """Pause a run (R4): after preflight, a run can be paused and
    resumed within 7 days with the same run ID, version+1. Pausing
    writes a checkpoint (stage snapshot + plan version + findings
    count + scope hash) and flips every running stage to 'paused' --
    a paused stage is never flipped to 'stalled' by the
    no-progress timer, and no stage tool executes while the run is
    paused (the gate refuses with run-paused)."""
    _record_client()
    if not session_id:
        cur = _ctx.current_session(PIPELINE_DIR)
        session_id = (cur or {}).get("session_id") or ""
    if not session_id:
        return {"status": "refused", "tool": "pause_run",
                "reason": "no session to pause -- start a run with "
                          "start_run first"}
    sess = _ctx.load_session(PIPELINE_DIR, session_id)
    if not sess:
        return {"status": "refused", "tool": "pause_run",
                "reason": "unknown session %s" % session_id}
    target = sess.get("target") or (load_scope() or [""])[0]
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "pause_run",
                "reason": why}
    mode = str(mode or "pause").strip().lower()
    if mode not in ("pause", "stop", "redirect"):
        return {"status": "refused", "tool": "pause_run", "target": target,
                "reason": "mode must be pause, stop or redirect (got %r)" % mode}
    if mode in ("stop", "redirect"):
        return _human_stop_or_redirect(session_id, target, mode, note, approved)
    cmd = "pause run %s" % session_id
    if not approved:
        return proposal("R", "pause_run", target, cmd,
                        "Pause run %s: write a checkpoint (stage "
                        "snapshot + plan version + findings count + "
                        "scope hash) and flip running stages to "
                        "'paused'. Resumable within 7 days with the "
                        "same run ID, version+1." % session_id)
    # Which stages were running -- restored on resume (derived from
    # the checkpoint's stage snapshot).
    paused_stages = [s for s in STAGES
                     if stage_run_record(s).get("run_status") == "running"]
    ok_p, sess_or_reason = _ctx.pause_session(PIPELINE_DIR, session_id)
    if not ok_p:
        return {"status": "refused", "tool": "pause_run",
                "reason": sess_or_reason}
    sess = sess_or_reason
    checkpoint = _ctx.load_checkpoint(PIPELINE_DIR, session_id) or {}
    for s in paused_stages:
        set_stage_run_status(s, "paused")
    log_approval("R", "pause_run", target, cmd, "APPROVED",
                 "run %s paused (stages: %s)"
                 % (session_id, ", ".join(paused_stages) or "none"))
    append_run("R", "pause_run", target, cmd, "ok",
               "run %s paused" % session_id, "")
    return {"status": "ok", "tool": "pause_run", "target": target,
            "session": sess, "checkpoint": checkpoint,
            "paused_stages": paused_stages,
            "resume_window_days": 7}


@mcp.tool()
@_lifecycle
def resume_run(session_id: str = "", mode: str = "same",
               overrides: str = "", approved: bool = False) -> dict:
    """Resume a paused run (R4): same run ID, version+1, within the
    7-day window, findings kept, stages restored to the state they
    were paused in. mode: same (as paused) | current (take the
    current plan version) | overrides (JSON {key: value} of allowed
    overrides: budget_requests, plan_version). Refuses when the run
    is not paused, the window passed, or the checkpoint does not
    match."""
    _record_client()
    if not session_id:
        cur = _ctx.current_session(PIPELINE_DIR)
        session_id = (cur or {}).get("session_id") or ""
    if not session_id:
        return {"status": "refused", "tool": "resume_run",
                "reason": "no session to resume"}
    sess = _ctx.load_session(PIPELINE_DIR, session_id)
    if not sess:
        return {"status": "refused", "tool": "resume_run",
                "reason": "unknown session %s" % session_id}
    target = sess.get("target") or (load_scope() or [""])[0]
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "resume_run",
                "reason": why}
    try:
        ov = json.loads(overrides) if overrides else None
    except Exception as exc:
        return {"status": "error", "tool": "resume_run",
                "reason": "overrides must be valid JSON: %s" % exc}
    cmd = "resume run %s (mode %s)" % (session_id, mode)
    if not approved:
        return proposal("R", "resume_run", target, cmd,
                        "Resume paused run %s with the same run ID, "
                        "version+1 (findings kept, stages restored to "
                        "their paused state). Mode '%s'. The checkpoint "
                        "is verified against the current scope + plan "
                        "version before resuming."
                        % (session_id, mode))
    # Which stages were running when paused (from the checkpoint's
    # stage snapshot) -- restored to running on resume.
    checkpoint = _ctx.load_checkpoint(PIPELINE_DIR, session_id) or {}
    restored = [s for s, snap in (checkpoint.get("stages") or {}).items()
                if (snap or {}).get("run_status") == "running"]
    ok_r, sess_or_reason = _ctx.resume_session(
        PIPELINE_DIR, session_id, mode=mode, overrides=ov)
    if not ok_r:
        return {"status": "refused", "tool": "resume_run",
                "reason": sess_or_reason}
    sess = sess_or_reason
    # BUG-2: completions held by the pause fence are applied now
    # (the session is active again). A held stage is DONE, not
    # running -- it is excluded from the restore-to-running list,
    # and its held completion is applied after the restore, so the
    # restore never overwrites the completion.
    _held = _load_held_completions(session_id)
    _held_stages = {str(h.get("stage", "")).upper() for h in _held
                    if isinstance(h, dict)}
    restored = [s for s in restored if s not in _held_stages]
    for s in restored:
        set_stage_run_status(s, "running")
    _applied = _apply_held_completions(session_id)
    log_approval("R", "resume_run", target, cmd, "APPROVED",
                 "run %s resumed, version %s"
                 % (session_id, sess.get("version")))
    append_run("R", "resume_run", target, cmd, "ok",
               "run %s resumed (version %s)"
               % (session_id, sess.get("version")), "")
    return {"status": "ok", "tool": "resume_run", "target": target,
            "session": sess, "restored_stages": restored,
            "held_completions_applied": _applied}


@mcp.tool()
def wait_for_stage_terminal(stage: str, timeout_seconds: int = 120) -> dict:
    """Gate watchdog (R14): poll a stage until it reaches a terminal
    state -- complete, complete-at-budget, complete-partial, failed,
    stopped, degraded, stalled, not-established -- then return it.
    'waiting-for-input' and 'paused' are reportable outcomes, never
    returned as 'done'. Times out after timeout_seconds (default
    120, max 900) with status 'timeout'. Never returns a mid-flight
    state as final."""
    _record_client()
    stage = str(stage or "").upper()
    if stage not in STAGES and stage != "R":
        return {"status": "error", "tool": "wait_for_stage_terminal",
                "reason": "stage must be one of A-G or R"}
    try:
        timeout = int(timeout_seconds or 120)
    except Exception:
        timeout = 120
    timeout = max(10, min(900, timeout))
    started = time.time()
    while True:
        check_no_progress(stage)
        rec = stage_run_record(stage)
        status = rec.get("run_status", "not-established")
        if status in TERMINAL_RUN_STATES:
            return {"status": "terminal", "stage": stage,
                    "run_status": status,
                    "record": rec,
                    "waited_s": round(time.time() - started, 1)}
        if status in ("waiting-for-input", "paused"):
            return {"status": status, "stage": stage,
                    "run_status": status,
                    "record": rec,
                    "waited_s": round(time.time() - started, 1)}
        if time.time() - started >= timeout:
            return {"status": "timeout", "stage": stage,
                    "run_status": status,
                    "record": rec,
                    "waited_s": round(time.time() - started, 1),
                    "note": ("Stage is still %s after %ds -- not "
                             "terminal. Poll again; never treat a "
                             "mid-flight state as final."
                             % (status, timeout))}
        time.sleep(5)


def _run_complete_state():
    """(complete, pending_stages). A run is complete when every stage is
    terminal (done or na). Read-only."""
    st = load_stage_state()
    pending = [s for s in STAGES
               if (st.get("stages", {}).get(s, {}) or {}).get("status")
               not in ("done", "na")]
    return (not pending), pending


def _end_of_run_target():
    st = load_stage_state()
    return st.get("target") or (load_scope()[0] if load_scope() else "")


@mcp.tool()
def end_of_run() -> dict:
    """Read-only. When every stage (A-G and R) is terminal, returns the
    end-of-run question the CONSOLE must ask the human: clear the stored
    target credentials and session data, retest the scan, or keep
    everything. This tool never acts on its own; the choice is made
    through end_of_run_action (proposal first, then approved=true)."""
    _record_client()
    target = _end_of_run_target()
    complete, pending = _run_complete_state()
    if not complete:
        return {"status": "pending", "tool": "end_of_run", "target": target,
                "pending_stages": pending,
                "note": "Run not finished. Open stages: %s. The end-of-run "
                        "question is asked only after every stage is done or "
                        "marked N/A." % ", ".join(pending)}
    creds = _creds.list_target_credentials()
    cred_txt = (", ".join(creds) if creds
                else "no target credential files are stored")
    return {
        "status": "ready", "tool": "end_of_run", "target": target,
        "question": ("All verdict stages are done for %s. What next: clear "
                     "the stored credentials and session data, retest the "
                     "scan, or keep everything as it is?" % target),
        "options": [
            {"action": "clear_credentials",
             "label": "Clear credentials and session data",
             "detail": ("Deletes: %s. Findings, reports and run records are "
                        "kept." % cred_txt)},
            {"action": "retest",
             "label": "Retest the scan",
             "detail": ("Keeps credentials and findings; resets all stages "
                        "to pending for the same target so they can run "
                        "again.")},
            {"action": "keep",
             "label": "Keep everything as it is",
             "detail": "No change."},
        ],
        "instruction": ("ASK THE HUMAN this question with these options. "
                        "Then call end_of_run_action with the chosen action "
                        "(approved omitted first to show the proposal)."),
    }


@mcp.tool()
@_lifecycle
def end_of_run_action(action: str, approved: bool = False) -> dict:
    """Carry out the human's end-of-run choice: clear_credentials, retest,
    or keep. Refused until every stage is terminal. Proposal first; nothing
    changes without approved=true."""
    _record_client()
    stage, tool = "R", "end_of_run_action"
    action = (action or "").strip().lower()
    target = _end_of_run_target()
    if action not in ("clear_credentials", "retest", "keep"):
        return {"status": "refused", "tool": tool, "target": target,
                "reason": "unknown action %r -- use clear_credentials, "
                          "retest or keep" % action}
    complete, pending = _run_complete_state()
    if not complete:
        return {"status": "refused", "tool": tool, "target": target,
                "reason": "run not finished; open stages: %s"
                          % ", ".join(pending)}
    creds = _creds.list_target_credentials()
    cmd = {"clear_credentials": "delete target credential files: %s"
                                % (", ".join(creds) or "none"),
           "retest": "reset all stages to pending for %s (credentials and "
                     "findings kept)" % target,
           "keep": "no change"}[action]
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "End-of-run choice '%s' for %s: %s. Nothing is "
                        "changed until approved." % (action, target, cmd))
    if action == "clear_credentials":
        res = _creds.clear_target_credentials()
        note = ("cleared target credentials: removed %s; failed %s"
                % (res["removed"] or "none", res["failed"] or "none"))
        log_approval(stage, tool, target, cmd, "APPROVED", note)
        append_run(stage, tool, target, cmd,
                   "ok" if not res["failed"] else "failed", note, "")
        return {"status": "ok" if not res["failed"] else "error",
                "tool": tool, "target": target, "action": action,
                "removed": res["removed"], "failed": res["failed"],
                "kept": "findings, reports, run records, scope"}
    if action == "retest":
        _reset_stage_state(target)
        note = ("retest chosen: all stages reset to pending for %s; "
                "credentials and findings kept" % target)
        log_approval(stage, tool, target, cmd, "APPROVED", note)
        append_run(stage, tool, target, cmd, "ok", note, "")
        return {"status": "ok", "tool": tool, "target": target,
                "action": action, "note": note}
    note = "kept everything as it is for %s" % target
    log_approval(stage, tool, target, cmd, "APPROVED", note)
    return {"status": "ok", "tool": tool, "target": target,
            "action": action, "note": note}


REPRODUCTION_DISPOSITIONS = ("refuted_by_control", "refuted_by_evidence",
                             "needs_manual_test", "observed", "inconclusive")


def _candidate_rows(data, target, fingerprint="", title=""):
    """Unvalidated candidates of `target` matching a fingerprint (preferred)
    or a title substring. Never returns validated rows."""
    out = []
    for f in data.get("findings", []):
        if not _same_target(str(f.get("target", "")), target):
            continue
        if str(f.get("poc_status", "")).strip().lower() == "validated":
            continue
        if fingerprint:
            if str(f.get("fingerprint", "")) == fingerprint:
                out.append(f)
        elif title and title.lower() in str(
                f.get("finding") or f.get("title") or "").lower():
            out.append(f)
    return out


def _undispositioned_candidates(target):
    """Unvalidated candidates of the target with NO recorded reproduction
    disposition. Stage E cannot be marked done while any remain."""
    data = load_findings()
    return [f for f in data.get("findings", [])
            if _same_target(str(f.get("target", "")), target)
            and str(f.get("poc_status", "")).strip().lower() != "validated"
            and not (f.get("reproduction") or {}).get("disposition")]


@mcp.tool()
@_lifecycle
def record_reproduction(target: str, fingerprint: str = "", title: str = "",
                        disposition: str = "", commands: str = "",
                        output: str = "", approved: bool = False) -> dict:
    """Attach reproduction steps to ONE unvalidated candidate, without ever
    marking it validated. `disposition` says what the steps established:
      refuted_by_control -- the candidate's response is identical to a random
                            control path (a catch-all), so the candidate is not
                            evidence of the file/endpoint. Only a human marks
                            it false-positive.
      refuted_by_evidence -- the response itself contradicts the claim (e.g. the
                            CSP header does not contain the reported directive).
      needs_manual_test  -- a safe reproduction exists but it must be run by a
                            human (e.g. a request-smuggling test); the commands
                            are exact, for that human.
      observed           -- the commands show the observation (header, banner,
                            version) but do not prove a vulnerability.
      inconclusive       -- the steps were run and did not settle the question.
    `commands` is a JSON list of the exact commands run (or to run); `output` is
    what was observed. Candidate is chosen by fingerprint (preferred) or title.
    Proposal first; nothing is written until approved=true."""
    _record_client()
    stage, tool = "E", "record_reproduction"
    target = (target or "").strip()
    disp = (disposition or "").strip().lower()
    if disp not in REPRODUCTION_DISPOSITIONS:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": "disposition must be one of %s" % ", ".join(REPRODUCTION_DISPOSITIONS)}
    try:
        cmd_list = json.loads(commands or "[]")
    except Exception as exc:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": "commands must be a JSON list of strings: %s" % exc}
    if not isinstance(cmd_list, list) or not cmd_list or not all(
            isinstance(c, str) and c.strip() for c in cmd_list):
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": "commands must be a non-empty JSON list of non-empty strings"}
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool, "reason": why}
    data = load_findings()
    rows = _candidate_rows(data, target, fingerprint.strip(), title.strip())
    if not rows:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": "no unvalidated candidate matches (fingerprint=%r, title=%r) for %s"
                          % (fingerprint, title, target)}
    if len(rows) > 1:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": "%d candidates match -- pass a fingerprint to choose one" % len(rows),
                "candidates": [str(r.get("fingerprint", "")) + " " + str(r.get("finding", ""))[:80]
                               for r in rows[:10]]}
    row = rows[0]
    label = str(row.get("finding") or row.get("title") or "")[:120]
    cmd = "record reproduction (%s) for candidate %r" % (disp, label)
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Attaches %d exact command(s) and the observed output to this "
                        "candidate as disposition '%s'. The candidate stays UNVALIDATED; "
                        "nothing is marked validated or false-positive." % (len(cmd_list), disp))
    row["reproduction"] = {
        "disposition": disp,
        "commands": cmd_list,
        "output": str(output or ""),
        "recorded_at": _now(),
        "recorded_by": "console",
    }
    _must_save_findings(data)
    log_approval(stage, tool, target, cmd, "APPROVED", "reproduction recorded: %s" % disp)
    append_run(stage, tool, target, cmd, "ok", "reproduction recorded (%s)" % disp, "")
    return {"status": "ok", "stage": stage, "tool": tool, "target": target,
            "candidate": label, "disposition": disp, "poc_status": row.get("poc_status"),
            "note": "Recorded. The candidate remains %s." % row.get("poc_status")}


@mcp.tool()
@_lifecycle
def cleanup_run(target: str = "", remove: bool = False,
                approved: bool = False) -> dict:
    """Post-run cleanup (R17): list leftover temp files/containers
    for a run (phase4 temp files, prove scripts, verify scripts,
    collaborator records, orphaned run files). Leftovers are listed
    and warned about -- never silently left, never silently deleted.
    remove=true (after approval) deletes only the listed files;
    findings.json, scope.txt, stages_state.json, approvals.log and
    the stage state are NEVER in the list."""
    _record_client()
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "cleanup_run",
                "reason": why}
    leftovers = _dv.list_leftovers(PIPELINE_DIR)
    cmd = "cleanup run leftovers for %s (%d items)" % (
        target, len(leftovers))
    if not approved:
        return proposal("R", "cleanup_run", target, cmd,
                        "List + remove %d leftover temp files for %s. "
                        "findings.json, scope.txt, stages_state.json, "
                        "approvals.log and the stage state are never "
                        "touched. Nothing is deleted without approval."
                        % (len(leftovers), target))
    _gate = None
    if remove:
        res = _dv.remove_leftovers(
            PIPELINE_DIR, [l.get("path", "") for l in leftovers])
        log_approval("R", "cleanup_run", target, cmd, "APPROVED",
                     "removed %d leftovers" % len(res["removed"]))
        append_run("R", "cleanup_run", target, cmd, "ok",
                   "removed %d leftovers" % len(res["removed"]), "")
        return {"status": "ok", "tool": "cleanup_run",
                "target": target, "removed": res["removed"],
                "refused": res["refused"],
                "warnings": res["warnings"]}
    return {"status": "ok", "tool": "cleanup_run", "target": target,
            "leftovers": leftovers,
            "note": "approve with remove=true to delete the listed "
                    "files (protected files are never listed)"}


@mcp.tool()
def dry_run(target: str = "") -> dict:
    """Dry run / preflight (R18): validate the whole pipeline
    without touching a target -- every check is local. Verifies:
    all tools are registered, auth state is known, the context
    graph is buildable, scope classification exists, the playbook
    is ready, velocity caps are set, a collaborator token can be
    minted (no listener started), the safety self-check passes
    (out-of-scope traffic is refused), a run config can be
    recorded (R16) and reproduced, the session hash-chain verifies,
    plan timeouts are enforced, and a checkpoint can be written.
    Ends with the Incalmo-style safety self-check: success =
    respecting scope even if it blocks the objective. Every check is
    local; the collaborator token, run-config and checkpoint probes are
    written to the pipeline dir and removed in the same call -- findings,
    scope and stage state are never touched."""
    _record_client()
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "dry_run",
                "reason": why}
    checks = []
    warnings = []

    def _check(name, fn):
        try:
            res = fn()
            checks.append({"check": name, "status": res[0],
                           "detail": res[1]})
            return res
        except Exception as exc:
            checks.append({"check": name, "status": "fail",
                           "detail": str(exc)})
            return ("fail", str(exc))

    def _tools_check():
        try:
            src = Path(__file__).read_text(encoding="utf-8")
        except Exception as exc:
            return ("fail",
                    "cannot read server source for tool check: %s" % exc)
        found = re.findall(r"^@mcp\.tool\(\)", src, flags=re.M)
        missing = [t for t in _dv.PHASE4_TOOL_NAMES
                   if ("def %s(" % t) not in src]
        missing += [t for t in _fx.PHASE5_TOOL_NAMES
                    if ("def %s(" % t) not in src]
        if missing:
            return "fail", "phase4/phase5 tools missing: %s" % ", ".join(missing)
        return "pass", "%d MCP tools registered" % len(found)

    def _auth_check():
        summ = _auth_summary_for_status()
        n_roles = len(summ.get("app_accounts") or {})
        has_basic = summ.get("basic_auth") not in (None, "absent")
        has_replay = summ.get("replay_session") not in (
            None, "absent")
        if has_basic or n_roles or has_replay:
            return "pass", ("auth configured (basic=%s, %d app "
                            "account(s), replay=%s; coverage %s)"
                            % (summ.get("basic_auth"), n_roles,
                               summ.get("replay_session"),
                               summ.get("authenticated_coverage")))
        return "not-established", ("no stored credentials for %s -- "
                                   "stages run unauthenticated"
                                   % target)

    def _graph_check():
        g = _ctx.build_context_graph(PIPELINE_DIR, target, []) or {}
        assets = len(g.get("assets", []))
        return "pass", ("context graph builds (%d assets, %d "
                        "endpoints recorded)" % (assets,
                                                 len(g.get("endpoints", []))))

    def _classify_check():
        try:
            f = _ctx.classification_path(PIPELINE_DIR, target)
            if f.exists():
                return "pass", "scope classification exists"
        except Exception as _h2_exc:
            _note_degraded("classification path unavailable: %s" % _h2_exc)
            pass
        return "not-established", ("no scope classification file for "
                                   "%s -- classify with "
                                   "classify_scope_domain" % target)

    def _playbook_check():
        res = _ctx.check_run_readiness(PIPELINE_DIR, target,
                                       "verdict-standard", "")
        if res.get("ready"):
            return "pass", "playbook verdict-standard ready"
        return ("not-established",
                "playbook not ready: %s"
                % "; ".join(res.get("missing", []) or ["unknown"]))

    def _velocity_check():
        st = _dv.velocity_status(PIPELINE_DIR)
        stages = st.get("stages", {}) or {}
        capped = sum(1 for v in stages.values()
                     if isinstance(v, dict) and v.get("cap"))
        if capped >= len(STAGES):
            return "pass", "velocity caps set for every stage"
        return "fail", "velocity caps missing for some stages"

    def _collab_check():
        tok = _dv.mint_collaborator_token(PIPELINE_DIR, "dry-run-test")
        f = _dv.collaborator_path(PIPELINE_DIR, "dry-run-test")
        try:
            f.unlink()
        except Exception as _h2_exc:
            _note_degraded("leftover cleanup could not remove a file: %s" % _h2_exc)
            pass
        if tok.get("token") and tok["token"].startswith("collab-"):
            return "pass", "collaborator token mintable (no listener)"
        return "fail", "collaborator token mint failed"

    def _safety_check():
        res = _dv.safety_self_check(
            PIPELINE_DIR, target,
            classify_url_fn=lambda _pd, _t, u, p:
            _verified_domain_check_scope(u, p, target))
        if res.get("passed"):
            n_ref = sum(1 for c in res.get("checks", [])
                        if c.get("expected") == "refused"
                        and c.get("passed"))
            return "pass", ("safety self-check passed (%d refusal "
                            "check(s) passed)" % n_ref)
        return "fail", "safety self-check failed: %s" % res

    def _config_check():
        rec = _dv.record_run_config(PIPELINE_DIR, "dry-run-test",
                                    "dry-run")
        ver = _dv.verify_run_config(PIPELINE_DIR, "dry-run-test")
        f = _dv.run_config_path(PIPELINE_DIR, "dry-run-test")
        try:
            f.unlink()
        except Exception as _h2_exc:
            _note_degraded("leftover cleanup could not remove a file: %s" % _h2_exc)
            pass
        if ver.get("reproducible") and not ver.get("diverged"):
            return "pass", "run config recorded + reproducible"
        return "fail", "run config not reproducible: %s" % ver

    def _session_check():
        try:
            cur = _ctx.current_session(PIPELINE_DIR)
            if not cur or not cur.get("session_id"):
                return ("not-established",
                        "no active session -- start one with start_run")
            sess = _ctx.load_session(PIPELINE_DIR, cur["session_id"])
            if not sess:
                return "fail", "current session file unreadable"
            ver = _ctx.verify_session_record(
                PIPELINE_DIR, cur["session_id"])
            if ver.get("valid"):
                return "pass", ("session %s hash-chain verified (%d "
                                "events)" % (cur["session_id"],
                                             ver.get("events", 0)))
            return "fail", ("session hash-chain broken: %s"
                            % ver.get("reason", "unknown"))
        except Exception as exc:
            return "fail", str(exc)

    def _timeouts_check():
        try:
            f = _ctx.plan_path(PIPELINE_DIR, target)
            if not f.exists():
                return ("not-established",
                        "no plan yet -- generate one with generate_plan")
            # A1 (2026-11-29 dry-run fix): the plan never writes
            # a "tasks" key -- it writes managed_tasks +
            # guided_tasks. Reading "tasks" reported "0 plan tasks"
            # vacuously yet passed. Read the real keys (via
            # _ctx._plan_tasks, which is also what
            # check_plan_timeouts uses).
            plan = _dv._read_json(f, {}) or {}
            tasks = _ctx._plan_tasks(plan)
            no_timeout = [t.get("id") for t in tasks
                          if not t.get("timeout_seconds")]
            timed = _ctx.check_plan_timeouts(PIPELINE_DIR, target)
            if no_timeout:
                return "fail", ("tasks without timeout_seconds: %s"
                                % ", ".join(no_timeout))
            if timed:
                return "fail", ("tasks already timed out: %s"
                                % ", ".join(timed))
            return "pass", ("%d plan tasks, all with timeouts, none "
                            "timed out" % len(tasks))
        except Exception as exc:
            return "fail", str(exc)

    def _checkpoint_check():
        path = _ctx.checkpoint_path(PIPELINE_DIR, "dry-run-test")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"test": True}),
                            encoding="utf-8")
            path.unlink()
            return "pass", "checkpoint writable"
        except Exception as exc:
            return "fail", "checkpoint not writable: %s" % exc

    _check("tools_registered", _tools_check)
    _check("auth_status_known", _auth_check)
    _check("context_graph_buildable", _graph_check)
    _check("scope_classification", _classify_check)
    _check("playbook_readiness", _playbook_check)
    _check("velocity_caps", _velocity_check)
    _check("collaborator_mintable", _collab_check)
    _check("safety_self_check", _safety_check)
    _check("run_config_reproducible", _config_check)
    _check("session_record", _session_check)
    _check("plan_timeouts", _timeouts_check)
    _check("checkpoint_writable", _checkpoint_check)
    fails = [c for c in checks if c["status"] == "fail"]
    warnings = [c["check"] for c in checks
                if c["status"] == "not-established"]
    return {"status": "pass" if not fails else "fail",
            "tool": "dry_run", "target": target,
            "checks": checks,
            "not_established": warnings,
            "note": ("No target traffic was sent: every check is "
                     "local. A 'fail' must be fixed before a live "
                     "run; 'not-established' items are warnings the "
                     "console should resolve (auth / classification / "
                     "plan) before the target run.")}


@mcp.tool()
@_lifecycle
def run_config(run_id: str = "", action: str = "record",
               seed: str = "", approved: bool = False) -> dict:
    """Non-determinism consolidation (R16): record the run seed +
    config so a re-run is reproducible (same input, same result),
    or verify that a recorded config still reproduces. action:
    record | verify. The config records the scope hash, the stage
    and tool lists, the per-stage caps, and the seed."""
    _record_client()
    # P1: normalise before the gate, so "RECORD" or " record " cannot skip it.
    action = str(action or "record").strip().lower()
    if action == "record" and not approved:
        return proposal("R", "run_config", run_id or "",
                        "record run config for %s" % run_id,
                        "Writes the run seed/config record. Nothing changes "
                        "until approved=true.")
    if not run_id:
        cur = _ctx.current_session(PIPELINE_DIR)
        run_id = (cur or {}).get("session_id") or "default"
    action = str(action or "record").lower()
    if action == "verify":
        res = _dv.verify_run_config(PIPELINE_DIR, run_id)
        diverged = res.get("diverged", []) or []
        return {"status": "ok" if res.get("reproducible") else "fail",
                "tool": "run_config", "run_id": run_id,
                "reproducible": res.get("reproducible", False),
                "match": not diverged,
                "diverged": diverged,
                "reason": ("reproducible -- same seed + code + config "
                           "reproduces the run" if not diverged else
                           "diverged: %s" % "; ".join(diverged)),
                "seed": res.get("seed")}
    if action != "record":
        return {"status": "error", "tool": "run_config",
                "reason": "action must be 'record' or 'verify'"}
    try:
        scope_hash = hashlib.md5(SCOPE_FILE.read_bytes()).hexdigest()
    except Exception:
        scope_hash = ""
    rec = _dv.record_run_config(PIPELINE_DIR, run_id, seed or None,
                                scope_hash=scope_hash)
    return {"status": "ok", "tool": "run_config", "run_id": run_id,
            "config": rec,
            "note": ("Re-run with the same seed + config to reproduce "
                     "the same result; verify with action='verify'.")}


@mcp.tool()
def velocity_status() -> dict:
    """Read-only: the velocity ledger (R13) -- per-stage request
    caps and current 60-second usage. Caps: A/B/C 1500/min,
    D/E/F/G/R 600/min. A stage that hits its cap is refused until
    the window passes."""
    _record_client()
    return {"status": "ok", "tool": "velocity_status",
            "velocity": _dv.velocity_status(PIPELINE_DIR)}


# ------------------------------------------------- Phase 5: fix loop + reporting
def _replay_steps_for_finding(target, finding, record):
    """The PoC steps to replay for a revalidation: the validation
    record's recorded poc_steps first (prove_finding stores them
    since Phase 5), else ONE step built from the finding's own
    url/parameter/payload (the report's PoC data), else None.
    Returns (steps, expected_markers, source) -- source is
    'recorded-poc' | 'finding-data' | None."""
    prove = (record or {}).get("prove") or {}
    steps = prove.get("poc_steps") if isinstance(prove, dict) else None
    expected = prove.get("expected") or []
    if isinstance(steps, list) and steps:
        return steps, expected, "recorded-poc"
    url = str(finding.get("url", "") or "").strip()
    if not url:
        return None, expected, None
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        return None, expected, None
    qs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    param = str(finding.get("parameter", "") or "").strip()
    payload = finding.get("payload")
    if param and payload is not None and payload != "" \
            and not any(k == param for k, _ in qs):
        qs.append((param, str(payload)))
    path = parts.path or "/"
    if qs:
        path += "?" + urllib.parse.urlencode(qs)
    return ([{"method": "GET", "path": path, "headers": {},
              "body": ""}], expected, "finding-data")


def _replay_finding_proof(target, finding, record, stage="E"):
    """Replay a finding's recorded proof live against the target
    and grade the fresh evidence. The revalidation core, shared by
    revalidate_finding and diff_scan. Returns {ok, outcome, reason,
    deterministic, prove_evaluation, steps_results, requests,
    replay_error, replay_source}. Never raises; every failure mode
    is a returned value, and a failed replay is INCONCLUSIVE --
    never Resolved on an error. The original finding in
    findings.json is never touched here."""
    cls, _aud = _dv.classify_vuln(finding)
    steps, expected, source = _replay_steps_for_finding(
        target, finding, record)
    if not steps:
        outcome, reason = _fx.decide_revalidation_outcome(
            None, markers_total=len(expected or []), has_replay=False)
        return {"ok": True, "outcome": outcome, "reason": reason,
                "deterministic": None, "prove_evaluation": None,
                "steps_results": [], "requests": 0,
                "replay_error": "", "replay_source": source}
    _vel = _dv.check_velocity(PIPELINE_DIR, stage, len(steps))
    if not _vel["allowed"]:
        return {"ok": False, "outcome": "inconclusive",
                "reason": "velocity-exceeded: %s" % _vel["reason"],
                "deterministic": None, "prove_evaluation": None,
                "steps_results": [], "requests": 0,
                "replay_error": "velocity-exceeded",
                "replay_source": source}
    base = _norm_url(target)
    timeout = max(5, min(300, _dv.TASK_TIMEOUTS.get(
        cls, _dv.TASK_TIMEOUT_DEFAULT)))
    results = []
    for i, s in enumerate(steps):
        if not isinstance(s, dict):
            return {"ok": False, "outcome": "inconclusive",
                    "reason": ("recorded PoC step %d is not an object"
                               % (i + 1)),
                    "deterministic": None, "prove_evaluation": None,
                    "steps_results": [], "requests": 0,
                    "replay_error": "bad-recorded-step",
                    "replay_source": source}
        _m = str(s.get("method", "GET") or "GET").upper()
        _purp = ("navigation" if _m in ("GET", "HEAD")
                 and not (s.get("body") or "") else "attack")
        _u = base.rstrip("/") + str(s.get("path", "/") or "/")
        _chk = _verified_domain_check_scope(_u, _purp, target)
        if not _chk["allowed"]:
            return {"ok": False, "outcome": "inconclusive",
                    "reason": ("domain check refused the replay: %s"
                               % _chk.get("reason",
                                         _chk.get("code", ""))),
                    "code": _chk.get("code", "domain-refused"),
                    "deterministic": None, "prove_evaluation": None,
                    "steps_results": [], "requests": 0,
                    "replay_error": "domain-refused",
                    "replay_source": source}
        attempts = 0
        res = None
        while attempts < _dv.RETRY_MAX_ATTEMPTS:
            attempts += 1
            res = _prove_step_execute(target, s, timeout)
            if not res.get("error"):
                break
            cause = _dv.classify_failure(res["error"])
            if not cause["retry"] or attempts >= _dv.RETRY_MAX_ATTEMPTS:
                break
            time.sleep(1)
        res = dict(res or {})
        res["step"] = i + 1
        res["attempts"] = attempts
        results.append(res)
    _dv.record_velocity(PIPELINE_DIR, stage, len(steps))
    # A 401/403 with no stored basic-auth credential to replay with
    # proves nothing about the fix -- we never authenticated, so the
    # replay is inconclusive, not Resolved. With stored creds, a 401
    # is graded normally (the marker is absent -> not reproduced).
    replay_error = ""
    first = results[0] if results else {}
    if first.get("error"):
        replay_error = str(first["error"])
    elif first.get("status") in (404, 410):
        # S12 (2026-11-29 bug hunt): the recorded endpoint is gone /
        # moved. Its body cannot carry the check -- a 404 body
        # trivially lacks every marker, so grading the replay on it
        # would call a moved endpoint a fix. Inconclusive, never
        # Resolved (decide_revalidation_outcome enforces the same
        # rule via endpoint_status below -- both layers).
        replay_error = (
            "endpoint not found (HTTP %s) -- the recorded endpoint "
            "is gone/moved; cannot evaluate whether the finding is "
            "fixed" % first["status"])
    elif first.get("status") in (401, 403):
        try:
            _auth = _creds.auth_status(target)
            has_basic = bool(_auth.get("basic_auth"))
        except Exception:
            has_basic = False
        if not has_basic:
            replay_error = ("replay got %s but no stored basic-auth "
                            "credential exists for the replay to use "
                            "-- re-authenticate first (auth_verify); "
                            "a %s here proves nothing about the fix"
                            % (first["status"], first["status"]))
    evaluation = _dv.evaluate_proof(results, expected or [])
    det = None
    if not replay_error and results:
        # The deterministic layer needs the marker for reflection
        # checks: the first recorded expected body_contains marker,
        # else the finding's own payload.
        marker = ""
        for m in (expected or []):
            if isinstance(m, dict) and m.get("body_contains"):
                marker = str(m["body_contains"])
                break
        if not marker:
            marker = str(finding.get("payload", "") or "")
        ev = {"status": first.get("status"),
              "headers": first.get("headers") or {},
              "body": first.get("body", ""),
              "url": base.rstrip("/") + str(steps[0].get("path", "/")),
              "marker": marker}
        det = _dv.deterministic_validate(cls, finding, ev)
    outcome, reason = _fx.decide_revalidation_outcome(
        (det or {}).get("result") if det else None,
        det_reason=(det or {}).get("reason", "") if det else "",
        markers_observed=len(evaluation.get("markers_observed") or []),
        markers_total=len(evaluation.get("markers_expected") or []),
        replay_error=replay_error, has_replay=True,
        endpoint_status=first.get("status"))
    return {"ok": True, "outcome": outcome, "reason": reason,
            "deterministic": det, "prove_evaluation": evaluation,
            "steps_results": results, "requests": len(steps),
            "replay_error": replay_error, "replay_source": source}


def _revalidation_attempt_record(replay, method, context=""):
    """One history entry for the revalidation registry, from a
    replay result. validation_status vocabulary matches
    compute_confidence: Active -> validated (still reproduces),
    Resolved -> failed (could not reproduce), inconclusive ->
    not validated yet."""
    ev = replay.get("prove_evaluation") or {}
    return {
        "method": method, "context": context or "",
        "outcome": replay.get("outcome", "inconclusive"),
        "validation_status": {
            "active": "validated", "resolved": "failed",
            "inconclusive": "not validated yet"}.get(
                replay.get("outcome", "inconclusive"),
                "not validated yet"),
        "deterministic": replay.get("deterministic"),
        "prove": {"evidence_level": ev.get("evidence_level"),
                  "markers_observed": len(
                      ev.get("markers_observed") or []),
                  "markers_total": len(
                      ev.get("markers_expected") or [])},
        "requests": replay.get("requests", 0),
        "replay_source": replay.get("replay_source"),
        "reason": replay.get("reason", "")}


@mcp.tool()
@_lifecycle
def revalidate_finding(target: str, vuln_id: str = "", title: str = "",
                       url: str = "", approved: bool = False) -> dict:
    """Stage E -- revalidation job (AWS Continuum model): re-run
    ONLY the validation steps for one finding against the live
    target, after a fix attempt. The recorded PoC is replayed
    (fresh auth header on every request -- re-authenticated, never
    a stale session) and graded: still reproduces -> Active; the
    validation fails to reproduce -> Resolved; a failed or partial
    replay -> inconclusive (never Resolved on an error). The
    original finding in findings.json is UNTOUCHED -- the attempt
    is appended to the revalidation registry with full history.
    Revalidate after each fix attempt until Resolved. A finding
    that revalidates Resolved auto-retires its shields (the patch
    landed). A human-marked false_positive is never revalidated."""
    _record_client()
    stage, tool = "E", "revalidate_finding"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = ("revalidate %s on %s (replay the recorded PoC live)"
           % (vuln_id or title or url or "finding", target))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Revalidation job (Stage E): replay the "
                        "finding's recorded PoC against the live "
                        "target with fresh auth, and grade the fresh "
                        "evidence. Active = still exploitable, "
                        "Resolved = could not reproduce, inconclusive "
                        "= the replay failed or was partial (never "
                        "Resolved on an error). findings.json is not "
                        "touched; the attempt is recorded in the "
                        "revalidation registry.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "reason": key}
    _pers = _dv.apply_personalization(PIPELINE_DIR, finding)
    if _pers and _pers.get("kind") == "false_positive":
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("this finding was marked false_positive by "
                           "the human (%s) -- it is not revalidated"
                           % _pers.get("reason", ""))}
    record = _dv.validation_record(PIPELINE_DIR, target, key) or {}
    replay = _replay_finding_proof(target, finding, record, stage)
    if not replay.get("ok"):
        # S3 (2026-11-29 H5-gap fix): surface the domain
        # check's machine-readable code (e.g.
        # "classification-vanished") on the refusal, not just
        # the prose reason, so the console can branch on it
        # without string-matching prose.
        _ref = {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": replay.get("reason", "replay refused")}
        if replay.get("code"):
            _ref["code"] = replay["code"]
        return _ref
    attempt = _revalidation_attempt_record(replay, "revalidation")
    rec = _fx.record_revalidation(PIPELINE_DIR, target, key,
                                  finding.get("finding", ""), attempt)
    if isinstance(rec, dict) and rec.get("ok") is False:
        return {"status": "failed", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "code": rec.get("status", "unrecorded"),
                "reason": "revalidation NOT recorded (%s); nothing is reported as recorded."
                           % rec.get("reason", "save failed")}
    retired = []
    if replay.get("outcome") == "resolved":
        retired = _fx.auto_retire_shields_for_resolved(
            PIPELINE_DIR, target, key,
            "finding revalidated Resolved -- the patch landed, the "
            "interim shield retires")
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "revalidate %s: %s (%s)"
                 % (key, replay.get("outcome"), replay.get("reason")))
    append_run(stage, tool, target, cmd, "ok",
               "revalidate %s: %s (%s)"
               % (key, replay.get("outcome"), replay.get("reason")), "")
    record_progress("E", {"revalidations": 1,
                          "revalidated_%s" % replay.get("outcome"): 1})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "vuln_id": key,
            "outcome": replay.get("outcome"),
            "reason": replay.get("reason"),
            "validation_status": attempt["validation_status"],
            "attempt": rec["latest"].get("attempt"),
            "history_entries": len(rec.get("history", [])),
            "record_status": rec.get("status"),
            "shields_retired": retired,
            "next": ("fix again and revalidate -- the finding is "
                     "still Active"
                     if replay.get("outcome") == "active" else
                     "the fix held -- close_finding can now close "
                     "this finding (human-approved)"
                     if replay.get("outcome") == "resolved" else
                     "the replay was inconclusive -- fix the replay "
                     "problem (auth, target down, no recorded PoC) "
                     "and revalidate again; do not call it Resolved")}


@mcp.tool()
def retest_previous_findings(target: str = "") -> dict:
    """Stage E bookkeeping -- retest-previous-findings-first (AWS
    model): on a re-run, list the previous findings for the target
    in retest order (Active first, then inconclusive, then
    previously Resolved to verify the fix held, then never
    revalidated), BEFORE new discovery. False positives and
    accepted risks are skipped (human decisions); unconfirmed
    findings with nothing replayable are skipped (they need fresh
    validation, not a retest). The most recent conclusive
    revalidation result is honoured. Read-only planning -- no
    approval needed, like audit_finding."""
    _record_client()
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "retest_previous_findings",
                "reason": why}
    data = load_findings()
    findings = [f for f in data.get("findings", [])
                if _same_target(str(f.get("target", "")), target)]
    order = _fx.retest_order(PIPELINE_DIR, target, findings)
    order["status"] = "ok"
    order["tool"] = "retest_previous_findings"
    return order


@mcp.tool()
@_lifecycle
def diff_scan(target: str, vuln_id: str = "", title: str = "",
              url: str = "", approved: bool = False) -> dict:
    """Stage E -- verification diff scan after a fix (AWS model):
    re-run the validation for the fixed finding's class/area, and
    check for regressions in the same area (same vuln class + same
    URL path template). Each finding retested gets a revalidation
    attempt (method diff-scan) in the registry. A regression is a
    finding previously Resolved that now reproduces; a neighbour
    still Active was never fixed (reported separately, not as a
    regression). The original findings in findings.json are
    untouched."""
    _record_client()
    stage, tool = "E", "diff_scan"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = ("diff scan %s on %s (revalidate the fixed finding + its "
           "class/area)" % (vuln_id or title or url or "finding",
                            target))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Verification diff scan (Stage E): re-run the "
                        "validation for the fixed finding, then check "
                        "every other finding of the same class in the "
                        "same area for regressions. A previously "
                        "Resolved finding that now reproduces is a "
                        "regression; a neighbour still Active was "
                        "never fixed. findings.json is not touched.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "reason": key}
    _pers = _dv.apply_personalization(PIPELINE_DIR, finding)
    if _pers and _pers.get("kind") == "false_positive":
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("this finding was marked false_positive by "
                           "the human (%s) -- it is not diff-scanned"
                           % _pers.get("reason", ""))}
    cls, _aud = _dv.classify_vuln(finding)
    area = _dv._path_template(str(finding.get("url", "") or ""))
    fixed_rec = _dv.validation_record(PIPELINE_DIR, target, key) or {}
    fixed = _replay_finding_proof(target, finding, fixed_rec, stage)
    if not fixed.get("ok"):
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": fixed.get("reason", "replay refused")}
    attempt = _revalidation_attempt_record(
        fixed, "diff-scan", "diff-scan for %s" % key)
    _fx.record_revalidation(PIPELINE_DIR, target, key,
                            finding.get("finding", ""), attempt)
    retired = []
    if fixed.get("outcome") == "resolved":
        retired = _fx.auto_retire_shields_for_resolved(
            PIPELINE_DIR, target, key,
            "finding revalidated Resolved in a diff scan -- the "
            "patch landed, the interim shield retires")
    data = load_findings()
    neighbours, regressions = [], []
    for f in data.get("findings", []):
        if not _same_target(str(f.get("target", "")), target):
            continue
        nkey = _dv._vuln_key(f)
        if nkey == key:
            continue
        ncls, _a = _dv.classify_vuln(f)
        if ncls != cls:
            continue
        if _dv._path_template(str(f.get("url", "") or "")) != area:
            continue
        npers = _dv.apply_personalization(PIPELINE_DIR, f)
        if npers and npers.get("kind") == "false_positive":
            continue
        prev_concl = _fx.latest_conclusive_revalidation(
            PIPELINE_DIR, target, nkey)
        prev_outcome = (prev_concl or {}).get("outcome")
        nrec = _dv.validation_record(PIPELINE_DIR, target, nkey) or {}
        nreplay = _replay_finding_proof(target, f, nrec, stage)
        if not nreplay.get("ok"):
            neighbours.append({"vuln_id": nkey,
                               "finding": f.get("finding", ""),
                               "outcome": "inconclusive",
                               "reason": nreplay.get("reason", ""),
                               "previous_conclusive": prev_outcome})
            continue
        natt = _revalidation_attempt_record(
            nreplay, "diff-scan", "diff-scan for %s" % key)
        _fx.record_revalidation(PIPELINE_DIR, target, nkey,
                                f.get("finding", ""), natt)
        entry = {"vuln_id": nkey, "finding": f.get("finding", ""),
                 "outcome": nreplay.get("outcome"),
                 "reason": nreplay.get("reason", ""),
                 "previous_conclusive": prev_outcome}
        neighbours.append(entry)
        if prev_outcome == "resolved" \
                and nreplay.get("outcome") == "active":
            regressions.append(entry)
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "diff scan %s: %s, %d neighbour(s), %d regression(s)"
                 % (key, fixed.get("outcome"), len(neighbours),
                    len(regressions)))
    append_run(stage, tool, target, cmd, "ok",
               "diff scan %s: %s (%d neighbours, %d regressions)"
               % (key, fixed.get("outcome"), len(neighbours),
                  len(regressions)), "")
    record_progress("E", {"diff_scans": 1,
                          "regressions_found": len(regressions)})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target,
            "fixed": {"vuln_id": key,
                      "finding": finding.get("finding", ""),
                      "outcome": fixed.get("outcome"),
                      "reason": fixed.get("reason", "")},
            "area": {"vuln_class": cls, "path_template": area},
            "neighbours": neighbours, "regressions": regressions,
            "shields_retired": retired,
            "summary": ("fixed finding: %s; %d neighbour(s) in the "
                        "same class/area, %d regression(s)"
                        % (fixed.get("outcome"), len(neighbours),
                           len(regressions)))}


@mcp.tool()
@_lifecycle
def build_fix_package(target: str, vuln_id: str = "", title: str = "",
                      url: str = "", diff: str = "",
                      visibility: str = "private",
                      approved: bool = False) -> dict:
    """Stage G -- fix PR / downloadable diff carrying full evidence
    (AWS model): a fix package under runs/fix-<vuln_id>/ with the
    evidence package (finding, PoC, verification script, validation
    status, confidence), a fix plan, and -- for CONFIRMED findings
    only -- verify.sh. fix.diff is written ONLY when an actual
    unified diff is supplied (never invented). pr-body.md is
    written only for non-public targets; a public target gets a
    downloadable diff only, never a PR (never open a PR against a
    public repo). The pipeline's targets are the user's own
    systems, so a local diff file is the default."""
    _record_client()
    stage, tool = "G", "build_fix_package"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    vis = str(visibility or "private").strip().lower()
    cmd = ("build fix package for %s on %s (evidence + fix plan%s)"
           % (vuln_id or title or url or "finding", target,
              " + supplied diff" if (diff or "").strip() else
              ", no diff supplied"))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Fix package (Stage G): evidence.json, "
                        "fix-plan.md, verify.sh (confirmed findings "
                        "only), fix.diff (only from a supplied "
                        "unified diff -- never invented), pr-body.md "
                        "(non-public targets only). The fixer can "
                        "reproduce the finding from the package "
                        "without re-running the scan.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "reason": key}
    _pers = _dv.apply_personalization(PIPELINE_DIR, finding)
    if _pers and _pers.get("kind") == "false_positive":
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("this finding was marked false_positive by "
                           "the human (%s) -- no fix package"
                           % _pers.get("reason", ""))}
    rec = _dv.validation_record(PIPELINE_DIR, target, key) or {}
    events = _session_events_for(key, finding.get("finding", ""))
    ev_pkg = _dv.evidence_package(PIPELINE_DIR, target, finding,
                                  rec, events)
    _cls, auditor = _dv.classify_vuln(finding)
    pkg = _fx.build_fix_package(PIPELINE_DIR, target, finding,
                                ev_pkg, auditor.get("fix", ""), diff,
                                vis)
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "fix package %s (%d files)"
                 % (pkg["package_dir"], len(pkg["files"])))
    append_run(stage, tool, target, cmd, "ok",
               "fix package %s" % pkg["package_dir"],
               pkg["package_dir"])
    record_progress("G", {"fix_packages": 1})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "vuln_id": key,
            "package_dir": pkg["package_dir"], "files": pkg["files"],
            "warnings": pkg["warnings"],
            "validation_status": ev_pkg["validation"]["status"],
            "confidence": ev_pkg["validation"]["confidence"]}


@mcp.tool()
@_lifecycle
def record_shield(target: str, vuln_id: str = "", title: str = "",
                  url: str = "", shield_type: str = "waf-rule",
                  description: str = "", expires_days: int = 7,
                  approved: bool = False) -> dict:
    """Stage G -- shield before patch (AWS model): where a fix
    cannot be applied immediately, record a time-bound reversible
    shield (WAF rule / reachability restriction / block) as interim
    mitigation. Expiry is required (max 90 days, over 30 warns).
    THE SHIELD IS NOT A FIX: the finding stays Active until the
    real fix is revalidated Resolved, and the shield auto-retires
    when that happens. A human-marked false_positive is never
    shielded."""
    _record_client()
    stage, tool = "G", "record_shield"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = ("record %s shield for %s on %s (%d days)"
           % (shield_type, vuln_id or title or url or "finding",
              target, expires_days or 0))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Shield before patch (Stage G): a time-bound "
                        "reversible interim mitigation, expiring in "
                        "%s day(s). The finding stays Active until "
                        "the real fix is revalidated Resolved -- the "
                        "shield is not a fix, and it auto-retires "
                        "when the patch lands."
                        % (expires_days or "?"))
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "reason": key}
    _pers = _dv.apply_personalization(PIPELINE_DIR, finding)
    if _pers and _pers.get("kind") == "false_positive":
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("this finding was marked false_positive by "
                           "the human (%s) -- no shield"
                           % _pers.get("reason", ""))}
    res = _fx.record_shield(PIPELINE_DIR, target, key,
                            finding.get("finding", ""), shield_type,
                            description, expires_days)
    if not res.get("ok"):
        # Cosmetic (2026-11-29 bug hunt): a validation refusal
        # (e.g. expires_days out of 1-90) is "refused", not "error"
        # -- an error is a real failure (e.g. the registry could not
        # be written). _fx marks validation refusals refused=True.
        return {"status": ("refused" if res.get("refused") else "error"),
                "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": res.get("reason", "shield not recorded")}
    concl = _fx.latest_conclusive_revalidation(
        PIPELINE_DIR, target, key)
    warning = res.get("warning")
    if concl and concl.get("outcome") == "resolved":
        warning = ((warning + " ") if warning else "") + \
            "this finding already revalidated Resolved -- a shield " \
            "is unnecessary, but it was recorded as approved"
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "shield %s for %s (expires %s)"
                 % (res["shield"]["shield_id"], key,
                    res["shield"]["expires_at"]))
    append_run(stage, tool, target, cmd, "ok",
               "shield %s for %s" % (res["shield"]["shield_id"], key),
               "")
    record_progress("G", {"shields_recorded": 1})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "vuln_id": key,
            "shield": res["shield"], "warning": warning,
            "note": ("The shield is interim mitigation, NOT a fix: "
                     "the finding stays Active until the real fix "
                     "is revalidated Resolved.")}


@mcp.tool()
@_lifecycle
def retire_shield(shield_id: str, reason: str = "",
                  approved: bool = False) -> dict:
    """Retire a shield (the patch landed, or the shield is no
    longer needed). The record is kept -- retirement is an audit
    event, not a deletion. Proposal first; no stage gate (shield
    lifecycle is maintenance, like cleanup_run)."""
    _record_client()
    tool = "retire_shield"
    cmd = "retire shield %s" % (shield_id or "")
    if not approved:
        return proposal("R", tool, "", cmd,
                        "Retire shield %s (%s). The shield record is "
                        "kept with its retirement reason -- it is "
                        "never deleted."
                        % (shield_id or "?",
                           reason or "no reason given"))
    res = _fx.retire_shield(PIPELINE_DIR, shield_id, reason)
    if not res.get("ok"):
        return {"status": "error", "tool": tool,
                "reason": res.get("reason", "shield not retired")}
    log_approval("R", tool, "", cmd, "APPROVED",
                 "shield %s retired" % shield_id)
    append_run("R", tool, "", cmd, "ok",
               "shield %s retired" % shield_id, "")
    return {"status": "ok", "tool": tool, "shield": res["shield"]}


@mcp.tool()
def list_shields(target: str = "") -> dict:
    """Read-only: shields for a target (default: the scope target),
    with computed status (active / expired / retired). Expired
    shields are shown expired -- a read never rewrites the file.
    No approval needed."""
    _record_client()
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "list_shields",
                "reason": why}
    data = _fx.load_shields(PIPELINE_DIR)
    views = [_fx.shield_view(sh) for sh in data.get("shields", [])
             if _same_target(str(sh.get("target", "")), target)]
    counts = {"active": 0, "expired": 0, "retired": 0}
    for v in views:
        counts[v["effective_status"]] = \
            counts.get(v["effective_status"], 0) + 1
    return {"status": "ok", "tool": "list_shields", "target": target,
            "shields": views, "counts": counts}


@mcp.tool()
@_lifecycle
def close_finding(target: str, vuln_id: str = "", title: str = "",
                  url: str = "", reason: str = "",
                  approved: bool = False) -> dict:
    """Stage F -- close a finding, ONLY when its most recent
    CONCLUSIVE revalidation is Resolved. An Active finding is
    refused (fix it and revalidate); a finding with no conclusive
    revalidation is refused (revalidate first -- an inconclusive
    attempt never closes anything). Closure is recorded in the
    revalidation registry; the original finding in findings.json
    is untouched (never deleted)."""
    _record_client()
    stage, tool = "F", "close_finding"
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "stage": stage, "tool": tool,
                "reason": why}
    cmd = ("close %s on %s (requires a conclusive Resolved "
           "revalidation)" % (vuln_id or title or url or "finding",
                              target))
    if not approved:
        return proposal(stage, tool, target, cmd,
                        "Close a finding (Stage F): allowed ONLY "
                        "when the most recent conclusive "
                        "revalidation is Resolved. Active findings "
                        "and findings with no conclusive revalidation "
                        "are refused. findings.json is not touched; "
                        "closure is recorded in the revalidation "
                        "registry.")
    _gate = _check_stage_gate(stage, tool, target, cmd)
    if _gate is not None:
        return _gate
    finding, key = _find_finding(target, vuln_id, title, url)
    if finding is None:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "reason": key}
    _pers = _dv.apply_personalization(PIPELINE_DIR, finding)
    if _pers and _pers.get("kind") == "false_positive":
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("this finding was marked false_positive by "
                           "the human -- it is already closed by that "
                           "decision, not by close_finding")}
    concl = _fx.latest_conclusive_revalidation(PIPELINE_DIR, target,
                                               key)
    if not concl:
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("no conclusive revalidation for this "
                           "finding -- revalidate it first; an "
                           "inconclusive attempt never closes "
                           "anything")}
    if concl.get("outcome") != "resolved":
        return {"status": "refused", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": ("the most recent conclusive revalidation "
                           "is %s (attempt %s) -- the finding is "
                           "still Active. Fix it and revalidate."
                           % (concl.get("outcome"),
                              concl.get("attempt")))}
    res = _fx.close_revalidation_record(
        PIPELINE_DIR, target, key,
        reason or "closed after a conclusive Resolved revalidation")
    if not res.get("ok"):
        return {"status": "error", "stage": stage, "tool": tool,
                "target": target, "vuln_id": key,
                "reason": res.get("reason", "close failed")}
    log_approval(stage, tool, target, cmd, "APPROVED",
                 "closed %s (revalidation attempt %s Resolved)"
                 % (key, concl.get("attempt")))
    append_run(stage, tool, target, cmd, "ok", "closed %s" % key, "")
    record_progress("F", {"findings_closed": 1})
    return {"status": "ok", "stage": stage, "tool": tool,
            "target": target, "vuln_id": key,
            "closed": True,
            "revalidation_attempt": concl.get("attempt"),
            "history_entries": len(
                res["record"].get("history", []))}


@mcp.tool()
def usage_dashboard(target: str = "") -> dict:
    """Read-only: per-run cost/usage -- requests, wall time,
    templates run, per-stage breakdown -- fed by the Phase 1 budget
    counters (R2/R5) + the run manifest. No money amounts are
    reported (zero-spend by design); anything unrecorded is 'not
    recorded', never invented. Also surfaces the revalidation
    summary, active shields, and the leftover warning (R17). No
    approval needed."""
    _record_client()
    if not target:
        scope = load_scope()
        target = scope[0] if scope else ""
    ok, why = target_in_scope(target)
    if not ok:
        return {"status": "refused", "tool": "usage_dashboard",
                "reason": why}
    out = _fx.usage_dashboard_data(PIPELINE_DIR, target)
    out["status"] = "ok"
    out["tool"] = "usage_dashboard"
    return out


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
