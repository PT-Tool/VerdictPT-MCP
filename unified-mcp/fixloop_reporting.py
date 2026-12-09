#!/usr/bin/env python3
"""Phase 5 (Fix loop + reporting) for the Verdict MCP (2026-11-29).

AWS Continuum model (round-1 + round-2 research): revalidation jobs,
retest-previous-findings-first, verification diff scans, fix PRs /
downloadable diffs carrying full evidence, shield-before-patch, honest
reporting ("found nothing" vs "never evaluated"), and a cost/usage
dashboard fed by the Phase 1 budget counters (R2/R5).

Hard rules (same as Phases 1-4):
  * findings.json is NEVER written by this module -- the revalidation
    registry, shields file and fix packages are separate run records
    under runs/. The original finding is untouched by a revalidation;
    only the registry gains a history entry.
  * A finding is only "Resolved" when the validation actually fails
    to reproduce it on a live replay. An inconclusive replay (probe
    error, missing credentials, partial markers) is NEVER Resolved.
  * No credential value is ever written into any record, script or
    log by this module. Fix packages carry the evidence package
    (which already redacts env values) -- never a credential.
  * No diff is ever invented: fix.diff is written only when the
    console/human supplies an actual unified diff. No PR is ever
    opened against a public repo: public targets get a downloadable
    diff only, never a pr-body.
  * A shield is NOT a fix: the finding stays Active until the real
    fix is revalidated Resolved. Shields are time-bound (max 90
    days) and auto-retire when the finding revalidates Resolved.
  * No money amounts are ever invented: the pipeline is zero-spend
    by design (console brain + CLI tools, no per-tool keys). The
    usage dashboard reports requests / wall time / templates, not
    dollars.
  * Captcha stays PARKED -- no captcha mechanism of any kind here.

This module imports discovery_validation (taxonomy, vuln keys, path
templates, personalization, leftovers) -- no import cycle: that
module imports only the standard library. The MCP server imports
this module as _fx.
"""
import fcntl
import hashlib
import html
import json
import re
import sys
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import discovery_validation as _dv

# The 9 Phase 5 tools (used by the dry_run tools_registered check).
PHASE5_TOOL_NAMES = [
    "revalidate_finding", "retest_previous_findings", "diff_scan",
    "build_fix_package", "record_shield", "retire_shield",
    "list_shields", "close_finding", "usage_dashboard",
]

RUNS_DIRNAME = "runs"
# Live registries live OUTSIDE runs/ (2026-11-29 dry-run fix A8):
# runs/ is disposable (a reset wipes it), but the revalidation
# registry + shields are the fix loop's memory. They live in
# registries/ now; loaders migrate a stale runs/ copy on first read
# (see discovery_validation._migrate_registry).
REGISTRIES_DIRNAME = "registries"
REVALIDATION_PREFIX = "revalidation-"
SHIELD_FILE = "shields.json"
FIX_PACKAGE_PREFIX = "fix-"
REVALIDATION_OUTCOMES = ("active", "resolved", "inconclusive")
SHIELD_TYPES = ("waf-rule", "reachability-restriction", "block", "other")
SHIELD_MAX_DAYS = 90
SHIELD_WARN_DAYS = 30
# Nuclei full template set (no -as, no tag reduction by decision
# 2026-11-29): every nuclei run uses this set, so the dashboard can
# derive templates-run from the manifest's nuclei run count. It is
# labelled derived, never presented as a per-run measurement.
# MEASURED 2026-11-29 on pentest-box: nuclei v3.11.1, `nuclei -tl`
# lists 14,065 loadable templates (14,484 *.yaml files on disk in
# ~/nuclei-templates). The old 5,532 was stale (an older template
# set; the dry-run live load measured 11,586). Templates auto-update,
# so the count drifts -- per-run, the dashboard prefers the measured
# "Templates loaded" count parsed from nuclei's own output (see
# server.py hexstrike_tool); this constant is only the fallback.
NUCLEI_TEMPLATES = 14065

STAGE_NAMES = {
    "A": "Recon (RedAmon)", "B": "Vuln discovery (Deep Eye)",
    "C": "Generalist sweep (PentAGI / console-driven)",
    "D": "White-box (Shannon)",
    "E": "Validation (Strix / console-driven)",
    "F": "Triage / dedupe",
    "G": "Reporting / fix draft", "R": "Report",
}
ASSESSMENT_STAGES = ["A", "B", "C", "D", "E", "F", "G"]
TERMINAL_GATE = ("done", "na")
ABNORMAL_RUN = ("stalled", "failed", "complete-at-budget",
                "complete-partial", "stopped", "degraded",
                "paused", "waiting-for-input")


# ---------------------------------------------------------------- helpers
import degraded as _degraded  # P5: records recovered failures


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_ts(ts):
    # A missing timestamp (None, "", "None") is normal for a stage that never
    # started; it is not a recovered failure, so it is not recorded as degraded.
    if ts is None or str(ts).strip() in ("", "None"):
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc)
        return None


def _slug(target: str) -> str:
    t = (target or "").strip().lower()
    t = re.sub(r"^https?://", "", t)
    t = t.split("/")[0].split(":")[0]
    return re.sub(r"[^a-z0-9]+", "_", t).strip("_") or "target"


def _read_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc)
        return default


def _write_json(path, data) -> bool:
    try:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(path)
        return True
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc)
        return False


def _preserve_corrupt(path: Path, raw) -> str:
    """P4 (2026-11-29): an unreadable registry is never overwritten. Its bytes
    are copied to <name>.corrupt-<sha8>. The same bytes always get the same
    name, so repeated reads do not multiply copies. '' when nothing was read."""
    if raw is None:
        return ""
    digest = hashlib.sha256(raw).hexdigest()[:8]
    dest = path.with_name("%s.corrupt-%s" % (path.name, digest))
    try:
        if not dest.exists():
            dest.write_bytes(raw)
        return dest.name
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc)
        return ""


def _load_registry(path, expect_key: str):
    """Load a JSON registry. Returns (data, state):
      'missing' -- no file yet (data None);
      'ok'      -- parsed, and data[expect_key] is a dict or list;
      'corrupt' -- unreadable or the wrong shape. The bytes are preserved aside.
                   Readers show an empty registry. WRITERS REFUSE, so a
                   corrupt file is never overwritten with empty data."""
    p = Path(path)
    if not p.exists():
        return None, "missing"
    raw = None
    try:
        raw = p.read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc, detail=p.name)
        _preserve_corrupt(p, raw)
        return None, "corrupt"
    if not isinstance(data, dict) or not isinstance(
            data.get(expect_key), (dict, list)):
        _degraded.note('fixloop_reporting',
                       ValueError("unexpected registry shape"),
                       detail=p.name)
        _preserve_corrupt(p, raw)
        return None, "corrupt"
    return data, "ok"


@contextmanager
def _registry_lock(path):
    """Serialise load-modify-save on one registry, so two concurrent
    revalidations or shield edits cannot silently drop each other's writes."""
    lock_path = Path(str(path) + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


# Credentials are removed from anything this module writes into a PR body,
# evidence file or record. The request shape is kept; only the secret goes.
_SECRET_RES = [
    (re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|"
                r"set-cookie|x-api-key)(\"?\s*[:=]\s*\"?)[^\r\n\"']+"),
     r"\1\2<redacted>"),
    (re.compile(r"(?i)((?<!\S)(?:-u|--user|-b|--cookie)\s+)('[^']*'|\"[^\"]*\"|\S+)"),
     r"\1<redacted>"),
    (re.compile(r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|"
                r"session(?:[_-]?(?:id|cookie|token))?)\"?\s*[:=]\s*\"?)"
                r"[^\s\"'&,;]+"),
     r"\1<redacted>"),
    (re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1<redacted>@"),
]


def redact_secrets(text) -> str:
    """Remove credential values from text (env assignments via discovery_
    validation, plus auth headers, cookies, -u user:pass, password/token
    assignments and URL userinfo). Non-secret text is returned unchanged."""
    out = _dv._redact_env_values(str(text or ""))
    for rx, rep in _SECRET_RES:
        out = rx.sub(rep, out)
    return out


def _target_host(target: str) -> str:
    """Host part of a target. Same rule as report/generate_report.target_host:
    the report scopes findings by HOST, so a finding recorded as
    http://h/login and one recorded as h count for the same target."""
    t = re.sub(r"^https?://", "", str(target or "")).strip().lower()
    return t.split("/")[0].split(":")[0]


def _norm_title(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()


def _norm_target_key(target: str) -> str:
    """Target identity for matching: scheme + trailing slash
    stripped, lowercased (same rule as server.py)."""
    t = (target or "").strip().lower()
    return re.sub(r"^https?://", "", t).rstrip("/")


def _esc(text) -> str:
    return html.escape(str(text or ""))


# ------------------------------------------------------- revalidation jobs
def _old_revalidation_path(pipeline_dir, target: str) -> Path:
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("%s%s.json" % (REVALIDATION_PREFIX, _slug(target))))


def revalidation_path(pipeline_dir, target: str) -> Path:
    return (Path(pipeline_dir) / REGISTRIES_DIRNAME /
            ("%s%s.json" % (REVALIDATION_PREFIX, _slug(target))))


def load_revalidation(pipeline_dir, target: str) -> dict:
    """The revalidation registry for a target (an overlay -- it never
    touches findings.json). Shape: {version, target, records: {
    vuln_id: {vuln_id, finding, status, closed, closed_at,
    closed_reason, history: [attempt...], latest, updated_at}}}."""
    _dv._migrate_registry(
        _old_revalidation_path(pipeline_dir, target),
        revalidation_path(pipeline_dir, target))
    data, state = _load_registry(revalidation_path(pipeline_dir, target),
                                 "records")
    if state != "ok":
        return {"version": 1, "target": target, "records": {}}
    return data


def _save_revalidation(pipeline_dir, target: str, data: dict) -> bool:
    return _write_json(revalidation_path(pipeline_dir, target), data)


def _revalidation_for_write(pipeline_dir, target: str):
    """(data, refusal). data is None when writing is NOT safe; refusal says why."""
    _dv._migrate_registry(_old_revalidation_path(pipeline_dir, target),
                          revalidation_path(pipeline_dir, target))
    data, state = _load_registry(revalidation_path(pipeline_dir, target),
                                 "records")
    if state == "corrupt":
        return None, ("the revalidation registry is unreadable; its bytes are "
                      "preserved aside and it is NOT overwritten")
    if data is None:
        return {"version": 1, "target": target, "records": {}}, ""
    return data, ""


def record_revalidation(pipeline_dir, target: str, vuln_key: str,
                        title: str, attempt: dict) -> dict:
    """Append one revalidation attempt to the finding's history. The
    attempt's outcome becomes the record's status (active / resolved /
    inconclusive). An inconclusive attempt does NOT erase the latest
    CONCLUSIVE result -- latest_conclusive_revalidation() still finds it --
    but the record status honestly shows the latest attempt. The original
    finding in findings.json is never touched.
    Returns the updated record with ok=True. When the registry could not be
    written, returns {ok: False, status: 'unrecorded', reason}: a failed
    write is never reported as recorded (R12, H2)."""
    key = str(vuln_key or "").strip().lower()
    with _registry_lock(revalidation_path(pipeline_dir, target)):
        data, refusal = _revalidation_for_write(pipeline_dir, target)
        if data is None:
            return {"ok": False, "status": "unrecorded", "vuln_id": key,
                    "reason": refusal}
        rec = data["records"].get(key) or {
            "vuln_id": key, "finding": title or "",
            "status": "inconclusive", "closed": False,
            "closed_at": None, "closed_reason": None, "history": []}
        entry = dict(attempt or {})
        entry["attempt"] = len(rec.get("history", [])) + 1
        entry.setdefault("ts", _now())
        entry.setdefault("outcome", "inconclusive")
        if entry["outcome"] not in REVALIDATION_OUTCOMES:
            entry["outcome"] = "inconclusive"
        rec.setdefault("history", []).append(entry)
        rec["latest"] = dict(entry)
        rec["status"] = entry["outcome"]
        rec["finding"] = title or rec.get("finding", "")
        rec["updated_at"] = _now()
        # A closed finding that reproduces again is NOT closed any more: an
        # Active revalidation reopens it (a regression must never hide behind
        # a stale closed flag). The closure stays in the history as the trail.
        if entry["outcome"] == "active" and rec.get("closed"):
            rec["closed"] = False
            rec["closed_reason"] = (
                "reopened by attempt %d (Active again -- regression)"
                % entry["attempt"])
            rec["closed_at"] = None
        data["records"][key] = rec
        if not _save_revalidation(pipeline_dir, target, data):
            return {"ok": False, "status": "unrecorded", "vuln_id": key,
                    "reason": "could not write the revalidation registry"}
    return dict(rec, ok=True)


def close_revalidation_record(pipeline_dir, target: str,
                              vuln_key: str, reason: str) -> dict:
    """Close a finding's revalidation record (the fix loop's end state). The
    caller must have checked that the most recent CONCLUSIVE revalidation is
    Resolved -- this function only records the closure, it never decides it.
    The original finding in findings.json is untouched. Returns {ok, record|reason}."""
    key = str(vuln_key or "").strip().lower()
    with _registry_lock(revalidation_path(pipeline_dir, target)):
        data, refusal = _revalidation_for_write(pipeline_dir, target)
        if data is None:
            return {"ok": False, "reason": refusal}
        rec = data["records"].get(key)
        if not rec:
            return {"ok": False,
                    "reason": "no revalidation record for %s" % key}
        if rec.get("closed"):
            return {"ok": False,
                    "reason": ("finding %s is already closed (%s)"
                               % (key, rec.get("closed_reason", "")))}
        rec["closed"] = True
        rec["closed_at"] = _now()
        rec["closed_reason"] = redact_secrets(
            str(reason or "").strip()) or \
            "closed after a conclusive Resolved revalidation"
        rec["updated_at"] = _now()
        data["records"][key] = rec
        if not _save_revalidation(pipeline_dir, target, data):
            return {"ok": False,
                    "reason": "could not write the revalidation registry"}
    return {"ok": True, "record": rec}


def record_benign_check(pipeline_dir, target: str, vuln_key: str,
                        outcome: str, detail: str = "") -> dict:
    """#21 regression check against benign inputs. A fix is only declared
    fixed when the same endpoint still answers normal, benign input
    correctly (see fix_declared_status). This records the result on the
    finding's revalidation record. The finding itself is untouched.
    outcome: passed | failed | not-run."""
    outcome = str(outcome or "").strip().lower()
    key = str(vuln_key or "").strip().lower()
    if outcome not in BENIGN_OUTCOMES:
        return {"ok": False, "refused": True,
                "reason": "benign outcome must be one of %s, got %r"
                          % (", ".join(BENIGN_OUTCOMES), outcome)}
    with _registry_lock(revalidation_path(pipeline_dir, target)):
        data, refusal = _revalidation_for_write(pipeline_dir, target)
        if data is None:
            return {"ok": False, "refused": True, "reason": refusal}
        rec = data["records"].get(key)
        if not rec:
            return {"ok": False, "refused": True,
                    "reason": ("no revalidation record for %s -- revalidate "
                               "the finding first" % key)}
        rec["benign_check"] = {"outcome": outcome,
                               "detail": redact_secrets(detail)[:500],
                               "ts": _now()}
        rec["updated_at"] = _now()
        data["records"][key] = rec
        if not _save_revalidation(pipeline_dir, target, data):
            return {"ok": False,
                    "reason": "could not write the revalidation registry"}
    return {"ok": True, "vuln_id": key, "benign_check": rec["benign_check"]}


def revalidation_history(pipeline_dir, target: str,
                         vuln_key: str) -> list:
    data = load_revalidation(pipeline_dir, target)
    rec = data["records"].get(str(vuln_key or "").strip().lower()) or {}
    return list(rec.get("history", []) or [])


def latest_revalidation(pipeline_dir, target: str, vuln_key: str):
    data = load_revalidation(pipeline_dir, target)
    rec = data["records"].get(str(vuln_key or "").strip().lower()) or {}
    return rec.get("latest")


def latest_conclusive_revalidation(pipeline_dir, target: str,
                                   vuln_key: str):
    """The most recent attempt with a conclusive outcome (active or
    resolved). Inconclusive attempts never count as conclusive --
    a network error must not un-resolve a fix, and must not resolve
    an open finding. None when no attempt was conclusive."""
    for entry in reversed(revalidation_history(pipeline_dir, target,
                                              vuln_key)):
        if entry.get("outcome") in ("active", "resolved"):
            return entry
    return None


def revalidation_summary(pipeline_dir, target: str) -> dict:
    data = load_revalidation(pipeline_dir, target)
    counts = {"active": 0, "resolved": 0, "inconclusive": 0,
              "closed": 0}
    for rec in (data.get("records", {}) or {}).values():
        st = rec.get("status")
        if st in counts:
            counts[st] += 1
        if rec.get("closed"):
            counts["closed"] += 1
    return {"target": target, "records": len(data.get("records", {})),
            "counts": counts}


def decide_revalidation_outcome(det_result, det_reason="",
                                markers_observed=0, markers_total=0,
                                replay_error="", has_replay=True,
                                endpoint_status=None):
    """Map a live replay to a revalidation outcome. Pure function
    (unit-testable). Rules, in order:
      * a replay error (probe error, 401/403 with no stored creds,
        timeout) is INCONCLUSIVE -- never Resolved on an error;
      * S12 (2026-11-29 dry-run fix): the recorded endpoint is gone /
        moved (HTTP 404/410) -- the replay cannot evaluate anything.
        INCONCLUSIVE, never Resolved: a 404 body trivially lacks
        every marker, so "marker absent" here would grade a moved
        endpoint as a fix. A marker-absent verdict requires a 200
        response from the recorded endpoint;
      * deterministic disproved -> RESOLVED (the check that once
        proved it now disproves it);
      * deterministic proven -> ACTIVE (still reproduces);
      * deterministic not-applicable (class admits no deterministic
        check) or inconclusive (e.g. idor-roles needs cross-role
        evidence a single replay cannot supply) -> grade the prove
        markers: all observed ACTIVE, none observed RESOLVED, partial
        INCONCLUSIVE;
      * no replay possible, or no markers to grade -> INCONCLUSIVE.
    Returns (outcome, reason). endpoint_status is the HTTP status of
    the replayed endpoint (first PoC step) when known."""
    if endpoint_status in (404, 410):
        return ("inconclusive",
                "endpoint returned HTTP %s -- the recorded endpoint "
                "is gone/moved; cannot evaluate whether the finding "
                "is fixed" % endpoint_status)
    if replay_error:
        return ("inconclusive",
                "replay failed (%s) -- no conclusion; a failed replay "
                "never counts as Resolved" % replay_error)
    if det_result == "disproved":
        return ("resolved",
                "deterministic check disproved the finding on replay"
                + (": %s" % det_reason if det_reason else ""))
    if det_result == "proven":
        return ("active",
                "deterministic check reproduced the finding on replay"
                + (": %s" % det_reason if det_reason else ""))
    if det_result == "observed":
        # A revalidation confirms a KNOWN finding still reproduces, it does not
        # re-prove injection from scratch. "observed" (the marker is present in
        # the replay response, e.g. a single-response SQL error string) is
        # sufficient to call it still-Active. (2026-12-06: the SQLi single-
        # response path now returns "observed" not "proven" for precision, so
        # without this a reproducing finding would grade inconclusive.)
        return ("active",
                "deterministic check observed the finding on replay"
                + (": %s" % det_reason if det_reason else ""))
    # det is not-applicable (the class admits no deterministic check)
    # or inconclusive (e.g. idor-roles needs cross-role evidence a
    # single replay cannot supply): grade the prove markers. The
    # deterministic layer decides when it CAN decide; when it cannot,
    # the replayed PoC markers are the signal -- and when neither
    # can decide, the answer is inconclusive, never a guess.
    det_note = (": deterministic %s%s"
                % (det_result, (": %s" % det_reason) if det_reason
                   else "")) if det_result else ""
    if not has_replay:
        return ("inconclusive",
                "no recorded PoC to replay -- revalidate by running "
                "validate_finding with fresh probe evidence%s"
                % det_note)
    if not markers_total:
        return ("inconclusive",
                "no expected markers recorded -- the replay cannot be "
                "graded%s" % det_note)
    if markers_observed >= markers_total:
        return ("active",
                "all %d expected marker(s) observed on replay -- "
                "still exploitable" % markers_total)
    if markers_observed <= 0:
        # S12 fidelity (2026-11-29): an absent marker proves a fix only on a
        # real 200 from the recorded endpoint. An unknown status, a redirect,
        # a 5xx or an error page cannot show that the marker is gone.
        if endpoint_status == 200:
            return ("resolved",
                    "no expected marker observed on replay (%d expected) "
                    "-- could not reproduce on a 200 response" % markers_total)
        return ("inconclusive",
                "no expected marker observed, but the replayed endpoint "
                "returned %s, not 200 -- an absent marker on a non-200 "
                "response is not evidence of a fix"
                % (endpoint_status if endpoint_status is not None
                   else "no recorded status"))
    return ("inconclusive",
            "partial reproduction on replay (%d of %d markers) -- "
            "neither Active nor Resolved" % (markers_observed,
                                             markers_total))


# ------------------------------------------- retest previous findings first
def _replayable(finding: dict, validation_record: dict) -> bool:
    """Can this finding be retested by replay? Yes when the
    validation record holds recorded PoC steps, or when the finding
    itself records url + parameter + payload (the report's PoC
    data), or recorded PoC commands / a recorded request. A finding
    with none of these is 'unconfirmed' for retest purposes -- there
    is nothing to replay, so it needs fresh validation, not a
    retest."""
    prove = (validation_record or {}).get("prove") or {}
    if isinstance(prove, dict) and prove.get("poc_steps"):
        return True
    if finding.get("url"):
        if finding.get("parameter") and finding.get("payload"):
            return True
        poc = finding.get("poc")
        if isinstance(poc, dict) and (poc.get("commands")
                                      or poc.get("output")):
            return True
        ev = finding.get("evidence")
        if isinstance(ev, dict) and ev.get("request"):
            return True
    return False


def retest_order(pipeline_dir, target: str, findings: list) -> dict:
    """Retest-previous-findings-first (AWS model): on a re-run, the
    previous findings for the target are retested BEFORE new
    discovery, so a regression or a missed fix is caught first.
    Skipped: false positives and accepted risks (human decisions),
    and unconfirmed findings with nothing replayable (no recorded
    PoC / validation -- they need fresh validation, not a retest).
    The most recent conclusive revalidation result is honoured:
    Active findings retest first, then inconclusive (get a
    conclusive answer), then Resolved (verify the fix held), then
    never-revalidated. Returns {retest_first, skipped}."""
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                "info": 4}
    reval = load_revalidation(pipeline_dir, target)
    val = _dv.load_validation(pipeline_dir, target)
    retest, skipped = [], []
    for f in findings or []:
        if _norm_target_key(str(f.get("target", ""))) != \
                _norm_target_key(target):
            continue
        key = _dv._vuln_key(f)
        pers = _dv.apply_personalization(pipeline_dir, f)
        if pers and pers.get("kind") == "false_positive":
            skipped.append({"vuln_id": key,
                            "finding": f.get("finding", ""),
                            "reason": ("marked false_positive by the "
                                       "human (%s)"
                                       % pers.get("reason", ""))})
            continue
        if pers and pers.get("kind") == "accepted_risk":
            skipped.append({"vuln_id": key,
                            "finding": f.get("finding", ""),
                            "reason": ("accepted risk by the human "
                                       "(%s)" % pers.get("reason", ""))})
            continue
        vrec = (val.get("records", {}) or {}).get(key) or {}
        if not _replayable(f, vrec):
            skipped.append({"vuln_id": key,
                            "finding": f.get("finding", ""),
                            "reason": ("unconfirmed -- no recorded PoC "
                                       "or validation to replay; needs "
                                       "fresh validation, not a "
                                       "retest")})
            continue
        rrec = (reval.get("records", {}) or {}).get(key) or {}
        latest = rrec.get("latest") or {}
        concl = latest_conclusive_revalidation(pipeline_dir, target,
                                               key)
        cls, _aud = _dv.classify_vuln(f)
        status = rrec.get("status", "")
        if status == "active":
            prio, why = 0, "still Active -- retest first"
        elif status == "inconclusive":
            prio, why = 1, "last revalidation inconclusive -- get a conclusive answer"
        elif status == "resolved":
            prio, why = 2, "previously Resolved -- verify the fix held"
        else:
            prio, why = 3, "never revalidated"
        retest.append({
            "vuln_id": key, "finding": f.get("finding", ""),
            "severity": str(f.get("severity", "")).lower(),
            "vuln_class": cls,
            "path_template": _dv._path_template(
                str(f.get("url", "") or "")),
            "parameter": f.get("parameter", ""),
            "priority": prio, "reason": why,
            "last_revalidation": latest or None,
            "latest_conclusive": concl or None,
            "closed": bool(rrec.get("closed"))})
    retest.sort(key=lambda e: (e["priority"],
                              sev_rank.get(e["severity"], 5),
                              e["finding"]))
    return {"target": target, "retest_first": retest,
            "skipped": skipped,
            "note": ("Retest these previous findings BEFORE new "
                     "discovery on a re-run (revalidate_finding / "
                     "diff_scan, one per finding). Skipped findings "
                     "are human decisions or have nothing replayable "
                     "-- they are not silently dropped, they are "
                     "listed here with the reason.")}


# --------------------------------------------------- shield before patch
def _old_shields_path(pipeline_dir) -> Path:
    return Path(pipeline_dir) / RUNS_DIRNAME / SHIELD_FILE


def shields_path(pipeline_dir) -> Path:
    return Path(pipeline_dir) / REGISTRIES_DIRNAME / SHIELD_FILE


def load_shields(pipeline_dir) -> dict:
    _dv._migrate_registry(_old_shields_path(pipeline_dir),
                          shields_path(pipeline_dir))
    data, state = _load_registry(shields_path(pipeline_dir), "shields")
    if state != "ok":
        return {"version": 1, "shields": []}
    return data


def _save_shields(pipeline_dir, data: dict) -> bool:
    return _write_json(shields_path(pipeline_dir), data)


def shield_view(shield: dict, now=None) -> dict:
    """One shield with its COMPUTED status: a stored 'active'
    shield past its expiry is shown 'expired' (computed at read
    time -- a read never rewrites the file). Retired shields stay
    retired. Returns a copy with effective_status + days_left."""
    view = dict(shield or {})
    now_dt = now or datetime.now(timezone.utc)
    exp = _parse_ts(view.get("expires_at"))
    stored = view.get("status", "active")
    if stored == "retired":
        eff = "retired"
    elif exp is None:
        # fail closed: a shield with no parseable expiry is not in force
        eff = "invalid"
    elif exp <= now_dt:
        eff = "expired"
    else:
        eff = "active"
    view["effective_status"] = eff
    view["days_left"] = (round((exp - now_dt).total_seconds() / 86400, 1)
                         if exp is not None else None)
    return view


def active_shields(pipeline_dir, target: str = "") -> list:
    """Computed-active shields (stored active and not expired),
    optionally for one target. A shield is never silently dropped
    from this list while it is still in force."""
    out = []
    for sh in load_shields(pipeline_dir).get("shields", []):
        if target and _norm_target_key(
                str(sh.get("target", ""))) != _norm_target_key(target):
            continue
        view = shield_view(sh)
        if view["effective_status"] == "active":
            out.append(view)
    return out


def _shields_for_write(pipeline_dir):
    """(data, refusal). data is None when writing is NOT safe (P4)."""
    _dv._migrate_registry(_old_shields_path(pipeline_dir),
                          shields_path(pipeline_dir))
    data, state = _load_registry(shields_path(pipeline_dir), "shields")
    if state == "corrupt":
        return None, ("shields.json is unreadable; its bytes are preserved "
                      "aside and it is NOT overwritten")
    if data is None:
        return {"version": 1, "shields": []}, ""
    return data, ""


def record_shield(pipeline_dir, target: str, vuln_key: str,
                  title: str, shield_type: str, description: str,
                  expires_days) -> dict:
    """Record a time-bound reversible shield (interim mitigation).
    Expiry is REQUIRED and capped at 90 days; over 30 days warns.
    The shield is NOT a fix: the finding stays Active until the real
    fix is revalidated Resolved (the MCP says so in the response -- this
    function only records the shield). Returns {ok, shield|reason, warning}."""
    if shield_type not in SHIELD_TYPES:
        return {"ok": False, "refused": True,
                "reason": ("shield_type must be one of %s, got %r"
                           % (", ".join(SHIELD_TYPES), shield_type))}
    if not str(description or "").strip():
        return {"ok": False, "refused": True,
                "reason": "a shield needs a description (what it blocks)"}
    try:
        days = int(expires_days)
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc)
        return {"ok": False, "refused": True,
                "reason": "expires_days is required (1-%d days)"
                          % SHIELD_MAX_DAYS}
    if days < 1 or days > SHIELD_MAX_DAYS:
        return {"ok": False, "refused": True,
                "reason": ("expires_days must be 1-%d days, got %d"
                           % (SHIELD_MAX_DAYS, days))}
    now = datetime.now(timezone.utc)
    digest = hashlib.sha256(
        ("%s|%s|%s|%s" % (target, vuln_key, description,
                          now.isoformat())).encode()).hexdigest()[:8]
    shield = {
        "shield_id": "shield-%s" % digest,
        "target": target,
        "vuln_id": str(vuln_key or "").strip().lower(),
        "finding": title or "",
        "type": shield_type,
        "description": redact_secrets(str(description).strip()),
        "created_at": _now(),
        "expires_at": (now + timedelta(days=days)).isoformat().replace(
            "+00:00", "Z"),
        "expires_days": days, "status": "active",
        "retired_at": None, "retired_reason": None}
    with _registry_lock(shields_path(pipeline_dir)):
        data, refusal = _shields_for_write(pipeline_dir)
        if data is None:
            return {"ok": False, "refused": True, "reason": refusal}
        data.setdefault("shields", []).append(shield)
        if not _save_shields(pipeline_dir, data):
            return {"ok": False, "reason": "could not write shields.json"}
    warning = None
    if days > SHIELD_WARN_DAYS:
        warning = ("shield lasts %d days (over the %d-day caution "
                   "threshold) -- a shield is interim mitigation, "
                   "not a fix; land the real patch and revalidate"
                   % (days, SHIELD_WARN_DAYS))
    return {"ok": True, "shield": shield_view(shield),
            "warning": warning}


def retire_shield(pipeline_dir, shield_id: str, reason: str) -> dict:
    """Retire a shield (the patch landed, or the shield is no longer needed).
    The record is kept -- retirement is an audit event, not a deletion. A
    failed write is reported as a failure: the shield is NOT retired."""
    with _registry_lock(shields_path(pipeline_dir)):
        data, refusal = _shields_for_write(pipeline_dir)
        if data is None:
            return {"ok": False, "refused": True, "reason": refusal}
        for sh in data.get("shields", []):
            if str(sh.get("shield_id", "")) == str(shield_id or ""):
                if sh.get("status") == "retired":
                    return {"ok": False,
                            "reason": ("shield %s is already retired (%s)"
                                       % (shield_id,
                                          sh.get("retired_reason", "")))}
                sh["status"] = "retired"
                sh["retired_at"] = _now()
                sh["retired_reason"] = redact_secrets(
                    str(reason or "").strip()) or "retired by the human"
                if not _save_shields(pipeline_dir, data):
                    return {"ok": False,
                            "reason": ("could not write shields.json -- the "
                                       "shield is NOT retired")}
                return {"ok": True, "shield": shield_view(sh)}
    return {"ok": False, "reason": "no shield %r recorded" % shield_id}


def auto_retire_shields_for_resolved(pipeline_dir, target: str,
                                     vuln_key: str,
                                     reason: str) -> list:
    """Retire every computed-active shield for a finding that just revalidated
    Resolved. Returns the retired shield ids. If the registry cannot be
    written, returns [] and records a degraded note: nothing is claimed
    retired that was not written."""
    key = str(vuln_key or "").strip().lower()
    with _registry_lock(shields_path(pipeline_dir)):
        data, refusal = _shields_for_write(pipeline_dir)
        if data is None:
            _degraded.note('fixloop_reporting', RuntimeError(refusal),
                           detail="auto-retire shields")
            return []
        retired = []
        for sh in data.get("shields", []):
            if str(sh.get("vuln_id", "")).strip().lower() != key:
                continue
            if shield_view(sh)["effective_status"] != "active":
                continue
            sh["status"] = "retired"
            sh["retired_at"] = _now()
            sh["retired_reason"] = redact_secrets(reason)
            retired.append(sh.get("shield_id"))
        if retired and not _save_shields(pipeline_dir, data):
            _degraded.note('fixloop_reporting',
                           RuntimeError("shields.json not written"),
                           detail="auto-retire shields")
            return []
    return retired


# --------------------------------------------------- fix package (PR / diff)
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", re.M)


def _is_unified_diff(text) -> bool:
    """A unified diff has ---/+++ file headers AND at least one @@ hunk header."""
    t = str(text or "")
    return ("\n--- " in "\n" + t and "\n+++ " in "\n" + t
            and bool(_HUNK_RE.search(t)))


def _pr_body_lines(finding, target, vuln_id, val_status, confidence,
                   evidence_pkg, fix_guidance):
    """The PR description. It embeds the risk assessment, the PoC commands
    (credentials redacted by the caller) and the remediation, so a reviewer
    needs no re-scan. It never claims the finding is fixed."""
    poc = finding.get("poc") if isinstance(finding.get("poc"), dict) else {}
    cmds = [str(c) for c in (poc.get("commands") or [])[:20]]
    cls = (evidence_pkg or {}).get("vuln_class", "unknown")
    lines = [
        "# Fix PR -- %s" % (finding.get("finding", "finding")[:100]),
        "",
        "> Delivery: private repository (visibility declared 'private').",
        "> A generated patch is NOT 'fixed' until it is merged AND revalidated",
        "> (revalidate_finding returns Resolved, and the benign regression",
        "> check passes). A shield is never a fix.",
        "",
        "## Risk assessment",
        "",
        "- Target: %s" % target,
        "- Vulnerability ID: %s" % vuln_id,
        "- Severity: %s" % finding.get("severity", "unknown"),
        "- Class: %s" % cls,
        "- Affected URL: %s" % (finding.get("url") or "not recorded"),
        "- Parameter: %s" % (finding.get("parameter") or "N/A"),
        "- Validation: %s (confidence %s)" % (val_status, confidence),
        "",
        "## Proof of concept (credentials redacted)",
        "",
    ]
    if cmds:
        lines += ["```bash"] + cmds + ["```"]
    else:
        lines.append("No PoC commands are recorded (validation: %s). Reproduce "
                     "the finding from evidence.json before merging."
                     % val_status)
    lines += [
        "",
        "## Remediation",
        "",
        (fix_guidance or "See fix-plan.md."),
        "",
        "## Evidence",
        "",
        "Full evidence package: evidence.json in this directory. No re-scan "
        "is needed to reproduce the finding.",
        "",
        "## Verification",
        "",
        "After merge: review and run verify.sh, then revalidate_finding. The "
        "finding stays Active until a revalidation returns Resolved.",
    ]
    return lines


def build_fix_package(pipeline_dir, target: str, finding: dict,
                      evidence_pkg: dict, fix_guidance: str,
                      diff: str = "", visibility: str = ""):
    """Build a fix package under runs/fix-<vuln_id>/ carrying the full evidence
    package, so the fixer can reproduce the finding without re-running the
    scan. Files:
      evidence.json -- the Phase 4 evidence package, credentials redacted;
      fix-plan.md   -- class, fix guidance, area, validation status;
      verify.sh     -- the verification script, CONFIRMED findings only;
      fix.diff      -- ONLY when a real unified diff is supplied (a diff needs
                       ---/+++ headers AND an @@ hunk header; never invented);
      pr-body.md    -- ONLY when visibility is the explicit word 'private'.
    Fail closed on delivery: any other visibility, including none, is treated
    as public -- downloadable diff only, never a PR body (#19). Returns
    {package_dir, files, warnings, vuln_id}."""
    vuln_id = _dv._vuln_key(finding)
    pkg_dir = (Path(pipeline_dir) / RUNS_DIRNAME /
               ("%s%s" % (FIX_PACKAGE_PREFIX, vuln_id)))
    pkg_dir.mkdir(parents=True, exist_ok=True)
    files, warnings = [], []
    val = (evidence_pkg or {}).get("validation", {}) or {}
    val_status = val.get("status", "not validated yet")
    confidence = val.get("confidence", "not-established")

    ev_path = pkg_dir / "evidence.json"
    ev_path.write_text(redact_secrets(json.dumps(evidence_pkg, indent=2,
                                                 default=str)),
                       encoding="utf-8")
    files.append(str(ev_path))

    plan = [
        "# Fix plan -- %s" % (finding.get("finding", "finding")[:100]),
        "",
        "- Target: %s" % target,
        "- Vulnerability ID: %s" % vuln_id,
        "- URL: %s" % (finding.get("url", "") or "not recorded"),
        "- Parameter: %s" % (finding.get("parameter", "") or "N/A"),
        "- Severity: %s" % (finding.get("severity", "unknown")),
        "- Class: %s" % (evidence_pkg.get("vuln_class", "unknown")),
        "- Validation status: %s (confidence %s)"
        % (val_status, confidence),
        "",
        "## Fix",
        "",
        redact_secrets(fix_guidance or "No fix guidance recorded for this class."),
        "",
        "## Verification",
        "",
    ]
    if val_status == "validated":
        plan.append("This finding is CONFIRMED (validated). After applying the "
                    "fix, re-run verify.sh (review it first) and then "
                    "revalidate_finding -- the finding stays Active until a "
                    "revalidation returns Resolved.")
    else:
        plan.append("This finding is NOT validated yet (%s). Fix from the "
                    "evidence in evidence.json, then validate with a live PoC "
                    "before calling it fixed -- a fix package is not proof the "
                    "flaw is real." % val_status)
    plan.append("")
    plan.append("No patch is included unless fix.diff is present in this "
                "directory -- a diff is never invented; write the fix from "
                "this plan when no diff was supplied.")
    plan_path = pkg_dir / "fix-plan.md"
    plan_path.write_text("\n".join(plan) + "\n", encoding="utf-8")
    files.append(str(plan_path))

    script = (evidence_pkg or {}).get("verification_script")
    if val_status == "validated" and script:
        sh_path = pkg_dir / "verify.sh"
        sh_path.write_text(redact_secrets(script), encoding="utf-8")
        try:
            sh_path.chmod(0o755)
        except Exception as _exc:
            _degraded.note('fixloop_reporting', _exc)
        files.append(str(sh_path))
    elif val_status == "validated":
        warnings.append("no verification script recorded for this validated "
                        "finding -- verify.sh not written")

    if diff and str(diff).strip():
        d = str(diff)
        if _is_unified_diff(d):
            diff_path = pkg_dir / "fix.diff"
            diff_path.write_text(d if d.endswith("\n") else d + "\n",
                                 encoding="utf-8")
            files.append(str(diff_path))
        else:
            warnings.append("the supplied diff is not a unified diff (needs "
                            "---/+++ headers and an @@ hunk header) -- fix.diff "
                            "NOT written; a non-diff is never stored as one")

    vis = str(visibility or "").strip().lower()
    if vis != "private":
        if vis == "public":
            warnings.append("public target -- downloadable diff only; never "
                            "open a PR against a public repo, so pr-body.md "
                            "was NOT written")
        else:
            warnings.append("visibility was not declared as 'private' (got %r) "
                            "-- treated as public: downloadable diff only, "
                            "pr-body.md NOT written. Declare visibility="
                            "'private' for a repository you own."
                            % (visibility or ""))
    else:
        body = _pr_body_lines(finding, target, vuln_id, val_status, confidence,
                              evidence_pkg, fix_guidance)
        pr_path = pkg_dir / "pr-body.md"
        pr_path.write_text(redact_secrets("\n".join(body)) + "\n",
                           encoding="utf-8")
        files.append(str(pr_path))
    return {"package_dir": str(pkg_dir), "files": files,
            "warnings": warnings, "vuln_id": vuln_id}


# ------------------------------------------------- honest coverage (report)
def coverage_report(stage_state):
    """Honest coverage from a stage-state dict: which stages actually ran
    (evaluated), which never ran, which were explicitly not applicable, which
    ended abnormally, and which the gate marked done without a confirmed
    complete run. Pure function of the state dict (unit-testable)."""
    stages = (stage_state or {}).get("stages", {}) or {}
    out = {"target": (stage_state or {}).get("target", ""),
           "stages": {}, "never_evaluated": [], "not_applicable": [],
           "abnormal": [], "incomplete": [], "coverage_complete": True}
    for s in ASSESSMENT_STAGES:
        entry = stages.get(s) or {}
        status = entry.get("status", "pending")
        run = entry.get("run_status")
        if run is None:
            run = ("complete" if status == "done"
                   else "not-established")
        # P3 (2026-11-29): only a FULL completion counts as evaluated. A stage
        # that ended at budget / partway is PARTIAL, never "Evaluated".
        evaluated = status == "done" and run == "complete"
        abnormal = run in ABNORMAL_RUN
        na = status == "na"
        out["stages"][s] = {
            "name": STAGE_NAMES.get(s, s), "status": status,
            "run_status": run, "evaluated": evaluated,
            "never_evaluated": status not in ("done", "na"),
            "not_applicable": na,
            "reason": entry.get("reason") or "",
            "abnormal": abnormal}
        # A stage that is not done/na (pending, failed, running...) never
        # ran to a finish: it is never evaluated, whatever its run says.
        if status not in ("done", "na"):
            out["never_evaluated"].append(s)
        if na:
            out["not_applicable"].append(s)
        if abnormal:
            out["abnormal"].append("%s (%s)" % (s, run))
        # Gate says done, run is neither complete nor a known abnormal end
        # (e.g. still running or unknown): not confirmed complete.
        if status == "done" and not evaluated and not abnormal:
            out["incomplete"].append(s)
        # H12/P3: coverage is complete ONLY when every stage is evaluated or
        # explicitly not applicable. Anything else is not a clean result.
        if not (evaluated or na):
            out["coverage_complete"] = False
    return out


def run_state(stage_state, findings=None) -> str:
    """The run's terminal state as ONE word, computed BEFORE any report is
    written (H9). 'unknown' = no stage state supplied; 'partial' = a stage
    ended abnormally, is not confirmed complete, or the count check fails
    (R15, when `findings` for the target are supplied); 'incomplete' = a stage
    never ran; 'complete' = every stage evaluated or not applicable AND the
    counts reconcile."""
    if stage_state is None:
        return "unknown"
    cov = coverage_report(stage_state)
    if cov["abnormal"] or cov["incomplete"]:
        return "partial"
    if cov["never_evaluated"]:
        return "incomplete"
    if findings is not None and not count_check(stage_state,
                                                findings)["reconciled"]:
        return "partial"
    return "complete"


def coverage_note(stage_state):
    """One-line honesty note for the report's empty sections."""
    cov = coverage_report(stage_state)
    if cov["coverage_complete"] and not cov["abnormal"]:
        if cov["not_applicable"]:
            return ("All stages evaluated except %s (explicitly not "
                    "applicable) -- a zero-finding result here means "
                    "'found nothing'."
                    % ", ".join(cov["not_applicable"]))
        return ("All stages A-G evaluated -- a zero-finding result "
                "here means 'found nothing'.")
    bits = []
    if cov["never_evaluated"]:
        bits.append("stage(s) %s never ran"
                    % ", ".join(cov["never_evaluated"]))
    if cov["incomplete"]:
        bits.append("stage(s) %s not confirmed complete (gate done, run "
                    "not finished)" % ", ".join(cov["incomplete"]))
    if cov["abnormal"]:
        bits.append("stage(s) %s ended abnormally"
                    % ", ".join(cov["abnormal"]))
    return ("NOT a clean result: %s -- a zero-finding count here "
            "means 'never evaluated', not 'found nothing'."
            % "; ".join(bits))


def coverage_html(stage_state):
    """Section 2.4 Coverage HTML (after 2.3 Tools Used). When stage_state is
    None the coverage was not supplied to this run -- the section says so
    honestly instead of inventing a clean result."""
    if stage_state is None:
        return """
    <h3>2.4 Coverage — Evaluated vs Never Evaluated</h3>
    <p>
        <strong>Coverage data was not supplied to this report run</strong>
        (generate with --stage-state for the coverage section), so
        stage evaluation status could not be established. Do not read
        a zero-finding count in this report as a clean result.
    </p>"""
    cov = coverage_report(stage_state)
    rows = []
    for s in ASSESSMENT_STAGES:
        e = cov["stages"][s]
        if e["evaluated"]:
            state = "Evaluated"
        elif e["not_applicable"]:
            state = "Not applicable" + (
                " (%s)" % _esc(e["reason"]) if e["reason"] else "")
        elif e["abnormal"]:
            state = "PARTIAL -- did not complete"
        elif s in cov["incomplete"]:
            state = "NOT CONFIRMED COMPLETE"
        else:
            state = "NEVER EVALUATED"
        if e["abnormal"] or s in cov["incomplete"]:
            state += " -- run state: %s" % _esc(e["run_status"])
        rows.append(
            "            <tr><th>%s — %s</th><td>%s</td></tr>"
            % (_esc(s), _esc(e["name"]), state))
    return """
    <h3>2.4 Coverage — Evaluated vs Never Evaluated</h3>
    <p>
        A report with zero findings is only a clean result when every
        stage actually ran. A stage that never ran is listed as
        <strong>NEVER EVALUATED</strong> below — it means “never
        evaluated”, not “found nothing”. Do not read a zero-finding
        count as a clean bill of health unless all stages show
        Evaluated.
    </p>
    <table class="std-table">
        <tbody>
%s
        </tbody>
    </table>
    <p><strong>Coverage:</strong> %s</p>""" % (
        "\n".join(rows), _esc(coverage_note(stage_state)))


# ------------------------------------------------------- usage dashboard
def _read_manifest(pipeline_dir) -> list:
    path = Path(pipeline_dir) / RUNS_DIRNAME / "manifest.jsonl"
    rows = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception as _exc:
                _degraded.note('fixloop_reporting', _exc)
                continue
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc)
        pass
    return rows


def usage_dashboard_data(pipeline_dir, target: str = "") -> dict:
    """Per-run cost/usage (no dollars -- zero-spend by design):
    requests, wall time, templates run, per-stage breakdown, fed by
    the Phase 1 budget counters (R2/R5) + the run manifest. Numbers
    come only from recorded counters; anything unrecorded is
    reported as 'not recorded', never invented."""
    pipeline_dir = Path(pipeline_dir)
    state = _read_json(pipeline_dir / "stages_state.json", None)
    stages = {}
    state_note = ""
    if not isinstance(state, dict) or not isinstance(
            state.get("stages"), dict):
        state_note = ("stages_state.json is missing or unreadable -- "
                      "per-stage counters not available")
    else:
        if target and state.get("target") and _norm_target_key(
                str(state.get("target"))) != _norm_target_key(target):
            state_note = ("stages_state.json is for a different "
                          "target (%s) -- counters below are for that "
                          "run, not %s" % (state.get("target"), target))
        for s in ("A", "B", "C", "D", "E", "F", "G", "R"):
            entry = state["stages"].get(s) or {}
            counters = entry.get("progressCounters") or {}
            used = entry.get("budget_used") or {}
            wall = None
            start = _parse_ts(entry.get("startedAt"))
            end = _parse_ts(entry.get("updatedAt"))
            if start and end:
                wall = round((end - start).total_seconds(), 1)
            stages[s] = {
                "name": STAGE_NAMES.get(s, s),
                "status": entry.get("status", "pending"),
                "run_status": entry.get("run_status", "not-established"),
                "requests_used": int(used.get("requests", 0) or 0),
                "request_cap": int(
                    (entry.get("budget") or {}).get("requests", 0) or 0),
                "wall_time_s": wall,
                "wall_time_source": "stage-state",
                "progress_counters": counters}
    rows = _read_manifest(pipeline_dir)
    man = {}
    nuclei_runs = 0
    templates_measured = 0
    for r in rows:
        # A3: the manifest stage for a hexstrike_tool call is the
        # SERVING stage (C/D/E, recorded as serving_stage), not the
        # literal "HEX" bucket -- per-stage wall time must land on
        # the stage the work served, or stage C's 912 s nuclei run
        # never shows up in C's wall time. Old entries without
        # serving_stage (tool hexstrike_tool, stage HEX) are mapped
        # to C, the default serving stage.
        s = str(r.get("serving_stage") or r.get("stage", "") or "").upper()
        if s == "HEX":
            s = "C"
        if s not in man:
            man[s] = {"requests_actual": 0, "requests_expected": 0,
                      "requests_actual_derived": 0,
                      "requests_actual_recorded": False,
                      "templates_run": 0,
                      "templates_measured": False,
                      "wall_time_s": 0.0, "entries": 0}
        # A5: requests_actual is MEASURED only. A null/missing value
        # means "not recorded" -- it is never summed as 0 and never
        # presented as an actual. Derived values (estimates from a
        # tool-reported count) are summed separately and labelled.
        _act = r.get("requests_actual")
        if _act is not None:
            try:
                man[s]["requests_actual"] += int(_act)
                man[s]["requests_actual_recorded"] = True
            except Exception as _exc:
                _degraded.note('fixloop_reporting', _exc)
                pass
        _der = r.get("requests_actual_derived")
        if _der is not None:
            try:
                man[s]["requests_actual_derived"] += int(_der)
            except Exception as _exc:
                _degraded.note('fixloop_reporting', _exc)
                pass
        man[s]["requests_expected"] += int(
            r.get("requests_expected") or 0)
        try:
            man[s]["wall_time_s"] += float(r.get("wall_time_s") or 0)
        except Exception as _exc:
            _degraded.note('fixloop_reporting', _exc)
            pass
        man[s]["entries"] += 1
        # A4: templates_run is MEASURED per run from nuclei's own
        # "Templates loaded: N" line (parsed by hexstrike_tool into
        # the manifest entry). Sum the measured values; fall back to
        # the derived constant only when no run measured it.
        _tpl = r.get("templates_run")
        if _tpl is not None:
            try:
                man[s]["templates_run"] += int(_tpl)
                man[s]["templates_measured"] = True
                templates_measured += int(_tpl)
            except Exception as _exc:
                _degraded.note('fixloop_reporting', _exc)
                pass
        tool = str(r.get("tool", "") or "").lower()
        cmd = str(r.get("command", "") or "").lower()
        if tool == "nuclei" or "nuclei" in cmd:
            nuclei_runs += 1
    for s, m in man.items():
        m["wall_time_s"] = round(m["wall_time_s"], 1)
    # A3 (2026-11-29 dry-run fix): the manifest records actual
    # tool wall time per stage (e.g. a 912.8 s nuclei run); the
    # stage-state startedAt->updatedAt span understated it ~5x
    # (10.8 s for stage C). Prefer the manifest sum whenever the
    # manifest has wall time for that stage; fall back to the state
    # span only when the manifest has nothing.
    for s, st in stages.items():
        _mw = (man.get(s) or {}).get("wall_time_s") or 0
        if _mw:
            st["wall_time_s"] = _mw
            st["wall_time_source"] = "manifest"
    total_requests = sum(
        s.get("requests_used", 0) for s in stages.values())
    total_wall = sum(
        s.get("wall_time_s") or 0 for s in stages.values()
        if s.get("wall_time_s") is not None)
    total_actual_measured = sum(
        (man.get(s) or {}).get("requests_actual", 0) for s in man)
    total_derived = sum(
        (man.get(s) or {}).get("requests_actual_derived", 0)
        for s in man)
    any_actual_recorded = any(
        (man.get(s) or {}).get("requests_actual_recorded")
        for s in man)
    findings = []
    if target:
        data = _read_json(pipeline_dir / "findings.json",
                          {"findings": []})
        findings = [f for f in data.get("findings", [])
                    if _target_host(str(f.get("target", "")))
                    == _target_host(target)]
    validated = sum(1 for f in findings
                    if str(f.get("poc_status", "")).lower()
                    == "validated")
    leftovers = _dv.list_leftovers(pipeline_dir)
    return {
        "target": target or "all targets",
        "cost": {"money": "not applicable -- zero-spend by design",
                 "note": ("The pipeline uses the console's own "
                          "session as the brain and CLI tools with no "
                          "per-tool keys; no money amount is tracked "
                          "or invented.")},
        "totals": {
            "requests_used": total_requests,
            "requests_used_note": (
                "stage budget counters (estimates -- nuclei/Deep Eye "
                "counts are estimated, not measured per request)"),
            "requests_actual_measured": (
                total_actual_measured if any_actual_recorded else None),
            "requests_actual_note": (
                "sum of MEASURED per-stage actuals from the manifest "
                "(liveness probes and any tool-reported counts); null "
                "when no stage recorded a measured actual -- never "
                "an estimate presented as an actual"),
            "requests_actual_derived": total_derived,
            "wall_time_s": round(total_wall, 1),
            "wall_time_note": (
                "per-stage wall time from the manifest's recorded "
                "tool execution times where available, else the "
                "stage-state span"),
            "manifest_entries": len(rows),
            "nuclei_runs": nuclei_runs,
            "templates_run": (
                templates_measured if templates_measured else
                (nuclei_runs * NUCLEI_TEMPLATES if nuclei_runs else 0)),
            "templates_note": (
                "measured per run from nuclei's own 'Templates "
                "loaded' output (summed from the manifest)"
                if templates_measured else
                ("full %d-template set per nuclei run, by design "
                 "(no -as, no tag reduction); derived from the "
                 "manifest's nuclei run count x the installed "
                 "template count (%d, measured 2026-11-29) -- no run "
                 "recorded a measured templates count"
                 % (NUCLEI_TEMPLATES, NUCLEI_TEMPLATES))
                if nuclei_runs else
                "no nuclei runs recorded in the manifest"),
            "findings": len(findings), "validated": validated,
            "unvalidated": len(findings) - validated},
        "per_stage": stages,
        "manifest_per_stage": man,
        "state_note": state_note,
        "revalidation": (revalidation_summary(pipeline_dir, target)
                         if target else {}),
        "active_shields": len(active_shields(pipeline_dir, target)),
        "leftovers": {
            "count": len(leftovers),
            "warning": ("leftover temp files are listed, not "
                        "silently left -- run cleanup_run "
                        "(approved) to remove them")
            if leftovers else None,
            "items": leftovers},
    }


# ============================================================ WS-FIX (Phase 5)
# Mechanisms added 2026-11-29: #21 benign regression check, R15 count
# reconciliation, R16 replication labels, #25 per-scope-item coverage, the
# shareable audit-trail check, the fix queue with "why", and R17 leftovers.

BENIGN_OUTCOMES = ("passed", "failed", "not-run")
KNOWN_POC_STATUSES = ("validated", "unvalidated", "inconclusive",
                      "failed_to_validate", "false_positive")
AUDIT_GENESIS = "0" * 64
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def fix_declared_status(rec) -> dict:
    """#21: may this finding be called FIXED? Only when the latest conclusive
    revalidation is Resolved, the finding is closed, AND the benign regression
    check passed. Anything else is labelled honestly, never 'fixed'."""
    rec = rec or {}
    if not rec:
        return {"label": "never revalidated", "declared_fixed": False,
                "why": "no revalidation attempt is recorded"}
    status = rec.get("status")
    closed = bool(rec.get("closed"))
    benign = (rec.get("benign_check") or {}).get("outcome")
    if status == "active":
        return {"label": "open -- still reproduces", "declared_fixed": False,
                "why": "the latest revalidation is Active"}
    if status == "inconclusive":
        return {"label": "inconclusive -- neither open nor fixed",
                "declared_fixed": False,
                "why": "the latest revalidation is inconclusive"}
    if benign == "failed":
        return {"label": "resolved on replay -- benign input BROKEN",
                "declared_fixed": False,
                "why": ("the benign regression check failed: the change may "
                        "have broken normal behaviour")}
    if closed and benign == "passed":
        return {"label": "fixed (verified)", "declared_fixed": True,
                "why": ("revalidated Resolved, closed, and the benign "
                        "regression check passed")}
    return {"label": "resolved on replay -- not declared fixed",
            "declared_fixed": False,
            "why": ("benign regression check %s%s"
                    % (benign or "not run",
                       "" if closed else "; the record is not closed"))}


def count_check(stage_state, findings) -> dict:
    """R15: findings-in-triage must equal findings-emitted, and every finding
    must carry a status the report counts. `findings` must be the TARGET's
    findings, host-matched the way the report matches them (see _target_host). A mismatch means the report would
    drop findings silently, so the run is not reported complete."""
    stages = (stage_state or {}).get("stages", {}) or {}
    triaged = ((stages.get("F") or {}).get("progressCounters") or {}).get(
        "findings_triaged")
    try:
        triaged = int(triaged) if triaged is not None else None
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc)
        triaged = None
    rows = [f for f in (findings or []) if isinstance(f, dict)]
    buckets = {k: 0 for k in KNOWN_POC_STATUSES}
    unknown = 0
    for f in rows:
        st = str(f.get("poc_status", "")).strip().lower()
        if st in buckets:
            buckets[st] += 1
        else:
            unknown += 1
    emitted = len(rows)
    reasons = []
    if triaged is None:
        reasons.append("triage count not recorded (stage F)")
    elif triaged != emitted:
        reasons.append("%d finding(s) emitted but %d triaged"
                       % (emitted, triaged))
    if unknown:
        reasons.append("%d finding(s) have an unrecognised status: shown in "
                       "Section 4.0 but not triaged, so the counts are not "
                       "reconciled" % unknown)
    return {"emitted": emitted, "triaged": triaged, "by_status": buckets,
            "unknown_status": unknown, "reconciled": not reasons,
            "reasons": reasons}


def replication_label(finding, runs_of_stage) -> dict:
    """R16: a finding seen in one run out of N is unreplicated. Findings carry
    the runs that observed them in 'observed_runs'. Without that field the
    report says replication cannot be established; it never guesses."""
    total = int(runs_of_stage or 0)
    obs = (finding or {}).get("observed_runs")
    if not isinstance(obs, list) or not obs:
        return {"label": "run identity not recorded", "replicated": None,
                "runs_observed": None, "runs_total": total,
                "note": ("the finding does not record which runs observed it; "
                         "replication cannot be established")}
    seen = len({str(x) for x in obs})
    total = max(total, seen)
    if seen >= 2:
        return {"label": "replicated (%d of %d runs)" % (seen, total),
                "replicated": True, "runs_observed": seen,
                "runs_total": total}
    return {"label": ("unreplicated (1 of %d runs) -- one run is not a "
                      "confirmed finding" % total),
            "replicated": False, "runs_observed": seen, "runs_total": total}


def _stage_of_run(r) -> str:
    s = str(r.get("serving_stage") or r.get("stage", "") or "").upper()
    return "C" if s == "HEX" else s


def scope_coverage(scope_items, runs, not_applicable=()) -> list:
    """#25 per scope item: which assessment stages ran against it. A run that
    failed or was refused does not count as tested. 'Found nothing' is only
    claimed for a scope item where every stage ran."""
    failed = ("failed", "error", "refused", "stalled")
    rows = [r for r in (runs or []) if isinstance(r, dict)
            and str(r.get("status", "")).lower() not in failed]
    out = []
    for item in scope_items or []:
        key = _target_host(str(item))
        mine = [r for r in rows
                if _target_host(str(r.get("target", ""))) == key]
        tested = sorted({_stage_of_run(r) for r in mine}
                        & set(ASSESSMENT_STAGES))
        na = set(not_applicable or ())
        not_tested = [s for s in ASSESSMENT_STAGES
                      if s not in tested and s not in na]
        if not mine:
            verdict = "never evaluated -- no run recorded for this scope item"
        elif not_tested:
            verdict = ("partially evaluated -- stage(s) %s have no run"
                       % ", ".join(not_tested))
        else:
            verdict = "evaluated -- every assessment stage has a run"
        out.append({"scope_item": str(item), "tested_stages": tested,
                    "not_tested_stages": not_tested, "runs": len(mine),
                    "verdict": verdict})
    return out


def _chain_hash(prev_hash: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev_hash + "\n" + canon).encode("utf-8")).hexdigest()


def verify_audit_chain(path) -> dict:
    """Read-only check of the session audit trail. WS-CONTEXT writes it; this
    module only verifies it. Contract: JSONL, one entry per line with fields
    seq (1, 2, ...), prev_hash (entry 1 uses 64 zeros) and hash, where hash =
    sha256(prev_hash + newline + canonical JSON of the entry without 'hash').
    Returns {state: absent|empty|verified|broken, length, head, broken_at,
    reason}."""
    p = Path(path)
    if not p.exists():
        return {"state": "absent", "length": 0, "head": None,
                "broken_at": None,
                "reason": "no session record found -- nothing to verify"}
    prev, n = AUDIT_GENESIS, 0
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except Exception as _exc:
        _degraded.note('fixloop_reporting', _exc, detail=p.name)
        return {"state": "broken", "length": 0, "head": None,
                "broken_at": 0, "reason": "session record is unreadable"}
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue

        def _broken(why):
            return {"state": "broken", "length": n, "head": prev if n else None,
                    "broken_at": lineno, "reason": why}
        try:
            e = json.loads(line)
        except Exception:
            return _broken("line %d is not JSON" % lineno)
        if not isinstance(e, dict):
            return _broken("line %d is not an object" % lineno)
        n += 1
        if e.get("seq") != n:
            return _broken("sequence gap or reorder at line %d" % lineno)
        if e.get("prev_hash") != prev:
            return _broken("prev_hash does not link at line %d" % lineno)
        if _chain_hash(prev, e) != e.get("hash"):
            return _broken("hash mismatch at line %d (entry edited)" % lineno)
        prev = e["hash"]
    if n == 0:
        return {"state": "empty", "length": 0, "head": None, "broken_at": None,
                "reason": "session record exists but holds no entries"}
    return {"state": "verified", "length": n, "head": prev, "broken_at": None,
            "reason": "all %d entries link and hash correctly" % n}


def fix_queue(findings, reval_records, shields=None, target="") -> list:
    """Fix queue for VALIDATED findings (unvalidated candidates live in 4.0,
    not in the queue). Order: still Active on replay, then inconclusive, then
    Resolved-but-not-verified, then never revalidated; closed (verified) last.
    Within a state: severity first; unshielded before shielded, because an
    active shield is interim protection, not a fix. Every entry carries a
    'why' line naming the factors."""
    key_target = _target_host(target) if target else ""
    shielded = set()
    for sh in shields or []:
        if isinstance(sh, dict) and shield_view(sh)["effective_status"] == "active":
            shielded.add(str(sh.get("vuln_id", "")).strip().lower())
    state_rank = {"active": 0, "inconclusive": 1, "resolved": 2}
    entries = []
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        if str(f.get("poc_status", "")).strip().lower() != VALIDATED_QUEUE:
            continue
        if key_target and _target_host(str(f.get("target", ""))) != key_target:
            continue
        key = _dv._vuln_key(f)
        rec = (reval_records or {}).get(key) or {}
        st = rec.get("status") or "never revalidated"
        closed = bool(rec.get("closed"))
        sev = str(f.get("severity", "")).lower()
        is_shielded = key in shielded
        why = [("Active on replay" if st == "active" else
                "revalidation inconclusive" if st == "inconclusive" else
                "Resolved on replay, not verified" if st == "resolved" else
                "never revalidated"),
               "severity %s" % (sev or "unknown")]
        if is_shielded:
            why.append("interim shield in force (not a fix)")
        if closed:
            why = ["closed: fix verified"]
        order = (1 if closed else 0, state_rank.get(st, 3),
                 _SEV_RANK.get(sev, 5), 1 if is_shielded else 0,
                 str(f.get("finding", "")))
        entries.append((order, {
            "vuln_id": key, "finding": f.get("finding", ""),
            "severity": sev or "unknown", "revalidation": st,
            "shielded": is_shielded, "closed": closed,
            "why": "; ".join(why)}))
    entries.sort(key=lambda t: t[0])
    queue = []
    for i, (_o, e) in enumerate(entries, 1):
        e["rank"] = i
        queue.append(e)
    return queue


VALIDATED_QUEUE = "validated"


def leftovers_summary(pipeline_dir) -> dict:
    """R17: leftover temp files are LISTED for the report, never silently left
    behind. Protected run files are never listed (see list_leftovers)."""
    items = _dv.list_leftovers(pipeline_dir)
    return {"count": len(items), "items": items,
            "warning": ("leftover temp files are listed here, not silently "
                        "left behind -- remove them with cleanup_run")
            if items else None}


def usage_outcomes(pipeline_dir, target: str = "") -> dict:
    """#23: usage tied to outcomes. Counts are read from findings.json and the
    measured request total only -- never invented. Requests per validated
    finding is 'not recorded' when no requests were measured."""
    usage = usage_dashboard_data(pipeline_dir, target)
    requests = (usage.get("totals") or {}).get("requests_used")
    data = _read_json(Path(pipeline_dir) / "findings.json", {"findings": []})
    rows = [f for f in data.get("findings", []) if isinstance(f, dict)
            and (not target or _target_host(str(f.get("target", "")))
                 == _target_host(target))]
    validated = sum(1 for f in rows
                    if str(f.get("poc_status", "")).lower() == "validated")
    out = {"findings": len(rows), "validated": validated,
           "requests_used": requests}
    if requests and validated:
        out["requests_per_validated"] = round(requests / validated, 1)
    else:
        out["requests_per_validated"] = "not recorded"
    return out
