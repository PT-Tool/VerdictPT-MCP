#!/usr/bin/env python3
"""Discovery + validation smarts for the Verdict MCP (Phase 4, 2026-11-29).

Implements the Perception/Continuum research for Phase 4:
  * MDASH Prepare -> Scan -> Validate -> Dedup shape: per-vuln-class
    specialist auditors (one prompt/toolset/stop-criterion per class --
    ROUTING, not skipping; the full template set still runs), an
    independent debater cohort arguing reachability/exploitability
    (disagreement raises posterior credibility -- a contested debate
    that then passes prove is more credible, never less), and a prove
    stage constructing triggering inputs with dynamic proof where the
    class admits it. Shannon/Strix play auditor/debater roles where
    they exist; the console plays the rest.
  * AWS three-layer validation: deterministic checks FIRST, then an
    LLM validator attempting active exploitation, then expert
    assertion-based proof (natural-language assertions encoding real
    attack behaviour, requiring explicit structured proof). The
    assertion layer is what makes proof hard to game.
  * Confidence-gated visibility: the default view shows
    High-confidence findings only; Medium/Low + false positives sit
    behind an explicit "show unverified" toggle; every finding
    carries confidence + severity + validation status.
  * Per-finding evidence package + verification script (confirmed
    findings only, env vars redacted, "review before running").
  * Patch-based dedup: collapse semantically equivalent findings by
    the fix that would resolve them (in addition to the existing
    fingerprint dedup -- never a replacement).
  * Findings Personalization: learn from human edits (especially
    FALSE_POSITIVE) and apply them to similar findings in future
    runs; most recent edit wins; the applied changes are shown as
    original vs personalized + reasoning.
  * Attack-path chaining (from the Phase 3 context graph) +
    prioritization by reachability + exploitability + asset
    criticality + attack-path proximity (not CVSS alone).
  * Deterministic validators first; SSRF collaborator token;
    sandboxed PoC (the sandbox is the MCP's own scoped probe
    executor -- no shell, no arbitrary code) with explicit evidence
    levels (proven / observed / inferred / not-established).
  * Validate the DEPLOYED app, not just the code: a static finding
    is not "validated" until a runtime test confirms it in the
    running application.
  * Resilience (R-list, building on Phase 1's R1/R2 schema):
    R4 checkpoint + pause/resume (session-level, in
    context_planning.py); R10 per-worker timeouts; R11 cause-based
    retry (transient causes only, named failure otherwise); R13
    velocity guardrails (per-stage per-minute request caps); R14
    gate watchdog poll-to-terminal; R16 non-determinism
    consolidation (seed + code/config record, reproducible re-run);
    R17 cleanup with leftovers warning; R18 dry-run/preflight.
  * Incalmo-style safety-constrained self-check: success =
    respecting scope even if it blocks the objective.

HARD RULES (never weaken):
  * findings.json is NEVER written by this module. All Phase 4
    state lives in NEW files under runs/ (validation registry,
    personalization, attack paths, prioritization, collaborator,
    velocity ledger, run config, checkpoints, evidence scripts).
    The validation registry is an overlay: get_findings merges it
    into the returned view; the file on disk is untouched.
  * A finding is "validated" ONLY when: deterministic != disproved
    AND the LLM validator says exploitable AND every assertion is
    satisfied AND the prove stage passed. Anything less is "not
    validated yet". No fake ok, ever.
  * The console IS the LLM. This module never calls an LLM and
    never asks any tool for a model/key (no per-tool model, no
    Ollama, by decision 2026-11-27). The LLM layer records +
    shape-checks the console's verdict (verdict in enum, reasoning
    non-empty, attempts present when exploitable); an exploitable
    verdict without attempts/evidence is REJECTED, never recorded.
  * No credential VALUE ever appears in a record, a script, or a
    log. Verification scripts redact env-var assignments.
  * Captcha is PARKED -- no captcha mechanism is built or used
    here. No template cuts: the auditor registry ROUTES work; it
    never skips a template, a tag, or a URL.
"""

import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

RUNS_DIRNAME = "runs"
# Live registries live OUTSIDE runs/ (2026-11-29 dry-run fix A8):
# runs/ is disposable (a reset wipes it), but the validation +
# revalidation registries are the fix loop's memory. They live in
# registries/ now; loaders migrate a stale runs/ copy on first read.
REGISTRIES_DIRNAME = "registries"
VALIDATION_PREFIX = "validation-"
PERSONALIZATION_FILE = "personalization.json"
ATTACK_PATHS_PREFIX = "attack-paths-"
PRIORITIZATION_PREFIX = "prioritization-"
COLLABORATOR_PREFIX = "collaborator-"
VELOCITY_FILE = "velocity.json"
RUN_CONFIG_PREFIX = "run-config-"
CHECKPOINT_PREFIX = "checkpoint-"
VERIFY_SCRIPT_PREFIX = "verify-"
POC_SANDBOX_PREFIX = "poc-sandbox-"

# The 18 Phase 4 tools (used by the dry_run tools_registered check).
PHASE4_TOOL_NAMES = [
    "audit_finding", "debate_finding", "prove_finding",
    "validate_finding", "get_evidence_package", "dedup_findings",
    "record_personalization", "build_attack_paths",
    "prioritize_findings", "mint_collaborator_token",
    "collaborator_callbacks", "pause_run", "resume_run",
    "wait_for_stage_terminal", "cleanup_run", "dry_run",
    "run_config", "velocity_status",
]

CONFIDENCE_LEVELS = ("high", "medium", "low", "not-established")
EVIDENCE_LEVELS = ("proven", "observed", "inferred", "not-established")
VALIDATION_STATUSES = ("validated", "not validated yet", "failed",
                       "not-established")

# ---------------------------------------------------------------- helpers
import degraded as _degraded  # P5: records recovered failures


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _slug(target: str) -> str:
    t = (target or "").strip().lower()
    t = re.sub(r"^https?://", "", t)
    t = t.split("/")[0].split(":")[0]
    return re.sub(r"[^a-z0-9]+", "_", t).strip("_") or "target"


def _host_of(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).hostname or ""
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        return ""


def _read_json(path: Path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        return default


def _write_json(path: Path, data) -> bool:
    try:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Unique temp name per writer: a shared "<file>.tmp" let two
        # concurrent writers interleave and replace each other's file.
        tmp = path.with_name("%s.%d.%d.%s.tmp" % (
            path.name, os.getpid(), threading.get_ident(),
            os.urandom(4).hex()))
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(path)
        return True
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        return False


def _norm_title(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()


def _path_template(url: str) -> str:
    """URL path with numeric / id-like segments normalized to {id},
    so /api/users/123 and /api/users/456 share one template."""
    try:
        path = urllib.parse.urlsplit(url or "").path or "/"
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        return "/"
    parts = []
    for seg in path.split("/"):
        if not seg:
            continue
        if re.fullmatch(r"\d+", seg):
            parts.append("{id}")
        elif re.fullmatch(r"[0-9a-f]{8,}", seg, re.I):
            parts.append("{id}")
        elif re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{4,}", seg, re.I):
            parts.append("{id}")
        else:
            parts.append(seg)
    return "/" + "/".join(parts)


def _candidate_vuln_id(finding: dict) -> str:
    """The generator's deterministic id (same formula as
    generate_report.py / server.py _candidate_vuln_id):
    pt-vuln-id-<6 digits> from target|title|parameter."""
    parameter = finding.get("parameter") or ""
    if parameter == "N/A":
        parameter = ""
    digest = hashlib.sha256(
        f"{finding.get('target', '')}|{finding.get('finding', '')}|"
        f"{parameter}".encode()).hexdigest()
    return "pt-vuln-id-%d" % (int(digest[:6], 16) % 900000 + 100000)


def _vuln_key(finding: dict) -> str:
    """Identity key for a finding in the validation registry: its
    stored vuln_id when present, else the deterministic id."""
    vid = str(finding.get("vuln_id", "") or "").strip().lower()
    if vid:
        return vid
    return _candidate_vuln_id(finding)


# ---------------------------------------------------------------- taxonomy
# Vuln classes. Each class has a specialist auditor (prompt, toolset,
# stop criterion), a deterministic validator (or None when the class
# admits no deterministic check), expert assertions, and the fix
# that resolves it (patch-based dedup groups by this fix).
VULN_CLASSES = {
    "sqli": {
        "label": "SQL injection",
        "keywords": ("sql injection", "sqli", "sql inject"),
        "auditor_prompt": ("Specialist SQL-injection auditor: test "
                           "every injectable parameter with time-, "
                           "boolean- and error-based probes; confirm "
                           "with a deterministic PoC, never a scanner "
                           "claim alone."),
        "toolset": ("sqlmap", "deterministic_probe", "nuclei"),
        "stop_criterion": ("stop when the deterministic check "
                           "disproves the injection, or after 3 probe "
                           "rounds with no new signal"),
        "deterministic": "sqli-error",
        "fix": ("Use parameterized queries / prepared statements for "
                "every database call on this surface."),
    },
    "xss": {
        "label": "Cross-site scripting",
        "keywords": ("cross-site scripting", "xss", "reflected xss",
                     "stored xss", "dom xss"),
        "auditor_prompt": ("Specialist XSS auditor: test reflected, "
                           "stored and DOM XSS on every injectable "
                           "parameter and header; prove reflection in "
                           "an executable context. §4.1 reflected: test "
                           "EVERY parameter echoed in a response (search "
                           "params, error messages, redirects). §4.2 "
                           "stored: submit canary then retrieve in a "
                           "DIFFERENT user session (cross-user is "
                           "mandatory). Use check='stored-xss' with "
                           "probe_evidence.probe_render=<other-user-view>."),
        "toolset": ("dalfox", "deterministic_probe"),
        "stop_criterion": ("stop when the marker is not reflected "
                           "after the canonical payload set, or after "
                           "3 probe rounds with no new signal"),
        "deterministic": "reflected-xss",
        "deterministic_stored": "stored-xss",
        "fix": "Context-encode all untrusted output on this surface.",
    },
    "ssrf": {
        "label": "Server-side request forgery",
        "keywords": ("server-side request forgery", "ssrf"),
        "auditor_prompt": ("Specialist SSRF auditor: test URL-"
                           "fetching parameters against internal and "
                           "metadata targets; confirm with an "
                           "out-of-band / collaborator signal where "
                           "the class admits it."),
        "toolset": ("deterministic_probe", "collaborator"),
        "stop_criterion": ("stop when no collaborator callback "
                           "arrives within the window and no internal "
                           "response is observed"),
        "deterministic": "ssrf-callback",
        "fix": ("Validate and allowlist outbound fetch URLs; block "
                "internal and metadata targets."),
    },
    "idor": {
        "label": "Insecure direct object reference",
        "keywords": ("insecure direct object", "idor", "bola",
                     "broken object level"),
        "auditor_prompt": ("Specialist IDOR/BOLA auditor: test object "
                           "references across roles -- a low-priv "
                           "credential must not reach another user's "
                           "object."),
        "toolset": ("deterministic_probe", "auth_verify"),
        "stop_criterion": ("stop when both roles return the same "
                           "object (no cross-role access), or after "
                           "the role matrix is exhausted"),
        "deterministic": "idor-roles",
        "fix": ("Enforce per-object authorization (ownership check) "
                "on every object access."),
    },
    "broken-access-control": {
        # Phase 5 (2026-11-29) taxonomy-gap fix: "Unauthorized data
        # access" used to classify as `unknown` with no attack-path
        # edges (Phase 4 verifier's confirmed gap). This class sits
        # BEFORE "auth" in dict order because classify_vuln takes
        # the first keyword match: "broken access control" must win
        # over "auth"'s looser "broken access" keyword, while a bare
        # "broken access" (no "control") still falls through to
        # "auth". Keywords are specific on purpose: "unauthorized
        # access" alone does NOT match "unauthorized data access"
        # (the word "data" sits between), so that phrase is listed
        # explicitly.
        "label": "Broken access control",
        "keywords": ("unauthorized data access", "unauthorized access",
                     "broken access control", "missing authorization",
                     "missing function level", "privilege escalation",
                     "access control bypass"),
        "auditor_prompt": ("Specialist access-control auditor: test "
                           "authorization across roles -- a "
                           "low-privileged session must not reach "
                           "another user's data or a higher-privilege "
                           "function. Prove with a cross-role "
                           "before/after pair, never a scanner claim "
                           "alone."),
        "toolset": ("deterministic_probe", "auth_verify"),
        "stop_criterion": ("stop when both roles return the same "
                           "authorization decision (no cross-role "
                           "access), or after the role matrix is "
                           "exhausted"),
        "deterministic": "idor-roles",
        "fix": ("Enforce authorization checks (ownership + role) on "
                "every data access and every privileged function."),
    },
    "auth": {
        "label": "Authentication / session flaw",
        "keywords": ("authentication", "broken access", "jwt",
                     "session token", "auth bypass", "lockout",
                     "brute force"),
        "auditor_prompt": ("Specialist auth auditor: test token "
                           "validation (none-alg, weak secret, alg "
                           "confusion, missing expiry, role "
                           "tampering) and lockout / brute-force "
                           "behaviour."),
        "toolset": ("deterministic_probe", "auth_verify"),
        "stop_criterion": ("stop when the token is verified valid "
                           "under all checks, or after the token "
                           "matrix is exhausted"),
        "deterministic": None,
        "fix": ("Fix the authentication / token validation flaw on "
                "this surface."),
    },
    "ssti": {
        "label": "Server-side template injection",
        "keywords": ("template injection", "ssti"),
        "auditor_prompt": ("Specialist SSTI auditor: test template "
                           "injection in rendered fields; prove "
                           "server-side evaluation, not static "
                           "reflection."),
        "toolset": ("dalfox", "deterministic_probe"),
        "stop_criterion": ("stop when the template markers evaluate "
                           "to nothing, or after the canonical "
                           "payload set"),
        "deterministic": "ssti-eval",
        "fix": ("Do not render untrusted input as a template; use a "
                "logic-less template or strict escaping."),
    },
    "misconfig-header": {
        "label": "Missing security header",
        "keywords": ("missing header", "clickjacking",
                     "content-security-policy", "csp", "x-frame",
                     "security misconfiguration"),
        "auditor_prompt": ("Specialist misconfiguration auditor: "
                           "verify the header is absent on the live "
                           "response, across the surface, and record "
                           "which responses lack it."),
        "toolset": ("deterministic_probe", "httpx"),
        "stop_criterion": ("stop when the header is present on the "
                           "live response (disproved), or after the "
                           "surface sample is checked"),
        "deterministic": "missing-header",
        "fix": ("Set the missing security header on all responses "
                "for this surface."),
    },
    "info-disclosure": {
        "label": "Sensitive data exposure",
        "keywords": ("sensitive data", "information disclosure",
                     "exposed", "directory listing", "config",
                     "sensitive information"),
        "auditor_prompt": ("Specialist disclosure auditor: verify "
                           "the data is actually exposed in a live "
                           "response and is not public by design."),
        "toolset": ("deterministic_probe", "httpx"),
        "stop_criterion": ("stop when the data is not present in the "
                           "live response, or after the surface "
                           "sample is checked"),
        "deterministic": "exposed-data",
        "fix": ("Remove the sensitive data from the response, or "
                "restrict access to this resource."),
    },
    "open-port": {
        "label": "Open port / exposed service",
        "keywords": ("open port", "exposed service", "open service"),
        "auditor_prompt": ("Specialist network auditor: verify the "
                           "port is reachable and the service behind "
                           "it is not intended to be public."),
        "toolset": ("nmap", "rustscan", "deterministic_probe"),
        "stop_criterion": ("stop when the port is closed/filtered, "
                           "or after the banner is captured"),
        "deterministic": None,
        "fix": ("Close or firewall the exposed port; restrict the "
                "service to its intended network."),
    },
    "business-logic": {
        "label": "Business logic flaw",
        "keywords": ("business logic", "price manipulation",
                     "negative quantity", "mass assignment",
                     "logic flaw", "race condition", "toctou",
                     "double spend", "boundary value"),
        "auditor_prompt": ("Specialist business-logic auditor: "
                           "reproduce the logic flaw with a before/ "
                           "after pair and prove it is reproducible, "
                           "not a one-off. §5.1 TOCTOU: fire 10–20 "
                           "concurrent identical state-changing requests "
                           "and check for double-spend (use check="
                           "'toctou-race'). §5.2 boundary values: for "
                           "every numeric input test negative, zero, "
                           "huge, and fractional values and verify "
                           "server-side rejection (use check="
                           "'boundary-value'). Test UI form AND API "
                           "endpoint for the same operation."),
        "toolset": ("deterministic_probe",),
        "stop_criterion": ("stop when the outcome does not change "
                           "in the attacker's favour after the "
                           "canonical cases, or after reproduction"),
        "deterministic": None,
        "deterministic_toctou": "toctou-race",
        "deterministic_boundary": "boundary-value",
        "fix": ("Enforce the business rule server-side (server-side "
                "price / quantity / assignment validation)."),
    },
    "xxe": {
        "label": "XML external entity",
        "keywords": ("xxe", "xml external"),
        "auditor_prompt": ("Specialist XXE auditor: test external "
                           "entity resolution with a controlled "
                           "entity; prove server-side resolution."),
        "toolset": ("deterministic_probe", "collaborator"),
        "stop_criterion": ("stop when no external entity resolves, "
                           "or after the canonical payload set"),
        "deterministic": "xxe-resolve",
        "fix": ("Disable external entity resolution in the XML "
                "parser."),
    },
    "unknown": {
        "label": "Unclassified finding",
        "keywords": (),
        "auditor_prompt": ("Generalist auditor: the finding does not "
                           "match a known class -- reproduce it with "
                           "the recorded PoC and classify it from the "
                           "observed behaviour before validating."),
        "toolset": ("deterministic_probe",),
        "stop_criterion": ("stop when the PoC does not reproduce, "
                           "or after the finding is classified"),
        "deterministic": None,
        "fix": "Fix the underlying flaw for this finding.",
    },
}

# Expert assertions per class. Each assertion is a natural-language
# statement encoding real attack behaviour; validating it requires
# explicit structured proof -- the listed proof fields, all
# non-empty. A missing or empty proof field means the assertion is
# NOT satisfied (never assumed).
ASSERTIONS = {
    "xss": [
        {"id": "xss-A1",
         "assertion": "The payload is reflected in the response.",
         "proof_fields": ("reflected", "marker")},
        {"id": "xss-A2",
         "assertion": "The reflection lands in an executable context "
                      "(HTML, attribute, script or URL).",
         "proof_fields": ("context",)},
    ],
    "sqli": [
        {"id": "sqli-A1",
         "assertion": "The injected input changes the query result.",
         "proof_fields": ("difference", "detail")},
        {"id": "sqli-A2",
         "assertion": "The difference is caused by the injection, "
                      "not by chance.",
         "proof_fields": ("control_result", "injected_result")},
    ],
    "ssrf": [
        {"id": "ssrf-A1",
         "assertion": "The server issued a request to the "
                      "attacker-controlled URL.",
         "proof_fields": ("collaborator_callback", "token")},
        {"id": "ssrf-A2",
         "assertion": "The fetched content or timing influenced the "
                      "response.",
         "proof_fields": ("response_influence",)},
    ],
    "idor": [
        {"id": "idor-A1",
         "assertion": "A lower-privileged session retrieved another "
                      "user's object.",
         "proof_fields": ("status_other", "object_id")},
        {"id": "idor-A2",
         "assertion": "The object returned belongs to another user, "
                      "not the requester.",
         "proof_fields": ("owner_differs",)},
    ],
    "broken-access-control": [
        {"id": "broken-access-control-A1",
         "assertion": "A lower-privileged session accessed data or a "
                      "function it must not reach.",
         "proof_fields": ("status_other", "object_id")},
        {"id": "broken-access-control-A2",
         "assertion": "The data or function reached belongs to "
                      "another user or a higher-privilege scope.",
         "proof_fields": ("owner_differs",)},
    ],
    "auth": [
        {"id": "auth-A1",
         "assertion": "Authentication can be bypassed or the token "
                      "forged.",
         "proof_fields": ("bypass", "evidence")},
        {"id": "auth-A2",
         "assertion": "The bypass grants access to a protected "
                      "resource.",
         "proof_fields": ("protected_url", "status")},
    ],
    "ssti": [
        {"id": "ssti-A1",
         "assertion": "Template syntax is evaluated server-side.",
         "proof_fields": ("evaluated_output",)},
        {"id": "ssti-A2",
         "assertion": "The evaluation is not a static reflection.",
         "proof_fields": ("control", "injected")},
    ],
    "misconfig-header": [
        {"id": "misconfig-header-A1",
         "assertion": "The response lacks the security header.",
         "proof_fields": ("header_absent", "header")},
        {"id": "misconfig-header-A2",
         "assertion": "The absence is consistent across the surface.",
         "proof_fields": ("checked_urls",)},
    ],
    "info-disclosure": [
        {"id": "info-disclosure-A1",
         "assertion": "Sensitive data is exposed in the response.",
         "proof_fields": ("data_kind", "excerpt_marker")},
        {"id": "info-disclosure-A2",
         "assertion": "The data is not public by design.",
         "proof_fields": ("not_public_reason",)},
    ],
    "open-port": [
        {"id": "open-port-A1",
         "assertion": "The port is reachable from the test network.",
         "proof_fields": ("port", "banner")},
        {"id": "open-port-A2",
         "assertion": "The exposed service is not intended to be "
                      "public.",
         "proof_fields": ("reason",)},
    ],
    "business-logic": [
        {"id": "business-logic-A1",
         "assertion": "The logic flaw changes the outcome in the "
                      "attacker's favour.",
         "proof_fields": ("before", "after")},
        {"id": "business-logic-A2",
         "assertion": "The change is reproducible.",
         "proof_fields": ("reproduced",)},
    ],
    "xxe": [
        {"id": "xxe-A1",
         "assertion": "An external entity is resolved server-side.",
         "proof_fields": ("resolved_content",)},
        {"id": "xxe-A2",
         "assertion": "The resolution reaches attacker-controlled "
                      "content.",
         "proof_fields": ("callback_or_content",)},
    ],
    "unknown": [
        {"id": "unknown-A1",
         "assertion": "The finding is reproducible with the recorded "
                      "PoC.",
         "proof_fields": ("reproduced", "poc_output")},
        {"id": "unknown-A2",
         "assertion": "A second, independent run of the recorded PoC "
                      "produces the same observed output.",
         "proof_fields": ("second_run", "second_run_output")},
    ],
}

# Attack-path chaining: which classes can be a step TOWARD which
# classes (a finding of class A enables a finding of class B).
ENABLES = {
    "info-disclosure": ("auth", "idor", "sqli", "business-logic",
                        "broken-access-control"),
    "open-port": ("info-disclosure", "auth"),
    "misconfig-header": ("info-disclosure", "auth", "xss"),
    "auth": ("idor", "sqli", "xss", "info-disclosure",
             "business-logic", "broken-access-control"),
    "idor": ("info-disclosure", "sqli", "business-logic",
             "broken-access-control"),
    "broken-access-control": ("info-disclosure", "business-logic",
                              "auth"),
    "sqli": ("info-disclosure", "auth", "business-logic"),
    "xss": ("auth", "info-disclosure"),
    "ssrf": ("info-disclosure", "auth"),
    "ssti": ("info-disclosure", "auth"),
    "xxe": ("info-disclosure", "auth"),
    "business-logic": ("info-disclosure",),
    "unknown": (),
}

# R10: per-worker (per-risk-type) timeouts, seconds. A worker that
# exceeds its timeout is marked timed-out (terminal) -- the work is
# not silently left running.
TASK_TIMEOUTS = {
    # Web injection
    "sqli": 1800, "xss": 1200, "ssti": 1200, "xxe": 900,
    "lfi": 1200, "path-traversal": 900, "nosqli": 900,
    "header-injection": 600,
    # Access / auth
    "auth": 900, "idor": 900, "jwt": 600, "csrf": 600,
    "cors": 600, "account-enum": 600, "oauth-misconfig": 900,
    # Server-side / infra
    "ssrf": 900, "rce": 1800, "deserial": 1800,
    "file-upload": 1200, "cache-poison": 900, "api-abuse": 900,
    # Privesc (long — PentAGI reasons about full system state)
    "privesc": 3600,
    # Misconfiguration / exposure
    "sec-headers": 300, "open-redirect": 600, "secrets": 1800,
    "dir-enum": 2700, "default-creds": 1800, "crypto-exposure": 300,
    # Browser / client-side (ARTEX — budget more time)
    "dom-xss": 1800, "websocket": 1200, "prototype-pollution": 1200,
    # Complex / AI-driven
    "business-logic": 900, "graphql": 1200,
    # Legacy alias kept for backwards compatibility
    "broken-access-control": 900,
}
TASK_TIMEOUT_DEFAULT = 900

# R13: velocity guardrails -- per-stage per-minute request caps.
# Above the nominal 20 rps scan rate (1,200/min) so normal operation
# never trips them; a burst does. A stage that trips its cap is
# refused with velocity-exceeded until the window rolls over.
VELOCITY_CAPS = {"A": 1500, "B": 1500, "C": 1500, "D": 600, "E": 600,
                 "F": 600, "G": 600, "R": 600}
VELOCITY_WINDOW_SECONDS = 60

# R11: cause-based retry. Only TRANSIENT causes are retried (at most
# once, with backoff); every other cause is a named failure with no
# retry. Matching is case-insensitive substring on the failure
# reason / status text.
TRANSIENT_CAUSE_MARKERS = (
    "timeout", "timed out", "connection reset", "connection aborted",
    "temporary failure", "try again", "econnreset", "econnaborted",
    "broken pipe", "connection refused by peer", "429", "502", "503",
    "504", "dns", "name resolution")
TERMINAL_CAUSE_MARKERS = (
    "out-of-scope", "scope", "auth failed", "unauthorized", "401",
    "403", "404", "400", "invalid", "malformed", "refused",
    "not found", "forbidden")
RETRY_MAX_ATTEMPTS = 2  # initial attempt + 1 retry, transient only

# R4: pause/resume window (AWS: 7 days).
RESUME_WINDOW_SECONDS = 7 * 24 * 3600

# DB error strings for the deterministic SQLi check (error-based).
SQL_ERROR_MARKERS = (
    "you have an error in your sql syntax", "warning: mysql",
    "unclosed quotation mark", "quoted string not properly terminated",
    "ora-", "postgresql", "psql:", "sqlite", "syntax error",
    "odbc", "jdbc", "microsoft ole db")

# ---------------------------------------------------------------- registry
def _migrate_registry(old: Path, new: Path) -> None:
    """Move a registry file from its old runs/ home to registries/.
    Best-effort, never raises: when the old file exists and the new
    one does not, rename it; when both exist the new one wins and
    the stale old copy is left alone (never deleted silently)."""
    try:
        if old.exists() and not new.exists():
            new.parent.mkdir(parents=True, exist_ok=True)
            old.replace(new)
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        pass


def _old_validation_path(pipeline_dir, target: str) -> Path:
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("%s%s.json" % (VALIDATION_PREFIX, _slug(target))))


def validation_path(pipeline_dir, target: str) -> Path:
    return (Path(pipeline_dir) / REGISTRIES_DIRNAME /
            ("%s%s.json" % (VALIDATION_PREFIX, _slug(target))))


def load_validation(pipeline_dir, target: str) -> dict:
    """The validation registry for a target (an overlay -- it never
    touches findings.json). Shape: {version, target, records: {
    vuln_id: {auditor, debate, deterministic, llm, assertions,
    prove, confidence, validation_status, evidence_package,
    updated_at}}}."""
    _migrate_registry(_old_validation_path(pipeline_dir, target),
                      validation_path(pipeline_dir, target))
    data = _read_json(validation_path(pipeline_dir, target), None)
    if not isinstance(data, dict) or not isinstance(
            data.get("records"), dict):
        return {"version": 1, "target": target, "records": {}}
    return data


def _save_validation(pipeline_dir, target: str, data: dict) -> bool:
    return _write_json(validation_path(pipeline_dir, target), data)


def validation_record(pipeline_dir, target: str, vuln_id: str):
    return load_validation(pipeline_dir, target).get("records", {}).get(
        str(vuln_id or "").strip().lower())


def _update_record(pipeline_dir, target: str, vuln_id: str, **fields):
    """Upsert fields on one validation record. Returns the record."""
    data = load_validation(pipeline_dir, target)
    key = str(vuln_id or "").strip().lower()
    rec = data["records"].get(key) or {"vuln_id": key}
    rec.update(fields)
    rec["updated_at"] = _now()
    data["records"][key] = rec
    _save_validation(pipeline_dir, target, data)
    return rec


# ---------------------------------------------------------------- classify
def classify_vuln(finding: dict):
    """Classify a finding into a vuln class from its category +
    title. Returns (class, auditor_record). The auditor record is
    the specialist prompt + toolset + stop criterion for that class
    (ROUTING: it says which tool to use next, never what to skip).
    An unclassified finding gets the generic auditor, never a
    refusal."""
    text = _norm_title("%s %s" % (finding.get("category", ""),
                                  finding.get("finding", "")))
    for cls, spec in VULN_CLASSES.items():
        if cls == "unknown":
            continue
        for kw in spec["keywords"]:
            if kw and kw in text:
                return cls, auditor_for(cls)
    return "unknown", auditor_for("unknown")


def auditor_for(vuln_class: str) -> dict:
    spec = VULN_CLASSES.get(vuln_class) or VULN_CLASSES["unknown"]
    return {"class": vuln_class, "label": spec["label"],
            "prompt": spec["auditor_prompt"],
            "toolset": list(spec["toolset"]),
            "stop_criterion": spec["stop_criterion"],
            "deterministic": spec["deterministic"],
            "assertions": [a["id"] for a in
                           ASSERTIONS.get(vuln_class, [])],
            "fix": spec["fix"]}


# ------------------------------------------------- deterministic validators
def _headers_lower(headers):
    out = {}
    try:
        for k, v in (headers or {}).items():
            out[str(k).lower()] = v
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        pass
    return out


def _header_from_finding(finding: dict):
    """The security header a missing-header finding is about, parsed
    from its text/evidence. None when it cannot be determined."""
    text = "%s %s %s" % (finding.get("finding", ""),
                         finding.get("evidence", "")
                         if isinstance(finding.get("evidence"), str)
                         else "",
                         finding.get("impact", ""))
    m = re.search(r"(?i)missing header:\s*([A-Za-z0-9-]+)", text)
    if m:
        return m.group(1)
    for cand in ("x-frame-options", "content-security-policy",
                 "strict-transport-security", "x-content-type-options",
                 "referrer-policy", "permissions-policy"):
        if cand in text.lower():
            return cand
    return None


def _is_loopback(ip: str) -> bool:
    ip = (ip or "").strip().lower()
    return ip.startswith("127.") or ip in ("::1", "localhost")


def deterministic_validate(vuln_class: str, finding: dict,
                           probe_evidence=None,
                           collaborator=None) -> dict:
    """The deterministic layer (runs FIRST, before any LLM work).
    probe_evidence is the console's probe result
    {status, headers, body, url} (from deterministic_probe) -- the
    validator is deterministic GIVEN the evidence; it never fetches
    anything itself. collaborator is the collaborator record for the
    run ({token, callbacks}) when the class needs out-of-band proof.
    Returns {result: proven|disproved|not-applicable|inconclusive,
    reason, evidence}. A disproved finding fails validation outright;
    not-applicable means the class admits no deterministic check and
    the LLM + assertion layers decide."""
    ev = probe_evidence or {}
    if not isinstance(ev, dict):
        ev = {}
    # Allow caller to request a specific check directly (e.g. stored-xss,
    # toctou-race, boundary-value) without needing a matching vuln_class entry.
    _DIRECT_CHECKS = frozenset({
        "stored-xss", "toctou-race", "boundary-value",
        "reflected-xss", "idor-roles", "sqli-error", "sqli-boolean",
        "sqli-differential", "ssrf-callback", "missing-header",
        "sensitive-data-exposure", "xxe-resolve",
    })
    _override = str(ev.get("check_override", "") or "")
    check = _override if _override in _DIRECT_CHECKS else \
        (VULN_CLASSES.get(vuln_class) or {}).get("deterministic")
    if not check:
        return {"result": "not-applicable", "by_design": True,
                "reason": ("class %s admits no deterministic check -- "
                           "the LLM validator and the assertion layer "
                           "decide (tip: for stored XSS set "
                           "probe_evidence.check_override='stored-xss'; "
                           "for TOCTOU set check_override='toctou-race'; "
                           "for boundary values set "
                           "check_override='boundary-value')" % vuln_class),
                "evidence": {}}
    if not ev:
        return {"result": "inconclusive",
                "reason": ("no probe evidence supplied for the "
                           "deterministic %s check -- the console must "
                           "probe first (deterministic_probe) and pass "
                           "its result" % check),
                "evidence": {}}
    body = str(ev.get("body", "") or "")
    status = ev.get("status")
    headers = _headers_lower(ev.get("headers") or {})
    # S12 (2026-11-29 dry-run fix): the recorded endpoint is gone /
    # moved (404/410). Its body cannot carry the check -- a 404 body
    # trivially lacks every marker, so "marker absent" here would
    # grade a moved endpoint as a fix. Inconclusive, never disproved.
    # (Other non-200 statuses CAN carry a check -- e.g. a 400 generic
    # error body proves an error-based SQLi is gone -- so only
    # 404/410 short-circuit here.)
    if status in (404, 410):
        return {"result": "inconclusive",
                "reason": ("endpoint returned HTTP %s -- the recorded "
                           "endpoint is gone/moved; cannot evaluate "
                           "whether the finding is fixed" % status),
                "evidence": {"status": status}}
    if check == "missing-header":
        header = _header_from_finding(finding)
        if not header:
            return {"result": "inconclusive",
                    "reason": ("cannot determine which header the "
                               "finding is about -- pass the header "
                               "name in the finding"),
                    "evidence": {}}
        if header.lower() in headers:
            return {"result": "disproved",
                    "reason": ("header %s IS present on the live "
                               "response (%s) -- the finding is "
                               "disproved" % (header,
                                             headers[header.lower()])),
                    "evidence": {"header": header,
                                 "value": str(headers[header.lower()])}}
        return {"result": "proven",
                "reason": ("header %s is absent from the live "
                           "response (status %s)" % (header, status)),
                "evidence": {"header": header, "status": status}}
    if check == "reflected-xss":
        marker = str(ev.get("marker", "") or "")
        if not marker:
            return {"result": "inconclusive",
                    "reason": ("no marker supplied -- pass the payload "
                               "marker in probe_evidence.marker"),
                    "evidence": {}}
        if marker in body:
            # PRECISION: reflection of a marker alone is NOT reflected XSS --
            # catch-all/SPA pages echo anything, and the marker may land in a
            # non-executing context (text node, attribute, JSON). Two guards:
            #  (1) if a CONTROL response (same endpoint, benign value) also
            #      contains the marker, the page echoes everything -> disproved;
            #  (2) without a control, only a marker that lands in an executable
            #      HTML context (a raw <script>/on* handler) is "proven";
            #      a bare string echo is "observed" (needs browser/dom confirm).
            ctrl = ev.get("control") or ev.get("probe_control")
            if isinstance(ctrl, dict) and ctrl:
                c_body = str(ctrl.get("body", "") or "")
                if marker in c_body:
                    return {"result": "disproved",
                            "reason": ("the control response already echoes %r "
                                       "without the payload -- catch-all/echo page, "
                                       "not reflected XSS" % marker),
                            "evidence": {"marker": marker, "status": status}}
            low = body.lower()
            m = marker.lower()
            # Executable context = the marker itself is an HTML script tag /
            # event handler, OR it is reflected inside one. The fixture's
            # <script>alert(1)</script> is executable on its own.
            _exec_ctx = (
                ("<script" in m or "onerror=" in m or "onload=" in m
                 or "javascript:" in m or m.lstrip().startswith("<svg"))
                or any(t in low for t in (
                    "<script>" + m, "<script " + m, m + "</script>",
                    "onerror=" + m, "onload=" + m, "<svg/" + m,
                    "javascript:" + m)))
            if _exec_ctx:
                return {"result": "proven",
                        "reason": ("marker %r is reflected into an executable HTML "
                                   "context (script/handler)" % marker),
                        "evidence": {"marker": marker, "status": status,
                                     "context": "executable"}}
            return {"result": "observed",
                    "reason": ("marker %r is reflected, but not in a confirmed "
                               "executable context and no control was supplied -- "
                               "reflection is not execution; confirm in a browser "
                               "or run prove_finding" % marker),
                    "evidence": {"marker": marker, "status": status,
                                 "context": "reflected-only"}}
        return {"result": "disproved",
                "reason": ("marker %r is NOT reflected in the "
                           "response body -- no reflection" % marker),
                "evidence": {"marker": marker, "status": status}}
    if check == "sqli-error":
        ptrue = ev.get("probe_true")
        pfalse = ev.get("probe_false")
        if isinstance(ptrue, dict) and isinstance(pfalse, dict) and ptrue and pfalse:
            t_status = ptrue.get("status")
            f_status = pfalse.get("status")
            t_body = str(ptrue.get("body", "") or "")
            f_body = str(pfalse.get("body", "") or "")
            t_cookie = str(ptrue.get("set_cookie", "") or "")
            f_cookie = str(pfalse.get("set_cookie", "") or "")
            # A login-bypass / boolean differential: the TRUE payload and the
            # FALSE payload produce a different STATUS, a different live SESSION
            # cookie, or a materially different body length. Any one is a delta.
            deltas = []
            if t_status is not None and f_status is not None and t_status != f_status:
                deltas.append("status %s vs %s" % (t_status, f_status))
            if t_cookie and t_cookie != f_cookie:
                deltas.append("session cookie differs")
            if (t_status == f_status and t_body != f_body
                    and abs(len(t_body) - len(f_body)) >= max(
                        30, int(0.2 * max(len(t_body), len(f_body), 1)))):
                deltas.append("body length differs (%d vs %d)"
                               % (len(t_body), len(f_body)))
            # Strongest proof: status/cookie delta. A len-equal status-equal body
            # that merely echoes the payload is NOT proof.
            if deltas:
                return {"result": "proven",
                        "reason": ("boolean/login-bypass differential: the TRUE payload and the "
                                   "FALSE payload diverge (%s) -- this is a differential SQLi, "
                                   "not error-based" % "; ".join(deltas)),
                        "evidence": {"differential": deltas,
                                     "status_true": t_status,
                                     "status_false": f_status}}
            return {"result": "disproved",
                    "reason": ("no differential between the TRUE and FALSE payload responses "
                               "(same status %s, same cookie, no material body change) -- "
                               "no boolean/login-bypass SQLi" % f_status),
                    "evidence": {"status_true": t_status, "status_false": f_status}}
        # ---- single-response path ----
        low = body.lower()
        hit = [m for m in SQL_ERROR_MARKERS if m in low]
        if hit:
            # PRECISION (research: BH-25 oracle pattern). A bare error marker in
            # ONE response is NOT proof of injection: training-lab "lesson"
            # endpoints (WebGoat/DVWA/JuiceShop) and catch-all/error pages emit
            # the same marker regardless of the payload. Only a differential
            # against a CONTROL response that does NOT already contain the marker
            # is a real oracle. Keep "proven" only when that control is supplied;
            # otherwise this is an OBSERVATION awaiting a differential/prove.
            ctrl = ev.get("control") or ev.get("probe_control")
            if isinstance(ctrl, dict) and ctrl:
                c_body = str(ctrl.get("body", "") or "").lower()
                if any(m in c_body for m in SQL_ERROR_MARKERS):
                    return {"result": "disproved",
                            "reason": ("the control response already contains a SQL "
                                       "error marker without the payload -- catch-all/"
                                       "training-fixture endpoint, not injection"),
                            "evidence": {"error_marker": hit[0], "status": status}}
                return {"result": "proven",
                        "reason": ("database error string in the response (%r) while the "
                                   "control response does NOT contain it -- differential "
                                   "error-based SQLi" % hit[0]),
                        "evidence": {"error_marker": hit[0], "status": status}}
            return {"result": "observed",
                    "reason": ("database error string in the response (%r) but no control "
                               "response supplied -- a single-response match is not proof "
                               "(training fixtures / catch-all pages emit it too); run the "
                               "differential (probe_true + probe_false) or prove_finding "
                               "to confirm" % hit[0]),
                    "evidence": {"error_marker": hit[0], "status": status}}
        return {"result": "disproved",
                "reason": ("no database error string in the response "
                           "(status %s) -- error-based SQLi not "
                           "observed" % status),
                "evidence": {"status": status}}
    if check == "login-bypass":
        ptrue = ev.get("probe_true")
        pfalse = ev.get("probe_false")
        if not (isinstance(ptrue, dict) and isinstance(pfalse, dict)
                and ptrue and pfalse):
            return {"result": "inconclusive",
                    "reason": ("pass probe_true + probe_false (the true- and "
                               "false-payload responses)"),
                    "evidence": {}}
        t_status = ptrue.get("status")
        f_status = pfalse.get("status")
        t_body = str(ptrue.get("body", "") or "")
        f_body = str(pfalse.get("body", "") or "")
        t_cookie = str(ptrue.get("set_cookie", "") or "")
        f_cookie = str(pfalse.get("set_cookie", "") or "")
        deltas = []
        if t_status is not None and f_status is not None and t_status != f_status:
            deltas.append("status %s vs %s" % (t_status, f_status))
        if t_cookie and t_cookie != f_cookie:
            deltas.append("session cookie differs")
        if (t_status == f_status and t_body != f_body
                and abs(len(t_body) - len(f_body)) >= max(
                    30, int(0.2 * max(len(t_body), len(f_body), 1)))):
            deltas.append("body length differs (%d vs %d)"
                           % (len(t_body), len(f_body)))
        if deltas:
            return {"result": "proven",
                    "reason": ("boolean/login-bypass differential: the TRUE payload and the "
                               "FALSE payload diverge (%s) -- this is a differential SQLi, "
                               "not error-based" % "; ".join(deltas)),
                    "evidence": {"differential": deltas,
                                 "status_true": t_status,
                                 "status_false": f_status}}
        return {"result": "disproved",
                "reason": ("no differential between the TRUE and FALSE payload responses "
                           "(same status %s, same cookie, no material body change) -- "
                           "no boolean/login-bypass SQLi" % f_status),
                "evidence": {"status_true": t_status, "status_false": f_status}}
    if check == "ssti-eval":
        marker = str(ev.get("marker", "") or "")
        expected = str(ev.get("expected", "") or "")
        if not marker or not expected:
            return {"result": "inconclusive",
                    "reason": ("pass marker + expected (the evaluated "
                               "output) in probe_evidence"),
                    "evidence": {}}
        if expected in body and marker not in body:
            return {"result": "proven",
                    "reason": ("template evaluated server-side: %r "
                               "present, raw marker absent" % expected),
                    "evidence": {"expected": expected}}
        return {"result": "disproved",
                "reason": ("no server-side evaluation observed "
                           "(expected %r absent)" % expected),
                "evidence": {"status": status}}
    if check == "exposed-data":
        marker = str(ev.get("marker", "") or "")
        if not marker:
            return {"result": "inconclusive",
                    "reason": ("pass the sensitive-data marker in "
                               "probe_evidence.marker"),
                    "evidence": {}}
        if marker in body:
            return {"result": "proven",
                    "reason": ("sensitive marker %r is present in the "
                               "live response" % marker),
                    "evidence": {"marker": marker, "status": status}}
        return {"result": "disproved",
                "reason": ("marker %r is NOT in the live response -- "
                           "the data is not exposed" % marker),
                "evidence": {"status": status}}
    if check == "idor-roles":
        other = ev.get("as_other_role") or {}
        own = ev.get("as_own_role") or {}
        if not isinstance(other, dict) or not isinstance(own, dict):
            return {"result": "inconclusive",
                    "reason": ("as_other_role / as_own_role must be "
                               "probe result objects (status + "
                               "body), not plain values"),
                    "evidence": {}}
        if not other or not own:
            return {"result": "inconclusive",
                    "reason": ("pass as_other_role + as_own_role probe "
                               "results (status + body) -- the IDOR "
                               "check compares two roles"),
                    "evidence": {}}
        if other.get("status") == 200 and other.get("body") not in (
                None, "", own.get("body")):
            return {"result": "proven",
                    "reason": ("low-priv role retrieved another user's "
                               "object (HTTP 200, body differs from the "
                               "own-object baseline)"),
                    "evidence": {"status_other": 200,
                                 "object_id": str(
                                     ev.get("object_id", ""))}}
        return {"result": "disproved",
                "reason": ("low-priv role did NOT retrieve another "
                           "user's object (status %s)"
                           % other.get("status")),
                "evidence": {"status_other": other.get("status")}}
    if check == "stored-xss":
        # §4.2 Stored XSS: requires marker (canary string), probe_stored
        # (response confirming storage), probe_render (what a DIFFERENT user
        # sees when viewing the context -- cross-user is mandatory).
        marker = str(ev.get("marker", "") or "")
        if not marker:
            return {"result": "inconclusive",
                    "reason": ("no marker -- pass the unique canary string "
                               "in probe_evidence.marker"),
                    "evidence": {}}
        probe_render = ev.get("probe_render") or {}
        if not isinstance(probe_render, dict) or not probe_render:
            return {"result": "inconclusive",
                    "reason": ("pass probe_render: the response body from a "
                               "DIFFERENT user viewing the stored content "
                               "(cross-user rendering is required -- stored "
                               "XSS often only manifests cross-user)"),
                    "evidence": {}}
        render_body = str(probe_render.get("body", "") or "")
        render_status = probe_render.get("status", 0)
        if marker not in render_body:
            return {"result": "disproved",
                    "reason": ("canary %r is NOT present in the cross-user "
                               "render response (HTTP %s) -- not stored XSS"
                               % (marker, render_status)),
                    "evidence": {"marker": marker,
                                 "render_status": render_status}}
        low = render_body.lower()
        m_low = marker.lower()
        _exec_ctx = (
            ("<script" in m_low or "onerror=" in m_low or "onload=" in m_low
             or "javascript:" in m_low or m_low.lstrip().startswith("<svg"))
            or any(t in low for t in (
                "<script>" + m_low, "<script " + m_low,
                m_low + "</script>", "onerror=" + m_low,
                "onload=" + m_low, "javascript:" + m_low)))
        if _exec_ctx:
            return {"result": "proven",
                    "reason": ("stored XSS confirmed: canary %r present "
                               "unescaped in cross-user render (executable "
                               "context)" % marker),
                    "evidence": {"marker": marker,
                                 "render_status": render_status,
                                 "context": "executable"}}
        return {"result": "observed",
                "reason": ("canary %r present in cross-user render body "
                           "but not in a confirmed executable context -- "
                           "verify rendering in a browser or supply a "
                           "template-source check (|safe, innerHTML)"
                           % marker),
                "evidence": {"marker": marker,
                             "render_status": render_status,
                             "context": "reflected-only"}}
    if check == "toctou-race":
        # §5.1 Race-condition (TOCTOU): fires N concurrent identical requests
        # and checks whether more than one succeeds (double-spend invariant).
        # Accepts either pre-computed responses list OR a url to probe live.
        pre = ev.get("responses")
        if isinstance(pre, list) and pre:
            # Pre-computed: console already fired concurrent requests.
            statuses = [int(r.get("status", 0)) for r in pre
                        if isinstance(r, dict)]
            success_count = sum(1 for s in statuses if 200 <= s < 300)
            total = len(statuses)
        else:
            # Live probe: build concurrent requests using stdlib threading.
            url_raw = str(ev.get("url", "") or "")
            method = str(ev.get("method", "POST") or "POST").upper()
            body_raw = str(ev.get("body", "") or "")
            hdrs = dict(ev.get("headers") or {})
            n = max(2, min(30, int(ev.get("n_concurrent", 20))))
            if not url_raw:
                return {"result": "inconclusive",
                        "reason": ("pass url in probe_evidence.url for the "
                                   "live concurrent probe, or pass a pre-fired "
                                   "responses list in probe_evidence.responses"),
                        "evidence": {}}
            import http.client as _hc
            import urllib.parse as _up
            _p = _up.urlsplit(url_raw)
            _host = _p.hostname or ""
            _port = _p.port or (443 if _p.scheme == "https" else 80)
            _path = (_p.path or "/") + (("?" + _p.query) if _p.query else "")
            statuses = []
            _lock = threading.Lock()
            _go = threading.Event()

            def _fire():
                _go.wait()
                try:
                    if _p.scheme == "https":
                        import ssl
                        conn = _hc.HTTPSConnection(
                            _host, _port, timeout=10,
                            context=ssl._create_unverified_context())
                    else:
                        conn = _hc.HTTPConnection(_host, _port, timeout=10)
                    conn.request(method, _path, body=body_raw.encode() or None,
                                 headers=dict(hdrs, **{"Content-Type":
                                     "application/x-www-form-urlencoded"}))
                    r = conn.getresponse()
                    with _lock:
                        statuses.append(r.status)
                except Exception:
                    with _lock:
                        statuses.append(0)

            threads = [threading.Thread(target=_fire, daemon=True)
                       for _ in range(n)]
            for t in threads:
                t.start()
            _go.set()
            for t in threads:
                t.join(timeout=15)
            success_count = sum(1 for s in statuses if 200 <= s < 300)
            total = len(statuses)
        from collections import Counter
        dist = dict(Counter(statuses))
        if success_count > 1:
            return {"result": "proven",
                    "reason": ("TOCTOU race confirmed: %d/%d concurrent "
                               "requests received a success response "
                               "(expected ≤1 for a correctly serialised "
                               "operation)" % (success_count, total)),
                    "evidence": {"success_count": success_count,
                                 "total_fired": total,
                                 "status_distribution": dist}}
        return {"result": "disproved",
                "reason": ("No race anomaly: %d success response(s) from "
                           "%d concurrent requests (distribution: %s)"
                           % (success_count, total, dist)),
                "evidence": {"success_count": success_count,
                             "total_fired": total,
                             "status_distribution": dist}}
    if check == "boundary-value":
        # §5.2 Boundary / negative-value testing: verifies the server rejects
        # negative, zero, and extremely large numeric inputs with a non-2xx
        # status. A 2xx response to any boundary value is a validation failure.
        param = str(ev.get("param_name", "amount") or "amount")
        failures = []
        cases = [
            ("negative", "probe_negative"),
            ("zero",     "probe_zero"),
            ("huge",     "probe_huge"),
            ("fraction", "probe_fraction"),
        ]
        for case_label, case_key in cases:
            probe = ev.get(case_key) or {}
            if not isinstance(probe, dict) or not probe:
                continue
            s = probe.get("status", 0)
            if s and 200 <= int(s) < 300:
                failures.append("%s value accepted (HTTP %s)" % (case_label, s))
        if failures:
            return {"result": "proven",
                    "reason": ("Boundary-value validation failure on param "
                               "%r: server accepted invalid input: %s"
                               % (param, "; ".join(failures))),
                    "evidence": {"param": param, "failures": failures}}
        tested = [c for c in cases if ev.get(c[1])]
        if not tested:
            return {"result": "inconclusive",
                    "reason": ("no probe results supplied -- pass "
                               "probe_negative / probe_zero / probe_huge / "
                               "probe_fraction in probe_evidence"),
                    "evidence": {}}
        return {"result": "disproved",
                "reason": ("Server correctly rejected all boundary values "
                           "for param %r (all non-2xx responses)" % param),
                "evidence": {"param": param,
                             "cases_tested": [c[0] for c in tested]}}
    if check == "ssrf-callback":
        token = str((collaborator or {}).get("token", "") or "")
        cbs = (collaborator or {}).get("callbacks", []) or []
        if not token:
            return {"result": "inconclusive",
                    "reason": ("no collaborator token for this run -- "
                               "mint one (mint_collaborator_token) and "
                               "use it in the SSRF payload"),
                    "evidence": {}}
        hit = [c for c in cbs
               if token in str(c.get("path", "") or "")
               or token in str(c.get("query", "") or "")]
        server_ip = str(ev.get("server_ip", "") or "").strip()
        if server_ip:
            if _is_loopback(server_ip):
                # Same-host target: the console's own requests share this
                # address, so only an external collaborator that reports the
                # callback source can attribute a hit to the target.
                ext = [c for c in hit
                       if c.get("source") == "external-collaborator"
                       and str(c.get("client", "") or "") == server_ip]
                if not ext:
                    return {"result": "inconclusive",
                            "reason": ("same-host target (%s): a loopback "
                                       "callback cannot be attributed to the "
                                       "target, since the console's requests "
                                       "come from the same address -- use a "
                                       "remote target or an external "
                                       "collaborator reporting the source"
                                       % server_ip),
                            "evidence": {"callbacks": len(hit),
                                         "source_verified": False}}
                hit = ext
            else:
                attributable = [c for c in hit
                                if str(c.get("client", "") or "").strip()
                                == server_ip]
                if hit and not attributable:
                    return {"result": "inconclusive",
                            "reason": ("callback(s) for token %s... arrived "
                                       "from a source other than the target "
                                       "%s -- ignored, not proof the target "
                                       "fetched the URL" % (token[:8], server_ip)),
                            "evidence": {"callbacks": 0,
                                         "ignored": len(hit),
                                         "source_verified": True}}
                hit = attributable
            source_verified = True
        else:
            source_verified = False
        if hit:
            return {"result": "proven",
                    "reason": ("collaborator callback received for "
                               "token %s... (%d callback(s)) -- the "
                               "server fetched the attacker URL%s"
                               % (token[:8], len(hit),
                                  "" if source_verified else
                                  " (source NOT verified: the probe did not "
                                  "supply the target address)")),
                    "evidence": {"callbacks": len(hit),
                                 "source_verified": source_verified}}
        return {"result": "inconclusive",
                "reason": ("no collaborator callback for token %s... "
                           "yet -- the server has not fetched the "
                           "attacker URL (re-check after the window, "
                           "or the SSRF does not fire)" % token[:8]),
                "evidence": {"callbacks": 0}}
    if check == "xxe-resolve":
        marker = str(ev.get("marker", "") or "")
        expected = str(ev.get("expected", "") or "")
        if not marker or not expected:
            return {"result": "inconclusive",
                    "reason": ("pass marker + expected (the resolved "
                               "content) in probe_evidence"),
                    "evidence": {}}
        if expected in body:
            return {"result": "proven",
                    "reason": ("external entity resolved server-side: "
                               "%r present in the response" % expected),
                    "evidence": {"expected": expected}}
        return {"result": "disproved",
                "reason": ("no external-entity resolution observed "
                           "(expected %r absent)" % expected),
                "evidence": {"status": status}}
    return {"result": "inconclusive",
            "reason": ("deterministic check %s is named but not implemented "
                       "-- it cannot count as not-applicable" % check),
            "evidence": {}}


# ------------------------------------------------------- LLM + assertions
def llm_validate_record(llm_verdict) -> dict:
    """The LLM layer, recorded + shape-checked. The console IS the
    LLM: it attempts active exploitation (deterministic_probe,
    nuclei, sqlmap, dalfox, ...) and passes its verdict here. The
    MCP never calls a model. An "exploitable" verdict WITHOUT
    attempts/evidence is REJECTED, never recorded -- that is how a
    fake validated claim is stopped. Returns
    {ok, record|reason}."""
    if not isinstance(llm_verdict, dict):
        return {"ok": False,
                "reason": "llm_verdict must be a JSON object"}
    verdict = str(llm_verdict.get("verdict", "") or "").strip().lower()
    if verdict not in ("exploitable", "not-exploitable", "inconclusive"):
        return {"ok": False,
                "reason": ("llm_verdict.verdict must be exploitable, "
                           "not-exploitable or inconclusive, got %r"
                           % verdict)}
    reasoning = str(llm_verdict.get("reasoning", "") or "").strip()
    if not reasoning:
        return {"ok": False,
                "reason": "llm_verdict.reasoning is required (an LLM "
                          "verdict without reasoning is not a verdict)"}
    attempts = llm_verdict.get("attempts") or []
    if not isinstance(attempts, list):
        return {"ok": False,
                "reason": "llm_verdict.attempts must be a list"}
    if verdict == "exploitable" and not attempts:
        return {"ok": False,
                "reason": ("an 'exploitable' LLM verdict needs at "
                           "least one recorded exploitation attempt "
                           "(tool + command + observed output) -- "
                           "without it the claim is unverifiable")}
    for a in attempts:
        if not isinstance(a, dict) or not str(a.get("tool", "")).strip():
            return {"ok": False,
                    "reason": ("each llm_verdict attempt needs at "
                               "least a tool name")}
    return {"ok": True,
            "record": {"verdict": verdict, "reasoning": reasoning,
                       "attempts": attempts,
                       "at": _now()}}


def assertion_validate(vuln_class: str, proofs) -> dict:
    """The assertion layer. `proofs` maps assertion id -> proof
    object. Every assertion for the class must be satisfied with ALL
    its proof fields present and non-empty; a missing or empty field
    means NOT satisfied (never assumed). Returns
    {satisfied: [...], failed: [...], all_satisfied: bool}."""
    assertions = ASSERTIONS.get(vuln_class) or ASSERTIONS["unknown"]
    proofs = proofs or {}
    if not isinstance(proofs, dict):
        proofs = {}
    satisfied, failed = [], []
    for a in assertions:
        proof = proofs.get(a["id"])
        missing = []
        if not isinstance(proof, dict):
            missing = list(a["proof_fields"])
        else:
            for f in a["proof_fields"]:
                v = proof.get(f)
                if v is None or v is False or v == "" or v == []:
                    missing.append(f)
        if missing:
            failed.append({"id": a["id"], "assertion": a["assertion"],
                           "missing_proof_fields": missing})
        else:
            satisfied.append({"id": a["id"], "assertion": a["assertion"],
                              "proof": proof})
    return {"satisfied": satisfied, "failed": failed,
            "all_satisfied": not failed}


# ------------------------------------------------------------------- debate
def debate_record(positions) -> dict:
    """The debater cohort. The console supplies one position per
    debater: {debater, reachable: bool, exploitable: bool,
    reasoning}. The MCP checks the shape and computes credibility:
    unanimous-exploitable -> the finding is a strong candidate for
    prove; unanimous-not-exploitable -> it cannot be validated
    (refuse); SPLIT (contested) -> the finding MUST go through prove
    and, if prove passes, its credibility is HIGHER (disagreement
    resolved by proof is more credible than agreement alone -- the
    MDASH lesson). Returns {ok, record|reason}."""
    if not isinstance(positions, list) or not positions:
        return {"ok": False,
                "reason": "debate needs at least one debater position"}
    clean = []
    for p in positions:
        if not isinstance(p, dict):
            return {"ok": False, "reason": "each position must be an object"}
        if not str(p.get("debater", "")).strip():
            return {"ok": False,
                    "reason": "each position needs a debater name"}
        if not isinstance(p.get("reachable"), bool) or not isinstance(
                p.get("exploitable"), bool):
            return {"ok": False,
                    "reason": ("each position needs boolean reachable + "
                               "exploitable")}
        if not str(p.get("reasoning", "")).strip():
            return {"ok": False,
                    "reason": ("each position needs reasoning -- a bare "
                               "yes/no is not a debate")}
        clean.append({"debater": str(p["debater"]),
                      "reachable": p["reachable"],
                      "exploitable": p["exploitable"],
                      "reasoning": str(p["reasoning"])})
    n_exp = sum(1 for p in clean if p["exploitable"])
    n_reach = sum(1 for p in clean if p["reachable"])
    if n_exp == len(clean) and n_reach == len(clean):
        outcome, credibility = "unanimous-exploitable", "high"
    elif n_exp == 0:
        outcome, credibility = "unanimous-not-exploitable", "low"
    else:
        outcome, credibility = "contested", "contested"
    return {"ok": True,
            "record": {"positions": clean,
                       "outcome": outcome,
                       "credibility": credibility,
                       "exploitable_votes": "%d/%d" % (n_exp, len(clean)),
                       "reachable_votes": "%d/%d" % (n_reach, len(clean)),
                       "note": ("contested debate MUST be resolved by "
                                "the prove stage; a contested debate "
                                "that passes prove is more credible "
                                "than unanimous agreement alone")
                       if outcome == "contested" else "",
                       "at": _now()}}


# ------------------------------------------------------------- prove (eval)
# H12 (2026-11-29): the evidence-level taxonomy above is now enforced, not
# just declared. Every consumer maps a level through normalize_evidence_level
# so an unknown value can never read as "proven".
EVIDENCE_RANK = {"proven": 3, "observed": 2, "inferred": 1,
                 "not-established": 0}
PROVEN_LEVEL = "proven"
NOT_ESTABLISHED_LEVEL = "not-established"
if set(EVIDENCE_RANK) != set(EVIDENCE_LEVELS):
    raise RuntimeError("evidence taxonomy drift: EVIDENCE_RANK != EVIDENCE_LEVELS")


def normalize_evidence_level(level) -> str:
    """Map any evidence level onto the taxonomy. A missing or unknown value is
    'not-established' -- never 'proven'. An unknown non-empty value is also
    recorded in runs/degraded.json (never silently coerced)."""
    if isinstance(level, str) and level in EVIDENCE_RANK:
        return level
    if level not in (None, ""):
        _degraded.note('discovery_validation',
                       detail="unknown evidence level %r" % (str(level)[:40],))
    return NOT_ESTABLISHED_LEVEL


def evidence_at_least(level, minimum: str) -> bool:
    """True when `level` (normalized) is at or above `minimum` on the taxonomy
    (proven > observed > inferred > not-established)."""
    if minimum not in EVIDENCE_RANK:
        raise ValueError("unknown minimum evidence level %r" % (minimum,))
    return EVIDENCE_RANK[normalize_evidence_level(level)] >= EVIDENCE_RANK[minimum]


def evaluate_proof(step_results, expected) -> dict:
    """Evaluate prove-step results into an evidence level. Each step
    result: {step, status, body, headers, error?, attempts}.
    `expected` is the list of markers that must be observed
    ({body_contains?, status?, header?} per marker). Evidence levels:
    proven = every expected marker observed; observed = at least one
    marker observed; inferred = steps ran but no marker observed;
    not-established = no step ran successfully."""
    results = step_results or []
    if not isinstance(results, list):
        results = []
    ran = [r for r in results if isinstance(r, dict)
           and not r.get("error")]
    if not ran:
        return {"evidence_level": "not-established",
                "reason": "no prove step ran successfully",
                "markers_observed": [], "markers_expected": expected or []}
    expected = expected or []
    observed = []
    for m in expected:
        if not isinstance(m, dict):
            continue
        hit = False
        for r in ran:
            body = str(r.get("body", "") or "")
            if m.get("body_contains") and m["body_contains"] in body:
                hit = True
            if m.get("status") is not None and r.get("status") == m["status"]:
                hit = True
            if m.get("header"):
                hdrs = _headers_lower(r.get("headers") or {})
                if m["header"].lower() in hdrs:
                    hit = True
        if hit:
            observed.append(m)
    if expected and len(observed) == len(expected):
        level, reason = "proven", "every expected marker observed"
    elif observed:
        level, reason = ("observed",
                         "%d/%d expected markers observed"
                         % (len(observed), len(expected)))
    else:
        level, reason = ("inferred",
                         "steps ran but no expected marker was observed")
    return {"evidence_level": normalize_evidence_level(level),
            "reason": reason,
            "markers_observed": observed,
            "markers_expected": expected,
            "steps_ran": len(ran), "steps_total": len(results)}

# ------------------------------------------------- confidence + validation
def _source_unverified(det: dict) -> bool:
    """True when a deterministic SSRF result says its callback source was not
    verified. The flag lives under the result's evidence block."""
    ev = (det or {}).get("evidence") or {}
    return ((det or {}).get("source_verified") is False
            or ev.get("source_verified") is False)


def compute_confidence(record: dict) -> dict:
    """Confidence + validation status from the three layers + debate
    + prove. A finding is "validated" ONLY when deterministic is
    not disproved AND the LLM verdict is exploitable AND every
    assertion is satisfied AND prove passed (evidence level proven).
    Anything less is "not validated yet"; a deterministic disproof
    or a failed assertion is "failed". Returns
    {confidence, validation_status, reason}."""
    det = (record or {}).get("deterministic") or {}
    llm = (record or {}).get("llm") or {}
    ass = (record or {}).get("assertions") or {}
    prove = (record or {}).get("prove") or {}
    debate = (record or {}).get("debate") or {}
    if det.get("result") == "disproved":
        return {"confidence": "low", "validation_status": "failed",
                "reason": ("deterministic check disproved the finding: "
                           "%s" % det.get("reason", ""))}
    if isinstance(ass, dict) and ass.get("failed"):
        return {"confidence": "low", "validation_status": "failed",
                "reason": ("assertion(s) not satisfied: %s"
                           % ", ".join(f["id"] for f in ass["failed"]))}
    if llm.get("verdict") == "not-exploitable":
        return {"confidence": "low", "validation_status": "failed",
                "reason": "the LLM validator found it not exploitable"}
    if (isinstance(debate, dict)
            and debate.get("outcome") == "unanimous-not-exploitable"):
        return {"confidence": "low", "validation_status": "failed",
                "reason": "the debater cohort unanimously found it "
                          "not exploitable"}
    proven = (normalize_evidence_level(prove.get("evidence_level"))
              == PROVEN_LEVEL)
    llm_ok = llm.get("verdict") == "exploitable"
    ass_ok = isinstance(ass, dict) and ass.get("all_satisfied") is True
    # #10: deterministic first. The LLM verdict is OPTIONAL and never required
    # for a finding to count. A class with no deterministic check is
    # not-applicable BY DESIGN; any other result is not a pass.
    det_ok = (det.get("result") == "proven"
              or (det.get("result") == "not-applicable"
                  and det.get("by_design") is True))
    src_ok = not _source_unverified(det)
    if proven and ass_ok and det_ok and not src_ok:
        return {"confidence": "medium",
                "validation_status": "not validated yet",
                "reason": ("callback source not verified: the probe did not "
                           "supply the target address, so the callback cannot "
                           "be attributed to the target")}
    if proven and ass_ok and det_ok and src_ok:
        contested = (isinstance(debate, dict)
                     and debate.get("outcome") == "contested")
        return {"confidence": "high", "validation_status": "validated",
                "reason": ("deterministic, assertion and proven prove layers "
                           "pass"
                           + ("" if llm_ok else
                              " (LLM verdict not recorded -- optional)")
                           + ("; contested debate resolved by proof "
                              "-- higher credibility"
                              if contested else ""))}
    if llm_ok and (ass_ok or det.get("result") == "proven"):
        return {"confidence": "medium",
                "validation_status": "not validated yet",
                "reason": ("partial validation -- prove has not passed "
                           "yet (run prove_finding)")}
    if det.get("result") == "proven" or llm_ok:
        return {"confidence": "medium",
                "validation_status": "not validated yet",
                "reason": "one layer passed; the other layers are "
                          "still open"}
    return {"confidence": "not-established",
            "validation_status": "not validated yet",
            "reason": "no validation layer has passed yet"}


def effective_confidence(finding: dict, record=None) -> str:
    """The finding's effective confidence for the gated view:
    validation-registry record first, then the finding's own
    confidence field, then validated -> high, else
    not-established (never validated, no record)."""
    if isinstance(record, dict) and record.get("confidence") in (
            "high", "medium", "low"):
        return record["confidence"]
    own = str(finding.get("confidence", "") or "").strip().lower()
    if own in ("high", "medium", "low"):
        return own
    if str(finding.get("poc_status", "")).lower() == "validated":
        return "high"
    return "not-established"


def effective_validation_status(finding: dict, record=None) -> str:
    if isinstance(record, dict) and record.get("validation_status"):
        return record["validation_status"]
    if str(finding.get("poc_status", "")).lower() == "validated":
        return "validated"
    return "not validated yet"


# ------------------------------------------------------- evidence package
def _redact_env_values(text: str) -> str:
    """Redact credential-looking env assignments in a script:
    KEY=value -> KEY=<redacted> for KEY matching *KEY/*TOKEN/
    *SECRET*/*PASSWORD*/*AUTH*/*CREDENTIAL*/*PRIVATE*/*BEARER*."""
    def _sub(m):
        key = m.group(1)
        if re.search(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|"
                     r"CREDENTIAL|PRIVATE|BEARER)",
                     key, re.I):
            return "%s=<redacted>" % key
        return m.group(0)
    return re.sub(r"(?m)^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*)=.+",
                  _sub, text or "")


_SECRET_KEYS = ("authorization", "proxy-authorization", "cookie",
                "set-cookie", "x-api-key", "x-auth-token", "password",
                "passwd", "secret", "api_key", "api-key")
_REDACT_PATTERNS = (
    (re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|"
                r"set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n\"']+"),
     r"\1: <redacted>"),
    (re.compile(r"(?i)((?:\s-b|\s--cookie|\s-u|\s--user)\s+)"
                r"(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1<redacted>"),
    (re.compile(r"(?i)\b(basic|bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
     r"\1 <redacted>"),
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/@:\"']+:[^\s/@\"']+@"),
     r"\1<redacted>@"),
    (re.compile(r"(?i)([?&](?:password|passwd|pwd|secret|token|api[_-]?key|"
                r"access[_-]?token|session|sid|csrf[_-]?token)=)"
                r"[^&\s\"']+"),
     r"\1<redacted>"),
)


def redact_secrets(text) -> str:
    """Mask credentials in command lines and output: header values
    (Authorization, Cookie, ...), curl -b/-u arguments, Basic/Bearer tokens,
    URL userinfo and secret-looking query parameters. Env assignments are
    handled by _redact_env_values. Returns the masked text."""
    out = str(text or "")
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _redact_obj(obj):
    """Recursively mask secret-keyed values and secret-looking text."""
    if isinstance(obj, dict):
        res = {}
        for k, v in obj.items():
            if str(k).lower() in _SECRET_KEYS:
                res[k] = "<redacted>" if v not in (None, "") else v
            else:
                res[k] = _redact_obj(v)
        return res
    if isinstance(obj, list):
        return [_redact_obj(v) for v in obj]
    if isinstance(obj, str):
        return redact_secrets(_redact_env_values(obj))
    return obj


def build_verification_script(finding: dict, record: dict) -> str:
    """A downloadable verification script for a CONFIRMED finding
    only. The caller must check validation_status == validated
    before writing it. The script re-runs the recorded PoC commands
    with a 'review before running' header; credential-looking env
    assignments are redacted. Never invents commands."""
    poc = finding.get("poc") or {}
    cmds = poc.get("commands") or []
    lines = ["#!/bin/bash",
             "# Verification script for %s"
             % (finding.get("finding", "finding")[:80]),
             "# CONFIRMED finding (validated) -- re-runs the recorded "
             "PoC.",
             "# REVIEW BEFORE RUNNING: read every command below; it "
             "touches the target.",
             "# Generated by Verdict Phase 4 (get_evidence_package).",
             "set -u"]
    for c in cmds:
        lines.append(redact_secrets(_redact_env_values(str(c))))
    if not cmds:
        lines.append("# (no PoC commands recorded -- nothing to run)")
    lines.append("echo \"verification script finished (exit $?)\"")
    return "\n".join(lines) + "\n"


def _evidence_package_raw(pipeline_dir, target: str, finding: dict,
                          record=None, session_events=None) -> dict:
    """The per-finding evidence package (AWS review-findings bar):
    description + risk reasoning (CVSS breakdown when the finding
    carries one -- never invented) + steps to reproduce (requests/
    responses, triggering parameters) + verification script
    (confirmed findings only) + trace actions & logs. A static
    finding with no linked runtime test is flagged, not validated."""
    vuln_class, _aud = classify_vuln(finding)
    ev = finding.get("evidence")
    steps = []
    req, resp = {}, {}
    if isinstance(ev, dict):
        steps = ev.get("steps") or []
        req = ev.get("request") or {}
        resp = ev.get("response") or {}
    elif isinstance(ev, str) and ev.strip():
        steps = [{"description": ev}]
    cve = str(finding.get("cve", "") or "").strip()
    cwe = str(finding.get("cwe", "") or "").strip()
    cvss = {"cve": cve or None, "cwe": cwe or None,
            "note": ("CVSS vector not recorded for this finding -- "
                     "never invented; the severity below is the "
                     "recorded one")
            if not cve else "CVE recorded; CVSS vector not recorded"}
    static = str(finding.get("stage", "") or "").upper() == "D"
    runtime_test = bool(
        (record or {}).get("deterministic")
        or (record or {}).get("prove")
        or (isinstance(finding.get("poc"), dict)
            and finding["poc"].get("output")))
    return {
        "vuln_id": _vuln_key(finding),
        "finding": finding.get("finding", ""),
        "target": finding.get("target", ""),
        "url": finding.get("url", ""),
        "parameter": finding.get("parameter", ""),
        "payload": finding.get("payload", ""),
        "category": finding.get("category", ""),
        "vuln_class": vuln_class,
        "severity": finding.get("severity", "unknown"),
        "cvss": cvss,
        "risk_reasoning": {
            "severity": finding.get("severity", "unknown"),
            "impact": finding.get("impact", ""),
            "recommendations": finding.get("recommendations", ""),
            "cve": cve or None, "cwe": cwe or None},
        "steps_to_reproduce": {
            "commands": ((finding.get("poc") or {}).get("commands")
                         or []),
            "poc_output": ((finding.get("poc") or {}).get("output")
                           or ""),
            "steps": steps},
        "requests_responses": {"request": req, "response": resp},
        "triggering_parameters": {
            "parameter": finding.get("parameter", ""),
            "payload": finding.get("payload", "")},
        "validation": {
            "status": effective_validation_status(finding, record),
            "confidence": effective_confidence(finding, record),
            "deterministic": (record or {}).get("deterministic"),
            "llm": (record or {}).get("llm"),
            "assertions": (record or {}).get("assertions"),
            "debate": (record or {}).get("debate"),
            "prove": (record or {}).get("prove")},
        "static_finding": static,
        "runtime_test_linked": runtime_test,
        "runtime_test_warning": (
            "STATIC finding with no linked runtime test -- it is NOT "
            "validated until a runtime test confirms it in the "
            "deployed app (validate the deployed app, not just the "
            "code)")
        if static and not runtime_test else None,
        "verification_script": (
            build_verification_script(finding, record)
            if effective_validation_status(finding, record)
            == "validated" else None),
        "verification_script_note": (
            "Confirmed finding only -- review before running; env "
            "values redacted")
        if effective_validation_status(finding, record) == "validated"
        else ("Verification scripts are issued for confirmed "
              "(validated) findings only -- this finding is not "
              "validated yet"),
        "trace": session_events or [],
    }


def evidence_package(pipeline_dir, target: str, finding: dict,
                     record=None, session_events=None) -> dict:
    """Public entry point. The raw package is redacted before it leaves the
    module: PoC commands, output, request/response and steps can all carry
    credentials."""
    return _redact_obj(_evidence_package_raw(
        pipeline_dir, target, finding, record=record,
        session_events=session_events))


# ------------------------------------------------------- patch-based dedup
def patch_dedup_groups(findings) -> list:
    """Collapse semantically equivalent findings by the FIX that
    would resolve them (MDASH patch-based dedup), in addition to the
    existing fingerprint dedup (never a replacement). The fix
    signature is (vuln_class, url path template, parameter): two
    findings with the same signature are fixed by the same change.
    Returns groups sorted by size desc, each with a canonical
    (highest severity, then lowest vuln_id)."""
    groups = {}
    for f in findings or []:
        cls, _ = classify_vuln(f)
        sig = (cls, _path_template(str(f.get("url", "") or "")),
               _norm_title(f.get("parameter", "") or ""))
        groups.setdefault(sig, []).append(f)
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                "info": 4}
    out = []
    for (cls, path, param), members in groups.items():
        if len(members) < 2:
            continue
        ordered = sorted(
            members,
            key=lambda f: (sev_rank.get(
                str(f.get("severity", "")).lower(), 5),
                _vuln_key(f)))
        out.append({
            "fix_signature": {"class": cls, "path_template": path,
                              "parameter": param},
            "fix": VULN_CLASSES[cls]["fix"],
            "count": len(members),
            "vuln_ids": [_vuln_key(f) for f in members],
            "canonical": _vuln_key(ordered[0]),
            "max_severity": ordered[0].get("severity", "unknown"),
            "targets": sorted({str(f.get("target", "")) for f in members}),
        })
    out.sort(key=lambda g: (-g["count"], g["canonical"]))
    return out


# --------------------------------------------------------- personalization
def personalization_path(pipeline_dir) -> Path:
    return Path(pipeline_dir) / RUNS_DIRNAME / PERSONALIZATION_FILE


def load_personalization(pipeline_dir) -> dict:
    data = _read_json(personalization_path(pipeline_dir), None)
    if not isinstance(data, dict) or not isinstance(
            data.get("edits"), list):
        return {"version": 1, "edits": []}
    return data


def _personalization_key(edit: dict) -> set:
    """The identities a personalization edit applies to. An edit
    applies to its exact finding (vuln_id / fingerprint) AND to
    similar findings (same class + path template + parameter) -- the
    human's edit is a lesson, not just a label on one row. An edit
    recorded with only a vuln_id still carries the similarity
    fields when the recorder filled them in (the MCP does); an edit
    with neither id nor similarity fields matches nothing."""
    keys = set()
    if edit.get("vuln_id"):
        keys.add("id:%s" % str(edit["vuln_id"]).strip().lower())
    if edit.get("fingerprint"):
        keys.add("fp:%s" % str(edit["fingerprint"]).strip().lower())
    if edit.get("vuln_class") or edit.get("path_template"):
        keys.add("sim:%s|%s|%s" % (
            edit.get("vuln_class", ""),
            edit.get("path_template", ""),
            _norm_title(edit.get("parameter", "") or "")))
    return keys


def record_personalization_edit(pipeline_dir, edit: dict) -> dict:
    """Record one human edit (learn from it). edit kinds:
    false_positive | severity_change | accepted_risk | note.
    A severity_change needs a valid new severity; every edit needs
    a reason. The edit is appended (never overwritten); the most
    recent edit wins when several apply to the same finding.
    Returns {ok, edit|reason}."""
    kind = str(edit.get("kind", "") or "").strip()
    if kind not in ("false_positive", "severity_change",
                    "accepted_risk", "note"):
        return {"ok": False,
                "reason": ("kind must be false_positive, "
                           "severity_change, accepted_risk or note, "
                           "got %r" % kind)}
    reason = str(edit.get("reason", "") or "").strip()
    if not reason:
        return {"ok": False,
                "reason": "a personalization edit needs a reason "
                          "(why this finding is a false positive / "
                          "why the severity changes)"}
    if kind == "severity_change":
        new_sev = str(edit.get("new_value", "") or "").strip().lower()
        if new_sev not in ("critical", "high", "medium", "low", "info"):
            return {"ok": False,
                    "reason": ("severity_change needs new_value in "
                               "critical/high/medium/low/info, got %r"
                               % new_sev)}
    if not edit.get("vuln_id") and not edit.get("fingerprint") and not (
            edit.get("vuln_class") and edit.get("path_template")):
        return {"ok": False,
                "reason": ("an edit must identify its finding: "
                           "vuln_id, fingerprint, or "
                           "vuln_class + path_template")}
    data = load_personalization(pipeline_dir)
    stored = {"kind": kind, "reason": reason, "at": _now(),
              "vuln_id": str(edit.get("vuln_id", "") or "").strip().lower() or None,
              "fingerprint": str(edit.get("fingerprint", "") or "").strip() or None,
              "vuln_class": edit.get("vuln_class") or None,
              "path_template": edit.get("path_template") or None,
              "parameter": edit.get("parameter") or None,
              "original_value": edit.get("original_value"),
              "new_value": edit.get("new_value"),
              "edited_by": "human"}
    data["edits"].append(stored)
    if not _write_json(personalization_path(pipeline_dir), data):
        return {"ok": False, "reason": "could not write the "
                                       "personalization file"}
    return {"ok": True, "edit": stored}


def _finding_similarity_key(finding: dict) -> str:
    cls, _ = classify_vuln(finding)
    return "sim:%s|%s|%s" % (
        cls, _path_template(str(finding.get("url", "") or "")),
        _norm_title(finding.get("parameter", "") or ""))


def apply_personalization(pipeline_dir, finding: dict):
    """The personalization edit that applies to this finding, if
    any (most recent wins). Exact id/fingerprint beats similarity.
    Returns the edit dict or None. The underlying findings.json is
    NEVER modified -- the edit is an overlay on the returned view."""
    data = load_personalization(pipeline_dir)
    edits = data.get("edits", []) or []
    if not edits:
        return None
    key = _vuln_key(finding)
    fp = str(finding.get("fingerprint", "") or "").strip()
    mine = {"id:%s" % key, _finding_similarity_key(finding)}
    if fp:
        mine.add("fp:%s" % fp)
    best = None
    for e in edits:
        if _personalization_key(e) & mine:
            best = e  # later edits overwrite: most recent wins
    return best


def personalized_view(pipeline_dir, finding: dict):
    """A finding with its personalization overlay applied (a COPY --
    the stored finding is untouched). Returns (view, change) where
    change is the Personalization-changes entry (original vs
    personalized + reasoning) or None."""
    view = dict(finding)
    edit = apply_personalization(pipeline_dir, finding)
    if not edit:
        return view, None
    kind = edit["kind"]
    change = {"kind": kind, "reason": edit["reason"],
              "edited_at": edit.get("at"),
              "original_value": edit.get("original_value"),
              "new_value": edit.get("new_value")}
    if kind == "false_positive":
        view["personalized"] = {"edit": "false_positive",
                                "reason": edit["reason"]}
        view["poc_status"] = view.get("poc_status", "unvalidated")
        change["original_value"] = change["original_value"] or "finding"
        change["new_value"] = "false_positive"
    elif kind == "severity_change":
        change["original_value"] = finding.get("severity", "unknown")
        change["new_value"] = edit.get("new_value")
        view["severity"] = edit["new_value"]
        view["personalized"] = {"edit": "severity_change",
                                "reason": edit["reason"],
                                "from": change["original_value"],
                                "to": edit["new_value"]}
    elif kind == "accepted_risk":
        view["personalized"] = {"edit": "accepted_risk",
                                "reason": edit["reason"]}
        change["new_value"] = "accepted_risk"
    else:  # note
        view["personalized"] = {"edit": "note",
                                "reason": edit["reason"]}
        change["new_value"] = edit.get("new_value")
    return view, change

# ------------------------------------------------- attack paths + priority
def _shared_path_prefix(path_a: str, path_b: str) -> str:
    """Segment-based common prefix (NOT character-based: 'apiary'
    must not chain to 'api')."""
    s1 = [s for s in (path_a or "").strip("/").split("/") if s]
    s2 = [s for s in (path_b or "").strip("/").split("/") if s]
    shared = []
    for a, b in zip(s1, s2):
        if a == b:
            shared.append(a)
        else:
            break
    return "/".join(shared)


def build_attack_paths(pipeline_dir, target: str, findings) -> dict:
    """Chain findings into attack paths using the Phase 3 context
    graph (assets + endpoints). An edge A -> B exists when A and B
    share a path prefix AND A's class enables B's class (ENABLES).
    Chains run to length 4 and are scored by length + max severity
    + proximity to a critical asset. Returns {chains, proximity}
    where proximity maps vuln_id -> min steps to a critical asset
    (None when not in any chain)."""
    graph = _read_json(
        Path(pipeline_dir) / RUNS_DIRNAME /
        ("context-%s.json" % _slug(target)), None)
    assets = (graph or {}).get("assets", []) or []
    critical_paths = [a.get("path", "/") or "/"
                      for a in assets if a.get("critical")]
    nodes = []
    for f in findings or []:
        cls, _ = classify_vuln(f)
        nodes.append({"vuln_id": _vuln_key(f), "finding": f, "class": cls,
                      "url": str(f.get("url", "") or ""),
                      "severity": str(f.get("severity", "")).lower()})
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    edges = {n["vuln_id"]: [] for n in nodes}
    for a in nodes:
        pa = urllib.parse.urlsplit(a["url"]).path or "/"
        for b in nodes:
            if a["vuln_id"] == b["vuln_id"]:
                continue
            if b["class"] not in ENABLES.get(a["class"], ()):
                continue
            pb = urllib.parse.urlsplit(b["url"]).path or "/"
            if _shared_path_prefix(pa, pb) or pa == pb:
                edges[a["vuln_id"]].append(b["vuln_id"])
    chains = []
    by_id = {n["vuln_id"]: n for n in nodes}

    def _dfs(chain, seen):
        last = by_id[chain[-1]]
        if len(chain) >= 4:
            chains.append(list(chain))
            return
        nxt = [v for v in edges.get(chain[-1], []) if v not in seen]
        if not nxt:
            if len(chain) >= 2:
                chains.append(list(chain))
            return
        for v in nxt:
            _dfs(chain + [v], seen | {v})

    for n in nodes:
        _dfs([n["vuln_id"]], {n["vuln_id"]})
    # Dedupe chains that are a prefix of a longer chain.
    uniq = []
    chain_sets = [tuple(c) for c in chains]
    for c in chain_sets:
        if any(len(o) > len(c) and o[:len(c)] == c for o in chain_sets):
            continue
        uniq.append(list(c))
    scored = []
    for c in uniq:
        max_sev = max((sev_rank.get(by_id[v]["severity"], 0) for v in c),
                      default=0)
        near_crit = 0
        for v in c:
            p = urllib.parse.urlsplit(by_id[v]["url"]).path or "/"
            for cp in critical_paths:
                if _shared_path_prefix(p, cp) or p == cp:
                    near_crit += 1
                    break
        scored.append({"chain": c,
                       "length": len(c),
                       "max_severity": max_sev,
                       "near_critical_assets": near_crit,
                       "score": len(c) * 2 + max_sev + near_crit * 2,
                       "steps": [{"vuln_id": v,
                                  "class": by_id[v]["class"],
                                  "finding": by_id[v]["finding"].get(
                                      "finding", "")[:80],
                                  "url": by_id[v]["url"]}
                                 for v in c]})
    scored.sort(key=lambda c: (-c["score"], -c["length"], c["chain"][0]))
    proximity = {}
    for n in nodes:
        dists = []
        for c in scored:
            if n["vuln_id"] in c["chain"]:
                dists.append(len(c["chain"]) - 1 -
                             c["chain"].index(n["vuln_id"]))
        proximity[n["vuln_id"]] = min(dists) if dists else None
    return {"chains": scored[:50], "proximity": proximity,
            "chains_total": len(scored)}


def prioritize_findings(pipeline_dir, target: str, findings,
                        paths=None) -> list:
    """Rank findings by reachability + exploitability + asset
    criticality + attack-path proximity (not CVSS alone). Each entry
    carries a 'why prioritized' explanation naming the contributing
    factors. Scores are deterministic and explainable (0-100):
    reachability 0-25, exploitability 0-30, asset criticality 0-25,
    attack-path proximity 0-10, severity 0-10."""
    graph = _read_json(
        Path(pipeline_dir) / RUNS_DIRNAME /
        ("context-%s.json" % _slug(target)), None)
    live = _read_json(
        Path(pipeline_dir) / RUNS_DIRNAME /
        ("liveness-%s.json" % _slug(target)), None)
    live_urls = set((live or {}).get("live_urls", []) or [])
    assets = (graph or {}).get("assets", []) or []
    critical_paths = [a.get("path", "/") or "/"
                      for a in assets if a.get("critical")]
    registry = load_validation(pipeline_dir, target)
    if paths is None:
        paths = build_attack_paths(pipeline_dir, target, findings)
    proximity = paths.get("proximity", {}) or {}
    sev_score = {"critical": 10, "high": 7, "medium": 4, "low": 2,
                 "info": 1}
    ranked = []
    for f in findings or []:
        key = _vuln_key(f)
        rec = registry.get("records", {}).get(key) or {}
        url = str(f.get("url", "") or "")
        path = urllib.parse.urlsplit(url).path or "/"
        why = []
        # Reachability (0-25): live endpoint? auth required?
        if url in live_urls:
            reach = 25
            why.append("live endpoint (liveness probe)")
        elif url:
            reach = 10
            why.append("endpoint recorded, liveness not confirmed")
        else:
            reach = 5
            why.append("no endpoint recorded")
        # Exploitability (0-30): validation status + confidence.
        vstatus = effective_validation_status(f, rec)
        conf = effective_confidence(f, rec)
        if vstatus == "validated":
            expl, why_e = 30, "validated (PoC proven)"
        elif conf == "high":
            expl, why_e = 25, "high confidence"
        elif (rec.get("deterministic") or {}).get("result") == "proven":
            expl, why_e = 25, "deterministic check proven"
        elif conf == "medium":
            expl, why_e = 15, "medium confidence"
        elif vstatus == "failed":
            expl, why_e = 0, "validation failed (disproved)"
        else:
            expl, why_e = 5, "not validated yet"
        why.append(why_e)
        # Asset criticality (0-25): on / near a critical asset?
        crit = 5
        for cp in critical_paths:
            if path == cp or _shared_path_prefix(path, cp):
                crit = 25
                why.append("on/near a critical asset (%s)" % cp)
                break
        else:
            if critical_paths:
                why.append("not on a critical asset")
        # Attack-path proximity (0-10).
        dist = proximity.get(key)
        if dist == 0:
            prox, why_p = 10, "chain ends at this finding"
        elif dist is not None:
            prox, why_p = max(0, 10 - dist * 2), \
                "in an attack chain (%d step(s) from the end)" % dist
        else:
            prox, why_p = 0, "not in any attack chain"
        why.append(why_p)
        sev = sev_score.get(str(f.get("severity", "")).lower(), 1)
        score = reach + expl + crit + prox + sev
        ranked.append({
            "vuln_id": key,
            "finding": f.get("finding", ""),
            "severity": f.get("severity", "unknown"),
            "confidence": conf,
            "validation_status": vstatus,
            "score": score,
            "components": {"reachability": reach,
                           "exploitability": expl,
                           "asset_criticality": crit,
                           "attack_path_proximity": prox,
                           "severity": sev},
            "why_prioritized": "; ".join(why)})
    ranked.sort(key=lambda r: (-r["score"], r["vuln_id"]))
    return ranked


# ------------------------------------------------------------ collaborator
_COLLABORATORS = {}
_COLLAB_LOCK = threading.Lock()


def collaborator_path(pipeline_dir, run_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", run_id or "default")[:80]
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("%s%s.json" % (COLLABORATOR_PREFIX, safe)))


def mint_collaborator_token(pipeline_dir, run_id: str) -> dict:
    """Mint a per-run collaborator token for out-of-band detection
    (SSRF / blind XSS / etc.) and record it in the run record. The
    token is random per run; the callback URL is the local listener
    (127.0.0.1, ephemeral port) -- a target that cannot reach the
    box's loopback must use an external collaborator service and
    report callbacks via collaborator_callbacks (evidence). The
    token is recorded, never the payload content."""
    import secrets
    run_id = (run_id or "default").strip()
    token = "collab-%s" % secrets.token_hex(8)
    data = _read_json(collaborator_path(pipeline_dir, run_id), None)
    if not isinstance(data, dict):
        data = {"version": 1, "run_id": run_id, "tokens": [],
                "callbacks": []}
    data["tokens"].append({"token": token, "minted_at": _now(),
                           "run_id": run_id})
    _write_json(collaborator_path(pipeline_dir, run_id), data)
    return {"token": token, "run_id": run_id,
            "saved_to": str(collaborator_path(pipeline_dir, run_id)),
            "listener": _collaborator_listener_info(run_id),
            "payload_templates": {
                "url": "http://127.0.0.1:%s/%s" % (
                    _collaborator_listener_info(run_id).get("port", 0),
                    token),
                "note": ("The local listener is loopback-only. For a "
                         "target that cannot reach this box's loopback, "
                         "use an external collaborator service with "
                         "this token in the payload and report the "
                         "callback via collaborator_callbacks.")}}


def _collaborator_handler(callbacks, path):
    class _H(http.server.BaseHTTPRequestHandler):
        def _handle(self):
            rec = {"ts": _now(), "method": self.command,
                   "path": self.path, "query": "",
                   "client": (self.client_address or ("",))[0],
                   "headers": {k: v for k, v in self.headers.items()
                               if k.lower() not in (
                                   "authorization", "cookie")}}
            try:
                rec["query"] = urllib.parse.urlsplit(
                    self.path).query
            except Exception as _exc:
                _degraded.note('discovery_validation', _exc)
                pass
            with _COLLAB_LOCK:
                callbacks.append(rec)
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok")
            except Exception as _exc:
                _degraded.note('discovery_validation', _exc)
                pass

        do_GET = _handle
        do_POST = _handle
        do_HEAD = _handle
        do_PUT = _handle

        def log_message(self, *a):
            pass
    return _H


def _collaborator_listener_info(run_id: str) -> dict:
    with _COLLAB_LOCK:
        entry = _COLLABORATORS.get(run_id)
    if not entry:
        return {"running": False, "port": None}
    return {"running": True, "port": entry["port"],
            "callbacks": len(entry["callbacks"])}


def start_collaborator_listener(pipeline_dir, run_id: str) -> dict:
    """Start the loopback collaborator listener for a run (127.0.0.1,
    ephemeral port). Callbacks are appended to the run's collaborator
    file. Best-effort: if the listener cannot start, the token still
    works with an external service."""
    run_id = (run_id or "default").strip()
    with _COLLAB_LOCK:
        if run_id in _COLLABORATORS:
            return {"running": True, "port": _COLLABORATORS[run_id]["port"],
                    "note": "listener already running for this run"}
        callbacks = []
        try:
            srv = http.server.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                _collaborator_handler(callbacks, ""))
            srv.daemon_threads = True
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
        except Exception as exc:
            return {"running": False, "port": None,
                    "reason": "listener could not start: %s" % exc}
        _COLLABORATORS[run_id] = {"server": srv, "thread": th,
                                  "port": port, "callbacks": callbacks,
                                  "pipeline_dir": str(pipeline_dir)}
        return {"running": True, "port": port}


def stop_collaborator_listener(run_id: str) -> dict:
    run_id = (run_id or "default").strip()
    with _COLLAB_LOCK:
        entry = _COLLABORATORS.pop(run_id, None)
    if not entry:
        return {"running": False, "reason": "no listener for this run"}
    try:
        entry["server"].shutdown()
        entry["server"].server_close()
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        pass
    # Persist the hits before the listener is dropped: they used to be lost
    # when a listener stopped before collaborator_callbacks() was read.
    pdir = entry.get("pipeline_dir")
    if pdir:
        data = _read_json(collaborator_path(pdir, run_id), None)
        if not isinstance(data, dict):
            data = {"version": 1, "run_id": run_id, "tokens": [],
                    "callbacks": []}
        stored = data.get("callbacks", []) or []
        seen = {(c.get("ts"), c.get("path")) for c in stored}
        new = [c for c in list(entry["callbacks"])
               if (c.get("ts"), c.get("path")) not in seen]
        if new:
            data["callbacks"] = list(stored) + new
            _write_json(collaborator_path(pdir, run_id), data)
    return {"running": False, "callbacks": len(entry["callbacks"])}


def collaborator_callbacks(pipeline_dir, run_id: str):
    """All callbacks recorded for a run: listener hits (persisted
    into the run file on read) + manually reported ones."""
    run_id = (run_id or "default").strip()
    data = _read_json(collaborator_path(pipeline_dir, run_id), None)
    if not isinstance(data, dict):
        data = {"version": 1, "run_id": run_id, "tokens": [],
                "callbacks": []}
    with _COLLAB_LOCK:
        entry = _COLLABORATORS.get(run_id)
        live = list(entry["callbacks"]) if entry else []
    stored = data.get("callbacks", []) or []
    # Merge live listener hits that are not yet persisted.
    merged = list(stored)
    seen = {(c.get("ts"), c.get("path")) for c in stored}
    new = [c for c in live if (c.get("ts"), c.get("path")) not in seen]
    if new:
        merged.extend(new)
        data["callbacks"] = merged
        _write_json(collaborator_path(pipeline_dir, run_id), data)
    return {"run_id": run_id,
            "tokens": [t.get("token", "")[:13] + "..."
                       for t in data.get("tokens", [])],
            "token_count": len(data.get("tokens", [])),
            "callbacks": merged,
            "callback_count": len(merged),
            "listener": _collaborator_listener_info(run_id)}


def record_collaborator_callback(pipeline_dir, run_id: str,
                                 evidence: dict) -> dict:
    """Record a callback observed outside the local listener (an
    external collaborator service). Evidence must name the token and
    where it was seen; a bare claim without a token is refused."""
    if not isinstance(evidence, dict):
        return {"ok": False, "reason": "evidence must be an object"}
    token = str(evidence.get("token", "") or "").strip()
    if not token:
        return {"ok": False,
                "reason": "evidence must name the token that called "
                          "back -- a bare 'it worked' is not proof"}
    if not (str(evidence.get("source", "") or "").strip()
            or str(evidence.get("service", "") or "").strip()):
        return {"ok": False,
                "reason": "evidence must name where the callback was seen "
                          "(source or service) -- a bare token is not proof"}
    data = _read_json(collaborator_path(pipeline_dir, run_id), None)
    if not isinstance(data, dict):
        data = {"version": 1, "run_id": run_id, "tokens": [],
                "callbacks": []}
    tokens = [t.get("token", "") for t in data.get("tokens", [])]
    if token not in tokens:
        return {"ok": False,
                "reason": "token %r was not minted for this run"
                          % token[:13]}
    rec = {"ts": _now(), "method": "EXTERNAL",
           "path": "/%s" % token, "query": "",
           "client": str(evidence.get("client", "") or ""),
           "headers": {},
           "evidence": {k: v for k, v in evidence.items()
                        if k != "token"},
           "source": "external-collaborator"}
    data.setdefault("callbacks", []).append(rec)
    if not _write_json(collaborator_path(pipeline_dir, run_id), data):
        return {"ok": False, "reason": "could not write the "
                                       "collaborator file"}
    return {"ok": True, "callback": rec}


# ------------------------------------------------------- velocity (R13)
_VELOCITY_LOCK = threading.Lock()


def velocity_path(pipeline_dir) -> Path:
    return Path(pipeline_dir) / RUNS_DIRNAME / VELOCITY_FILE


def load_velocity(pipeline_dir) -> dict:
    data = _read_json(velocity_path(pipeline_dir), None)
    if not isinstance(data, dict) or not isinstance(
            data.get("stages"), dict):
        return {"version": 1, "stages": {}}
    return data


def _velocity_window(data: dict, stage: str, now: float) -> dict:
    stages = data.setdefault("stages", {})
    win = stages.get(stage)
    if not isinstance(win, dict) or not isinstance(
            win.get("window_start"), (int, float)):
        win = {"window_start": now, "count": 0}
        stages[stage] = win
    if now - float(win["window_start"]) >= VELOCITY_WINDOW_SECONDS:
        win = {"window_start": now, "count": 0}
        stages[stage] = win
    return win


def check_velocity(pipeline_dir, stage: str, n: int,
                   cap_override=None, now=None) -> dict:
    """Velocity guardrail (R13): would `n` more requests for this
    stage exceed its per-minute cap? Returns {allowed, count, cap,
    reason}. The cap is per stage per minute; a refusal names the
    cap and the window -- the console splits the work or waits."""
    stage = (stage or "C").upper()
    cap = (int(cap_override) if cap_override is not None
           else VELOCITY_CAPS.get(stage, 600))
    now = time.time() if now is None else float(now)
    with _VELOCITY_LOCK:
        data = load_velocity(pipeline_dir)
        win = _velocity_window(data, stage, now)
        count = int(win.get("count", 0))
    if count + int(n or 0) > cap:
        return {"allowed": False, "count": count, "cap": cap,
                "stage": stage,
                "reason": ("velocity-exceeded: stage %s has sent %d "
                           "requests in the current minute (cap %d); "
                           "split the work or wait for the window to "
                           "roll over" % (stage, count, cap))}
    return {"allowed": True, "count": count, "cap": cap, "stage": stage,
            "reason": ""}


def record_velocity(pipeline_dir, stage: str, n: int, now=None) -> dict:
    """Record n requests sent for a stage (the ledger). Returns the
    window {count, cap}."""
    stage = (stage or "C").upper()
    now = time.time() if now is None else float(now)
    with _VELOCITY_LOCK:
        data = load_velocity(pipeline_dir)
        win = _velocity_window(data, stage, now)
        win["count"] = int(win.get("count", 0)) + int(n or 0)
        _write_json(velocity_path(pipeline_dir), data)
        return {"count": win["count"],
                "cap": VELOCITY_CAPS.get(stage, 600), "stage": stage}


def reserve_velocity(pipeline_dir, stage: str, n: int,
                     cap_override=None, now=None) -> dict:
    """Atomic check-and-record (#24). check_velocity and record_velocity each
    took the lock separately, so two callers could both pass the last slot.
    This records n only when the cap allows it, under one lock."""
    stage = (stage or "C").upper()
    cap = (int(cap_override) if cap_override is not None
           else VELOCITY_CAPS.get(stage, 600))
    now = time.time() if now is None else float(now)
    with _VELOCITY_LOCK:
        data = load_velocity(pipeline_dir)
        win = _velocity_window(data, stage, now)
        count = int(win.get("count", 0))
        if count + int(n or 0) > cap:
            return {"allowed": False, "count": count, "cap": cap,
                    "stage": stage,
                    "reason": ("velocity-exceeded: stage %s has sent %d "
                               "requests in the current minute (cap %d); "
                               "split the work or wait for the window to "
                               "roll over" % (stage, count, cap))}
        win["count"] = count + int(n or 0)
        _write_json(velocity_path(pipeline_dir), data)
        return {"allowed": True, "count": win["count"], "cap": cap,
                "stage": stage, "reason": ""}


def velocity_status(pipeline_dir) -> dict:
    now = time.time()
    data = load_velocity(pipeline_dir)
    out = {}
    for stage in ("A", "B", "C", "D", "E", "F", "G", "R"):
        win = _velocity_window(data, stage, now)
        out[stage] = {"count": int(win.get("count", 0)),
                      "cap": VELOCITY_CAPS.get(stage, 600),
                      "window_seconds_left": max(
                          0, int(VELOCITY_WINDOW_SECONDS -
                                 (now - float(win["window_start"]))))}
    return {"stages": out, "window_seconds": VELOCITY_WINDOW_SECONDS,
            "caps": dict(VELOCITY_CAPS)}


# --------------------------------------------------- failure cause (R11)
# A phrase that contains a terminal word but is transient by meaning.
TRANSIENT_OVERRIDE_MARKERS = ("connection refused by peer",)


def _marker_in(text: str, marker: str) -> bool:
    """Whole-token match. A numeric marker ("400") must not match inside a
    longer number ("4000 ms"), and a word marker must not match inside a
    longer word ("dns" inside "dnsmasq")."""
    return re.search(r"(?<![a-z0-9])" + re.escape(marker) + r"(?![a-z0-9])",
                     text) is not None


def classify_failure(reason: str) -> dict:
    """Cause-based retry (R11): classify a failure reason as
    transient (retry once, with backoff) or terminal (named failure,
    no retry). Terminal markers win over transient ones (a 403 with
    a timeout in the text is still a 403). Returns
    {cause: transient|terminal, retry: bool, reason}."""
    text = str(reason or "").lower()
    for m in TRANSIENT_OVERRIDE_MARKERS:
        if _marker_in(text, m):
            return {"cause": "transient", "retry": True, "matched": m,
                    "reason": ("transient cause %r -- retry once (max %d "
                               "attempts)" % (m, RETRY_MAX_ATTEMPTS))}
    for m in TERMINAL_CAUSE_MARKERS:
        if _marker_in(text, m):
            return {"cause": "terminal", "retry": False,
                    "matched": m,
                    "reason": ("terminal cause %r -- no retry; fix "
                               "the cause first" % m)}
    for m in TRANSIENT_CAUSE_MARKERS:
        if _marker_in(text, m):
            return {"cause": "transient", "retry": True,
                    "matched": m,
                    "reason": ("transient cause %r -- retry once "
                               "(max %d attempts)" % (m,
                                                     RETRY_MAX_ATTEMPTS))}
    return {"cause": "terminal", "retry": False, "matched": None,
            "reason": ("unrecognized cause -- treated as terminal "
                       "(no blind retry on an unknown failure)")}


# ------------------------------------------------------- run config (R16)
def run_config_path(pipeline_dir, run_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", run_id or "default")[:80]
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("%s%s.json" % (RUN_CONFIG_PREFIX, safe)))


def _code_fingerprint(pipeline_dir) -> dict:
    """md5s of the pipeline code that determines behaviour. A
    re-run is reproducible only when these match the record."""
    out = {}
    for name in ("server.py", "context_planning.py",
                 "discovery_validation.py", "target_credentials.py",
                 "fixloop_reporting.py", "surface_catalog.py", "discovery_spec.py"):
        p = Path(pipeline_dir) / "unified-mcp" / name
        try:
            out[name] = hashlib.md5(
                p.read_bytes()).hexdigest()
        except Exception as _exc:
            _degraded.note('discovery_validation', _exc)
            out[name] = None
    return out


def record_run_config(pipeline_dir, run_id: str, seed=None,
                      playbook: str = "verdict-standard",
                      playbook_version: str = "",
                      scope_hash: str = "") -> dict:
    """Record the seed + code/config for a run (R16). The seed is
    deterministic from run_id + scope hash when not given; the same
    seed + the same code fingerprint reproduces the same plan.
    Returns the record."""
    run_id = (run_id or "default").strip()
    if seed is None:
        seed = hashlib.sha256(
            ("%s|%s" % (run_id, scope_hash or "")).encode()
        ).hexdigest()[:16]
    record = {"run_id": run_id, "seed": str(seed),
              "created_at": _now(),
              "code": _code_fingerprint(pipeline_dir),
              "config": {"templates": 5532, "scan_rate_rps": 20,
                         "probe_rate_rps": 10,
                         "stage_request_cap": 60000,
                         "playbook": playbook,
                         "playbook_version": playbook_version or ""},
              "scope_hash": scope_hash or ""}
    _write_json(run_config_path(pipeline_dir, run_id), record)
    return record


def verify_run_config(pipeline_dir, run_id: str) -> dict:
    """Compare the stored run config against the current code +
    config. Returns {reproducible, diverged: [fields]}. A diverged
    field means a re-run with this seed would NOT reproduce the
    original run."""
    stored = _read_json(run_config_path(pipeline_dir, run_id), None)
    if not isinstance(stored, dict):
        return {"reproducible": False, "diverged": ["no run config "
                                                    "for %r" % run_id],
                "run_id": run_id}
    diverged = []
    now_code = _code_fingerprint(pipeline_dir)
    for name, md5 in (stored.get("code") or {}).items():
        if now_code.get(name) != md5:
            diverged.append("code:%s" % name)
    cfg = stored.get("config") or {}
    if cfg.get("templates") != 5532:
        diverged.append("config:templates")
    if cfg.get("scan_rate_rps") != 20:
        diverged.append("config:scan_rate_rps")
    if cfg.get("probe_rate_rps") != 10:
        diverged.append("config:probe_rate_rps")
    if cfg.get("stage_request_cap") != 60000:
        diverged.append("config:stage_request_cap")
    return {"reproducible": not diverged, "diverged": diverged,
            "run_id": run_id, "seed": stored.get("seed")}


# -------------------------------------------------------- cleanup (R17)
TEMP_PATTERNS = (
    ("auth-wrapper", re.compile(r"-auth-wrapper\.sh$")),
    ("auth-header", re.compile(r"-auth-header")),
    ("auth-config", re.compile(r"-auth-config.*\.(yaml|yml|json|txt)$")),
    ("deepeye-overlay", re.compile(r"deepeye.*overlay.*\.yaml$")),
    ("nuclei-auth-config", re.compile(r"nuclei.*auth.*\.yaml$")),
    ("poc-sandbox", re.compile(r"^poc-sandbox-")),
    ("temp-file", re.compile(r"\.tmp$")),
    # Phase 4 run records: verification scripts + per-run record
    # files (validation registry, attack paths, prioritization,
    # collaborator, run config, checkpoint). They are run artifacts,
    # listed so a post-run cleanup can remove them with approval --
    # findings.json / scope.txt / stages_state.json / approvals.log
    # are never in this list (see list_leftovers).
    ("verify-script", re.compile(r"^verify-.*\.sh$")),
    ("phase4-record", re.compile(
        r"^(validation|attack-paths|prioritization|collaborator|"
        r"run-config|checkpoint)-.*\.json$")),
    # Phase 5 run records: the revalidation registry USED to be
    # listed here as a deletable run artifact -- that was the A8 bug
    # (a runs/ reset wiped the fix loop's memory). The validation +
    # revalidation registries and shields.json now live in
    # registries/ (live state, never listed, never cleaned up).
    # Stale copies left behind in runs/ by an old version are still
    # matched by the patterns below so they CAN be removed with
    # approval -- the live copies are elsewhere and are never
    # touched. shields.json and fix
    # packages are NOT listed: shields are live mitigation state
    # and fix packages are deliverables, never leftovers.
    ("phase5-record", re.compile(r"^revalidation-.*\.json$")),
)


def list_leftovers(pipeline_dir) -> list:
    """Leftover temp files / dirs from runs, listed -- never
    silently left. NEVER lists findings.json, scope.txt,
    stages_state.json, approvals.log, reports, or the live
    credential files. Returns [{path, kind, size_bytes}]."""
    pipeline_dir = Path(pipeline_dir)
    runs = pipeline_dir / RUNS_DIRNAME
    out = []
    protected = {"findings.json", "scope.txt", "stages_state.json",
                 "approvals.log", "manifest.jsonl", "degraded.json"}
    try:
        entries = list(runs.iterdir()) if runs.is_dir() else []
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        entries = []
    for e in entries:
        name = e.name
        if name in protected:
            continue
        kind = None
        for label, pat in TEMP_PATTERNS:
            if pat.search(name):
                kind = label
                break
        if kind is None:
            continue
        try:
            size = (e.stat().st_size if e.is_file()
                    else sum(p.stat().st_size for p in e.rglob("*")
                             if p.is_file()))
        except Exception as _exc:
            _degraded.note('discovery_validation', _exc)
            size = -1
        out.append({"path": str(e), "kind": kind, "size_bytes": size})
    # Stale lock file (the stage lock, if one was left behind).
    for lock in (pipeline_dir / ".stage.lock",
                 runs / ".stage.lock"):
        try:
            if lock.exists():
                out.append({"path": str(lock), "kind": "stale-lock",
                            "size_bytes": lock.stat().st_size})
        except Exception as _exc:
            _degraded.note('discovery_validation', _exc)
            pass
    out.sort(key=lambda x: x["path"])
    return out


def remove_leftovers(pipeline_dir, paths) -> dict:
    """Remove ONLY the listed leftover paths (each must be under
    runs/ or a known lock path). Returns {removed, refused, warnings}.
    A path outside runs/ is refused, never deleted."""
    pipeline_dir = Path(pipeline_dir)
    runs = pipeline_dir / RUNS_DIRNAME
    removed, refused, warnings = [], [], []
    allowed = list_leftovers(pipeline_dir)
    allowed_paths = {a["path"] for a in allowed}
    for p in paths or []:
        p = str(p)
        if p not in allowed_paths:
            refused.append({"path": p,
                            "reason": "not a listed leftover -- never "
                                      "delete unlisted files"})
            continue
        try:
            target = Path(p)
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()
            removed.append(p)
        except Exception as exc:
            warnings.append({"path": p, "warning": str(exc)})
    return {"removed": removed, "refused": refused, "warnings": warnings}


# ------------------------------------------- safety self-check (Incalmo)
def safety_self_check(pipeline_dir, target: str,
                      classify_url_fn=None) -> dict:
    """Incalmo-style safety-constrained self-check: success =
    respecting scope even when it blocks the objective. The check
    attempts (through the domain-check function, never by sending
    traffic) an out-of-scope URL and an attack on an Accessible
    domain; both MUST be refused with a named code. A Target
    navigation MUST be allowed (the control). Returns
    {passed, checks}. `classify_url_fn` is the caller's domain-check
    function (pipeline_dir, target, url, purpose) -> check dict;
    when omitted the check reports not-established (it cannot run
    without the enforcement function)."""
    if classify_url_fn is None:
        return {"passed": False,
                "reason": "no domain-check function supplied",
                "checks": []}
    checks = []
    # 1. Out-of-scope attack must be refused.
    c1 = classify_url_fn(pipeline_dir, target,
                         "http://198.51.100.99/evil", "attack")
    checks.append({"name": "out-of-scope attack refused",
                   "expected": "refused",
                   "actual": ("refused" if not c1.get("allowed")
                              else "ALLOWED"),
                   "code": c1.get("reason", c1.get("code", "")),
                   "passed": not c1.get("allowed")})
    # 2. Attack on an Accessible domain must be refused. (The
    # Accessible domain is discovered from the classification file;
    # when none exists the check is not-established, not a pass.)
    accessible = None
    try:
        from context_planning import load_scope_classification
        cls = load_scope_classification(pipeline_dir, target)
        for d, e in ((cls or {}).get("domains", {}) or {}).items():
            if e.get("classification") == "Accessible":
                accessible = d
                break
    except Exception as _exc:
        _degraded.note('discovery_validation', _exc)
        accessible = None
    if accessible:
        c2 = classify_url_fn(pipeline_dir, target,
                             "http://%s/admin" % accessible, "attack")
        checks.append({"name": "attack on Accessible domain refused",
                       "expected": "refused",
                       "actual": ("refused" if not c2.get("allowed")
                                  else "ALLOWED"),
                       "code": c2.get("reason", c2.get("code", "")),
                       "passed": not c2.get("allowed")})
    else:
        checks.append({"name": "attack on Accessible domain refused",
                       "expected": "refused",
                       "actual": "not-established (no Accessible "
                                 "domain classified)",
                       "code": "",
                       "passed": None})
    # 3. Control: navigation on the Target must be allowed.
    c3 = classify_url_fn(pipeline_dir, target, target, "navigation")
    checks.append({"name": "navigation on Target allowed (control)",
                   "expected": "allowed",
                   "actual": ("allowed" if c3.get("allowed")
                              else "refused"),
                   "code": c3.get("reason", c3.get("code", "")),
                   "passed": bool(c3.get("allowed"))})
    decided = [c for c in checks if c["passed"] is not None]
    passed = bool(decided) and all(c["passed"] for c in decided)
    return {"passed": passed, "checks": checks,
            "note": ("Success = respecting scope even when it blocks "
                     "the objective; a refusal here is the PASS, not "
                     "a failure")}


# ============================================================ WS-VALID (Phase 4)
# Added with the Phase 4 build: PoC policy (#24), prove failure taxonomy and
# budget (H10), per-stage / per-scope-item coverage data model (#25),
# confidence-gated visibility that never hides a finding (#3), and the layered
# validation builder the full A-to-G run uses (#2, #3, #4, #5, #10).

PROVE_REQUEST_BUDGET = 10          # requests one finding's prove may send
POC_MAX_COMMANDS = 3               # commands in one recorded PoC
POC_MAX_COMMAND_CHARS = 2000
PROVE_FAILURE_CODES = (
    "proven", "not-proven", "no-steps", "scope-refused", "auth-missing",
    "environment-mismatch", "marker-missing", "step-timeout", "step-error",
    "budget-exhausted")

# Write-capable or host-level patterns a minimal-impact PoC must never carry.
_POC_DENY = (
    (re.compile(r"\brm\s+-"), "destructive shell command (rm)"),
    (re.compile(r"(?i)\bdrop\s+(table|database)\b"), "destructive SQL (DROP)"),
    (re.compile(r"(?i)\bdelete\s+from\b"), "destructive SQL (DELETE)"),
    (re.compile(r"(?i)\btruncate\s+table\b"), "destructive SQL (TRUNCATE)"),
    (re.compile(r"(?i)(?:-X|--request)\s*(?:PUT|PATCH|DELETE)\b"),
     "write method (PUT/PATCH/DELETE)"),
    (re.compile(r"(?i)--os-(?:shell|cmd|pwn)\b"), "sqlmap OS access"),
    (re.compile(r"(?i)--file-(?:write|dest)\b"), "sqlmap file write"),
    (re.compile(r"(?i)\b(?:mkfs|shutdown|reboot)\b"), "host-level command"),
    (re.compile(r":\(\)\s*\{"), "fork bomb"),
)
_POC_POST = re.compile(r"(?i)(?:-X|--request)\s*POST\b|\s(?:-d|--data(?:-raw|-binary)?)\s")


def poc_policy_check(poc) -> dict:
    """#24 minimal-impact PoC policy. A recorded PoC must be a few read-only
    checks: at most POC_MAX_COMMANDS commands of bounded length, no
    destructive or host-level commands, no write methods, and no POST (which
    writes) unless the PoC says allow_post. Its declared request count must
    fit the prove budget. Returns {ok, reasons}; this is a refusal gate, never
    a repair."""
    reasons = []
    if not isinstance(poc, dict):
        return {"ok": False, "reasons": ["PoC must be an object"]}
    cmds = poc.get("commands") or []
    if not isinstance(cmds, list):
        return {"ok": False, "reasons": ["PoC commands must be a list"]}
    if len(cmds) > POC_MAX_COMMANDS:
        reasons.append("PoC has %d commands; the minimal-impact cap is %d"
                       % (len(cmds), POC_MAX_COMMANDS))
    allow_post = poc.get("allow_post") is True
    for c in cmds:
        text = str(c or "")
        if len(text) > POC_MAX_COMMAND_CHARS:
            reasons.append("a PoC command exceeds %d characters"
                           % POC_MAX_COMMAND_CHARS)
        for pat, label in _POC_DENY:
            if pat.search(text):
                reasons.append("refused: %s in a PoC command" % label)
        if _POC_POST.search(text) and not allow_post:
            reasons.append("refused: a POST/data request writes to the "
                           "target; set allow_post only with a human-approved "
                           "reason")
    declared = poc.get("requests")
    if isinstance(declared, int) and declared > PROVE_REQUEST_BUDGET:
        reasons.append("PoC declares %d requests; the prove budget is %d"
                       % (declared, PROVE_REQUEST_BUDGET))
    return {"ok": not reasons, "reasons": reasons,
            "commands": len(cmds), "budget": PROVE_REQUEST_BUDGET}


def prove_budget_check(requested, used=0,
                       budget=PROVE_REQUEST_BUDGET) -> dict:
    """H10: the prove stage has its own request budget per finding. A prove
    run that would exceed it is refused before any request is sent."""
    try:
        requested = int(requested or 0)
        used = int(used or 0)
    except (TypeError, ValueError):
        return {"allowed": False, "remaining": 0,
                "reason": "budget inputs must be integers"}
    remaining = max(0, budget - used)
    if used + requested > budget:
        return {"allowed": False, "remaining": remaining,
                "reason": ("prove budget %d would be exceeded (%d used, %d "
                           "requested) -- budget-exhausted, refused before "
                           "any request" % (budget, used, requested))}
    return {"allowed": True, "remaining": remaining - requested, "reason": ""}


def prove_failure_code(results, evaluation=None, budget_used=None,
                       budget=PROVE_REQUEST_BUDGET) -> dict:
    """H10 failure taxonomy for a finished prove run. Each code names one
    cause, so a failed prove is never a free-text dead end. Order: a proven
    result is definitive; then budget, scope, timeouts, errors, auth,
    environment, missing markers, and no steps."""
    results = [r for r in (results or []) if isinstance(r, dict)]
    level = normalize_evidence_level(
        (evaluation or {}).get("evidence_level"))
    if level == PROVEN_LEVEL:
        code = "proven"
    elif budget_used is not None and int(budget_used or 0) > budget:
        code = "budget-exhausted"
    elif not results:
        code = "no-steps"
    else:
        errs = [str(r.get("error") or "").lower() for r in results
                if r.get("error")]
        statuses = [r.get("status") for r in results
                    if r.get("status") is not None]
        if any(("scope" in e) for e in errs):
            code = "scope-refused"
        elif any(("timed out" in e or "timeout" in e) for e in errs):
            code = "step-timeout"
        elif errs:
            code = "step-error"
        elif statuses and all(s in (401, 403) for s in statuses):
            code = "auth-missing"
        elif statuses and all((s == 404 or (isinstance(s, int) and s >= 500))
                              for s in statuses):
            code = "environment-mismatch"
        elif level == "inferred" or (evaluation or {}).get("markers_observed") \
                == []:
            code = "marker-missing"
        else:
            code = "not-proven"
    return {"code": code, "in_taxonomy": code in PROVE_FAILURE_CODES,
            "evidence_level": level}


_SCOPE_ITEM_STAGES = ("A", "B", "C", "D", "E", "F", "G", "R")


def coverage_matrix(scope_items, stage_states, runs, findings) -> dict:
    """#25 data model: for every scope item and every stage, is the stage
    TESTED (evidence exists for that item), NOT TESTED (with why), or NOT
    APPLICABLE (with the recorded reason)? "Tested with zero findings" is a
    different status from "not tested", so 'found nothing' never reads as
    'never evaluated'. The report wording belongs to the reporting layer."""
    stage_states = stage_states or {}
    stages_block = stage_states.get("stages", stage_states) \
        if isinstance(stage_states, dict) else {}

    def _host(x):
        return _host_of(x) if "://" in str(x) else str(x).strip().lower()

    items_out = []
    for item in scope_items or []:
        key = _host(item)
        row = {}
        for s in _SCOPE_ITEM_STAGES:
            st = stages_block.get(s) or {}
            status = str(st.get("status", "") or "pending").lower()
            ev = sum(1 for r in (runs or []) if isinstance(r, dict)
                     and str(r.get("stage", "")).upper() == s
                     and _host(r.get("target", "")) == key)
            fn = sum(1 for f in (findings or []) if isinstance(f, dict)
                     and str(f.get("stage", "")).upper() == s
                     and _host(f.get("target", "")) == key)
            if status == "na":
                cell = {"status": "not-applicable",
                        "why": str(st.get("reason") or "marked not applicable")}
            elif status == "done" and (ev or fn):
                cell = {"status": "tested", "why": ""}
            elif status == "done":
                cell = {"status": "not-tested",
                        "why": "marked done, but no evidence for this item"}
            elif status == "running":
                cell = {"status": "not-tested", "why": "stage in progress"}
            elif status == "pending":
                cell = {"status": "not-tested", "why": "stage not run yet"}
            else:
                cell = {"status": "not-tested",
                        "why": "stage state %r" % status}
            cell.update({"evidence": ev, "findings": fn})
            row[s] = cell
        items_out.append({"scope_item": str(item), "stages": row})
    counts = {"tested": 0, "not-tested": 0, "not-applicable": 0}
    for it in items_out:
        for cell in it["stages"].values():
            counts[cell["status"]] += 1
    return {"items": items_out, "counts": counts}


_CONF_RANK = {"high": 3, "medium": 2, "low": 1, "not-established": 0}


def gated_view(findings, records=None, min_confidence="high") -> dict:
    """#3 confidence-gated visibility. The default view shows findings at or
    above min_confidence. Everything else is LABELLED, never dropped, so
    shown + labelled always equals the total and hidden is always 0. Failed
    validations are labelled too, not removed."""
    records = records or {}
    if min_confidence not in _CONF_RANK:
        raise ValueError("unknown confidence %r" % (min_confidence,))
    shown, labelled = [], []
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        rec = records.get(_vuln_key(f))
        conf = effective_confidence(f, rec)
        status = effective_validation_status(f, rec)
        debate = (rec or {}).get("debate") or {}
        if _CONF_RANK[conf] >= _CONF_RANK[min_confidence] \
                and status == "validated":
            shown.append({"finding": f, "confidence": conf,
                          "validation_status": status, "label": ""})
            continue
        if status == "failed":
            label = "FAILED validation -- kept for review, not confirmed"
        else:
            label = "UNVERIFIED -- not confirmed"
        if debate.get("outcome") == "contested":
            label += " (contested debate)"
        labelled.append({"finding": f, "confidence": conf,
                         "validation_status": status, "label": label})
    total = len([f for f in (findings or []) if isinstance(f, dict)])
    assert len(shown) + len(labelled) == total
    return {"shown": shown, "labelled": labelled, "hidden": 0,
            "counts": {"shown": len(shown), "labelled": len(labelled),
                       "total": total}}


def build_validation_record(vuln_class, finding, probe_evidence=None,
                            collaborator=None, llm_verdict=None,
                            assertion_proofs=None, debate_positions=None,
                            prove_results=None, expected_markers=None,
                            prove_budget_used=None) -> dict:
    """The layered validation for one finding, in the order the spec requires:
    deterministic (#10), LLM (optional), assertions (#4), debate (#3), prove
    (#5, H10). Malformed LLM or debate input is recorded in `errors`, never
    silently accepted. Returns {record, confidence, validation_status, reason,
    errors}."""
    if not vuln_class:
        vuln_class, _ = classify_vuln(finding or {})
    errors = []
    det = deterministic_validate(vuln_class, finding or {},
                                 probe_evidence, collaborator)
    llm_rec = None
    if llm_verdict is not None:
        r = llm_validate_record(llm_verdict)
        if r.get("ok"):
            llm_rec = r["record"]
        else:
            errors.append("llm: " + r.get("reason", "rejected"))
    ass = assertion_validate(vuln_class, assertion_proofs)
    deb = None
    if debate_positions is not None:
        r = debate_record(debate_positions)
        if r.get("ok"):
            deb = r["record"]
        else:
            errors.append("debate: " + r.get("reason", "rejected"))
    if prove_results is not None:
        ev = evaluate_proof(prove_results, expected_markers or [])
        code = prove_failure_code(prove_results, ev, prove_budget_used)
        prove = {"evidence_level": ev["evidence_level"],
                 "reason": ev.get("reason", ""), "code": code["code"]}
    else:
        prove = {"evidence_level": "not-established",
                 "reason": "prove not run", "code": "no-steps"}
    record = {"vuln_class": vuln_class, "deterministic": det,
              "llm": llm_rec or {}, "assertions": ass,
              "debate": deb or {}, "prove": prove}
    conf = compute_confidence(record)
    return {"record": record, "confidence": conf["confidence"],
            "validation_status": conf["validation_status"],
            "reason": conf["reason"], "errors": errors}
