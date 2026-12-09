#!/usr/bin/env python3
"""Context + planning for the Verdict MCP (Phase 3, 2026-11-29).

Implements the Perception/Continuum Phase 3 mechanisms from the
round-1 and round-2 research:

  * Context graph (AWS model): a persisted per-target context file
    (runs/context-<host>.json) built from repo + docs + OpenAPI +
    recon output (RedAmon neo4j endpoints via the console, Deep Eye
    findings, liveness results), in the AWS code-vulns shape -- code
    dependencies + resource topology + identity chains + network
    paths. It answers per finding: deployed? reachable? in a
    production path? what is the business impact? It is passed to
    every later stage (as the plan's input), not re-derived.
  * STRIDE threat-model-first planning (AWS model): a system overview
    (components, trust boundaries, data flows) + STRIDE-classified
    threats with severity + recommendations, generated from design
    docs and/or code when available, re-runnable (versioned, with a
    diff), attached to the run. Its threats feed the pentest plan as
    hypotheses. When no docs/code exist the model says so honestly
    (status "not-established") and asserts NO threats -- it never
    invents them.
  * Network-scope classification (AWS model): Target / Accessible /
    Out of scope, out-of-scope wins, path-scoped, derived from
    credential-test domain discovery (Phase 2 auth_verify) with
    Suggested domains pre-listed for human review. Enforced in the
    runner: out-of-scope is never probed.
  * Verified-domain ownership check: before any attack-traffic tool
    runs, the domain must be in the verified/authorized set
    (scope.txt + the classification above); otherwise refused with a
    named reason. When no classification file exists for a target the
    check is "not-established" and the tool proceeds (fail-open is
    explicit and recorded -- the classification layer cannot enforce
    what the human has not done yet); once a classification exists it
    is fail-closed.
  * Guided-exploration planner (AWS model): plan = unexplored
    resources + potential vulnerability chains, generated from
    discovered endpoints + validated findings + code analysis, as
    tasks that evolve with responses. The console (PentAGI) generates
    the plan from the context graph; the MCP stores it, validates
    guided-task references against the graph (no invented endpoints),
    and tracks task status.
  * Managed-then-guided split (AWS model): a static, curated task set
    per risk type first (guaranteed coverage; HexStrike tools map to
    the managed set), then dynamic guided tasks (depth).
  * Playbooks as versioned templates (Perception model): each run
    declares its playbook (name + version); runs record which
    playbook version they used.
  * Playbook-input contract (Perception model): every run declares
    required inputs up front; a run cannot start until all required
    agents/tools are set up (enforced by the readiness preflight in
    start_run).
  * Immutable session record + process log (Perception model): an
    append-only per-run record (inputs, per-stage reasoning
    summaries, tool calls, findings, approvals/rejections with
    timestamps and who decided). Append-only is enforced by a hash
    chain: every event carries sha256(prev_hash + canonical event),
    and verify_session_record recomputes the chain -- tampering with
    any event breaks verification. Sealed sessions refuse appends.

Captcha is PARKED -- no captcha mechanism of any kind is built here.

HARD RULES (never weaken):
  * Nothing here invents credentials, targets, or threats. A
    mechanism that has no evidence says "not-established" and says
    why; it never fills the gap with a guess.
  * No function in this module writes scope.txt, stages_state.json,
    or the findings LIST in findings.json. (append_run in server.py
    appends to findings.json runs[] -- this module never touches
    findings.json at all except to READ it.)
  * Credential values never pass through this module.
  * All file writes are best-effort helpers that return (ok, reason)
    or a bool; they never raise into a caller that must not fail.
"""

import hashlib
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import target_credentials as _creds
import site_fingerprint as _sf
import surface_catalog as _sc

# Same rule as server.py / target_credentials.py: PIPELINE_DIR comes
# from the environment when the tests set it, else the real verdict
# dir. Every public function also takes an explicit pipeline_dir.
PIPELINE_DIR = Path(os.environ.get(
    "PIPELINE_DIR", str(Path(__file__).resolve().parent.parent)))

RUNS_DIRNAME = "runs"
AUTH_VERIFICATION_FILE = "auth-verification.json"

# ---------------------------------------------------------------- helpers


import degraded as _degraded  # P5: records recovered failures


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _host_of(url: str) -> str:
    """Host part of a URL/target, lowercased, no port. "" when unparsable."""
    t = (url or "").strip().lower()
    t = re.sub(r"^https?://", "", t)
    return t.split("/")[0].split(":")[0]


def _slug(target: str) -> str:
    return _creds.sanitize_target(target)


def _read_json(path: Path, default):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else default
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        return default


def _write_json(path: Path, data: dict) -> bool:
    """Write a JSON file (parent dirs created). Never raises."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n",
                        encoding="utf-8")
        return True
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        return False


def _load_scope_entries(pipeline_dir: Path):
    """scope.txt entries (the authorization record), or []."""
    try:
        out = []
        for line in (Path(pipeline_dir) / "scope.txt").read_text(
                encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line)
        return out
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        return []


def _scope_covers_host(pipeline_dir: Path, host: str) -> bool:
    """Same host rule as server.target_in_scope: exact host or a
    subdomain of a scope entry's host."""
    if not host:
        return False
    for entry in _load_scope_entries(pipeline_dir):
        ehost = _host_of(entry)
        if ehost and (host == ehost or host.endswith("." + ehost)):
            return True
    return False


# ---------------------------------------------------------------- context graph

# Path hints for critical-asset inference. A hint match marks an
# asset critical with the stated business impact -- and ALWAYS with
# inferred=true and the matching pattern as evidence, so an inferred
# critical asset is never presented as a confirmed one.
CRITICAL_PATH_HINTS = [
    (r"login|signin|auth|oauth|token|session", "authentication", "high"),
    (r"pay|checkout|billing|invoice|subscription|order",
     "payment", "high"),
    (r"admin", "administration", "high"),
    (r"user|account|profile|password|passwd", "user-data", "high"),
    (r"upload|file|media", "file-handling", "medium"),
    (r"api/", "api", "medium"),
]

NON_PROD_PREFIXES = ("/dev", "/staging", "/test", "/qa", "/sandbox",
                     "/demo", "/mock", "/fixture")


def context_graph_path(pipeline_dir, target: str) -> Path:
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("context-%s.json" % _slug(target)))


def load_context_graph(pipeline_dir, target: str):
    """Persisted context graph for a target, or None."""
    return _read_json(context_graph_path(pipeline_dir, target), None)


def _findings_for_host(pipeline_dir, host: str):
    """Findings whose target host is `host` (findings.json is read
    only -- this module never writes it)."""
    data = _read_json(Path(pipeline_dir) / "findings.json",
                      {"findings": []})
    out = []
    for f in data.get("findings", []) or []:
        if not isinstance(f, dict):
            continue
        ftarget = f.get("target", "") or f.get("url", "") or ""
        if _host_of(str(ftarget)) == host:
            out.append(f)
    return out


def _liveness_for_host(pipeline_dir, target: str):
    """Saved liveness probe result for a target, or None."""
    host = (_host_of(target) or "target")
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", host)[:80]
    return _read_json(Path(pipeline_dir) / RUNS_DIRNAME /
                      ("liveness-%s.json" % slug), None)


def build_context_graph(pipeline_dir, target: str, endpoints=None,
                        repo_info=None, openapi=None):
    """Build the per-target context graph from what exists on disk
    plus the caller's endpoint list. Never re-scans: endpoints come
    from the saved liveness probe and/or the `endpoints` argument
    (the console's RedAmon neo4j endpoint list, same {url, method}
    / {path, method} shape as deterministic_probe's bulk input);
    findings come from findings.json. When nothing exists the graph
    says so (empty endpoints, sources list, note) instead of
    inventing topology.

    repo_info (optional): {"name": ..., "dependencies": [{"name":,
    "kind": ...}], "services": [{"name":, "kind": ...}]} -- the
    console's repo summary. Without it, code_dependencies is empty
    with a note (not an error, not a guess).
    """
    pipeline_dir = Path(pipeline_dir)
    host = _host_of(target)
    sources = []
    live_eps = []
    liv = _liveness_for_host(pipeline_dir, target)
    if isinstance(liv, dict) and liv.get("live"):
        for e in liv["live"]:
            if isinstance(e, dict) and e.get("url"):
                live_eps.append({"url": e["url"],
                                 "path": e.get("path", "/"),
                                 "method": e.get("method", "GET"),
                                 "status": e.get("status")})
        sources.append("liveness:%s (%d live)" %
                       (liv.get("target", target), len(live_eps)))
    seen_urls = {e["url"] for e in live_eps}
    for ep in (endpoints or []):
        if not isinstance(ep, dict):
            continue
        url = ep.get("url")
        if not url:
            path = str(ep.get("path", "") or "")
            if not path.startswith("/"):
                continue
            url = target.rstrip("/") + path
        if url in seen_urls:
            continue
        seen_urls.add(url)
        live_eps.append({"url": url,
                         "path": urllib.parse.urlsplit(url).path or "/",
                         "method": str(ep.get("method", "GET") or "GET").upper(),
                         "status": ep.get("status")})
    if endpoints:
        sources.append("recon-endpoints:%d" % len(endpoints))
    findings = _findings_for_host(pipeline_dir, host)
    if findings:
        sources.append("findings.json:%d for this host" % len(findings))

    # Assets: one per live endpoint, plus critical-asset inference
    # from path hints (always marked inferred, with the pattern as
    # evidence). An endpoint that answered on the live host is
    # deployed (evidence: its HTTP status); reachable means live and
    # not a 404; in_production_path is false only for an obvious
    # non-prod prefix, otherwise "unknown" is not honest here -- the
    # host IS the scope host, so a live endpoint on it is in the
    # production path unless its prefix says otherwise.
    assets = []
    for e in live_eps:
        path = e.get("path", "/") or "/"
        kind, impact, inferred, evidence = "endpoint", "unknown", False, []
        for pattern, k, imp in CRITICAL_PATH_HINTS:
            if re.search(pattern, path, re.IGNORECASE):
                kind, impact, inferred = k, imp, True
                evidence.append("path matches critical hint /%s/ -> %s"
                                % (pattern, k))
                break
        status = e.get("status")
        deployed = status is not None and status != 404
        assets.append({
            "id": "asset:%s %s" % (e.get("method", "GET"), path),
            "kind": kind, "url": e["url"], "path": path,
            "method": e.get("method", "GET"),
            "status": status, "live": True,
            "critical": inferred,
            "business_impact": impact,
            "inferred": inferred,
            "inference_evidence": evidence,
            "deployed": deployed,
            "deployed_evidence": (("live HTTP %s on %s" % (status, host))
                                  if deployed else
                                  "no live response recorded"),
            "reachable": deployed,
            "reachable_evidence": (("live HTTP %s" % status)
                                   if deployed else
                                   "no live response recorded"),
            "in_production_path": not path.startswith(NON_PROD_PREFIXES),
            "in_production_path_evidence": (
                "path starts with a non-prod prefix %s" % path
                if path.startswith(NON_PROD_PREFIXES) else
                "live endpoint on the scope host"),
        })
    # Findings linked to assets by URL/path.
    finding_urls = set()
    for f in findings:
        for key in ("url", "target"):
            v = f.get(key)
            if v:
                finding_urls.add(str(v))
    for a in assets:
        a["findings"] = [f.get("finding", f.get("title", "?"))
                         for f in findings
                         if _host_of(str(f.get("url", f.get("target", "")))) == host
                         and (f.get("url") == a["url"] or
                              (f.get("url") or "").rstrip("/") ==
                              a["url"].rstrip("/"))]

    # Edges: network paths (entry point -> each endpoint) and
    # identity chains (login endpoint -> protected endpoints, i.e.
    # endpoints whose liveness status was 401/403).
    edges = []
    entry_path = (urllib.parse.urlsplit(target).path or "/")
    for e in live_eps:
        edges.append({"from": "entry:%s" % entry_path,
                      "to": "asset:%s %s" % (e.get("method", "GET"),
                                            e.get("path", "/")),
                      "kind": "network-path"})
    login_eps = [a for a in assets if a["kind"] == "authentication"]
    protected = [a for a in assets if a.get("status") in (401, 403)]
    identity_chains = []
    for le in login_eps:
        for pa in protected:
            identity_chains.append({"from": le["id"], "to": pa["id"],
                                    "kind": "login-protects"})
            edges.append({"from": le["id"], "to": pa["id"],
                          "kind": "identity-chain"})
    deps = []
    if isinstance(repo_info, dict):
        for d in repo_info.get("dependencies", []) or []:
            if isinstance(d, dict) and d.get("name"):
                deps.append({"name": d["name"],
                             "kind": d.get("kind", "dependency")})
    _api_eps, _api_note = _ingest_openapi(openapi, target)
    _by_key = {(str(e.get("method", "GET")).upper(), e.get("url")): e
               for e in live_eps}
    for _ae in _api_eps:
        _key = (_ae["method"], _ae["url"])
        if _key in _by_key:
            # Already seen live: keep the live record, add what the spec
            # documents (it is still the same endpoint).
            _by_key[_key]["documented"] = True
            _by_key[_key]["security_required"] = _ae["security_required"]
        else:
            _by_key[_key] = _ae
            live_eps.append(_ae)
    notes = []
    if _api_note:
        notes.append(_api_note)
    if not live_eps and not findings:
        notes.append("no endpoints, liveness data, or findings for this "
                     "target yet -- run redamon_recon and a liveness "
                     "probe first; the graph is empty, not wrong.")
    if repo_info is None:
        notes.append("no repo info supplied -- code_dependencies is "
                     "empty (not an error, not a guess).")
    if not login_eps:
        notes.append("no authentication endpoint identified in the "
                     "live endpoints -- identity chains are empty.")
    graph = {
        "schema": GRAPH_SCHEMA, "version": 1,
        "target": target, "host": host,
        "built_at": _now(), "sources": sources,
        "endpoints": live_eps,
        "assets": assets,
        "edges": edges,
        "identity_chains": identity_chains,
        "code_dependencies": deps,
        "network_paths": [e for e in edges
                          if e["kind"] == "network-path"],
        "findings_linked": len(findings),
        "notes": notes,
    }
    graph["trust_boundaries"] = _derive_trust_boundaries(graph)
    graph["data_flows"] = _derive_data_flows(graph)
    graph["owners"], _owner_note = _owners_from(repo_info)
    if _owner_note:
        graph["notes"].append(_owner_note)
    return graph


def save_context_graph(pipeline_dir, target: str, graph: dict):
    """Persist a context graph. Returns (ok, path-or-reason)."""
    path = context_graph_path(pipeline_dir, target)
    if _write_json(path, graph):
        return True, str(path)
    return False, "could not write %s" % path


def answer_finding_questions(graph, finding):
    """Answer the four context questions for one finding, from the
    graph. `finding` is a dict with a url/target. No match -> every
    answer is "not-established" with the reason, never a guess."""
    url = str((finding or {}).get("url") or
              (finding or {}).get("target") or "")
    path = urllib.parse.urlsplit(url).path or "/"
    host = _host_of(url)
    assets = (graph or {}).get("assets", []) or []
    best = None
    for a in assets:
        if a.get("url") == url or a.get("path") == path:
            best = a
            break
    if best is None:
        for a in assets:
            ap = a.get("path", "/") or "/"
            if path.startswith(ap.rstrip("/") + "/") or ap == path:
                best = a
                break
    if best is None:
        return {
            "deployed": "not-established",
            "reachable": "not-established",
            "in_production_path": "not-established",
            "business_impact": "not-established",
            "evidence": ["no asset in the context graph matches %s -- "
                         "build the context graph for this target first"
                         % (url or "(no url)")],
            "matched_asset": None,
        }
    return {
        "deployed": best.get("deployed"),
        "reachable": best.get("reachable"),
        "in_production_path": best.get("in_production_path"),
        "business_impact": best.get("business_impact"),
        "evidence": [best.get("deployed_evidence", ""),
                     best.get("reachable_evidence", ""),
                     best.get("in_production_path_evidence", "")] +
                    list(best.get("inference_evidence", [])),
        "matched_asset": best.get("id"),
        "critical": best.get("critical", False),
        "inferred": best.get("inferred", False),
    }


def context_summary(graph):
    """Compact context summary -- what later stages get, not raw tool
    output (research item 1: pass the context, not the raw output)."""
    if not graph:
        return {"status": "not-established",
                "reason": "no context graph built for this target yet"}
    assets = graph.get("assets", []) or []
    critical = [a for a in assets if a.get("critical")]
    eps = graph.get("endpoints", []) or []
    finding_urls = set()
    for a in assets:
        for f in a.get("findings", []) or []:
            finding_urls.add(f)
    return {
        "status": "ok",
        "target": graph.get("target"),
        "host": graph.get("host"),
        "built_at": graph.get("built_at"),
        "sources": graph.get("sources", []),
        "endpoints_live": len(eps),
        "assets": len(assets),
        "critical_assets": [{"id": a["id"], "kind": a["kind"],
                             "business_impact": a["business_impact"],
                             "inferred": a.get("inferred", False)}
                            for a in critical],
        "identity_chains": len(graph.get("identity_chains", []) or []),
        "code_dependencies": len(graph.get("code_dependencies", []) or []),
        "findings_linked": graph.get("findings_linked", 0),
        "unexplored_endpoints": [
            e["url"] for e in eps
            if not any(a.get("url") == e["url"] and a.get("findings")
                       for a in assets)],
        "notes": graph.get("notes", []),
    }


# ---------------------------------------------------------------- STRIDE threat model

STRIDE_CATEGORIES = {
    "Spoofing": {
        "applies_to": ("authentication", "api", "endpoint"),
        "description": "An attacker impersonates a user, service, or "
                       "system component.",
        "recommendation": "Require strong authentication on the "
                          "component (multi-factor where users log in); "
                          "validate session tokens server-side; never "
                          "trust a client-supplied identity.",
    },
    "Tampering": {
        "applies_to": ("api", "endpoint", "file-handling", "user-data"),
        "description": "An attacker modifies data in transit or at "
                       "rest, or modifies application behaviour.",
        "recommendation": "Validate and authorise every input "
                          "server-side; integrity-protect stored data; "
                          "use parameterised queries and output encoding.",
    },
    "Repudiation": {
        "applies_to": ("authentication", "api", "payment",
                       "administration"),
        "description": "An actor denies performing an action and there "
                       "is no evidence to prove otherwise.",
        "recommendation": "Log security-relevant actions with actor, "
                          "time, and what changed; protect logs from "
                          "tampering; keep an audit trail.",
    },
    "Information Disclosure": {
        "applies_to": ("api", "endpoint", "user-data", "authentication",
                       "file-handling"),
        "description": "An attacker reads data they are not entitled "
                       "to (other users' data, secrets, internals).",
        "recommendation": "Enforce authorisation on every data access "
                          "(not just on the UI); return generic errors; "
                          "never expose secrets or stack traces.",
    },
    "Denial of Service": {
        "applies_to": ("api", "endpoint", "file-handling"),
        "description": "An attacker makes the component unavailable or "
                       "degrades it for legitimate users.",
        "recommendation": "Rate-limit and set resource caps per "
                          "caller; bound expensive operations (uploads, "
                          "queries); fail closed on overload.",
    },
    "Elevation of Privilege": {
        "applies_to": ("authentication", "administration", "api"),
        "description": "An attacker gains capabilities beyond what "
                       "their role allows.",
        "recommendation": "Check the caller's role on every privileged "
                          "operation server-side; separate admin paths "
                          "from user paths; test low-priv vs admin.",
    },
}


def threat_model_path(pipeline_dir, target: str) -> Path:
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("threat-model-%s.json" % _slug(target)))


def load_threat_model(pipeline_dir, target: str):
    """Persisted threat model for a target, or None."""
    return _read_json(threat_model_path(pipeline_dir, target), None)


def _components_from_graph(graph):
    """Components from the context graph: endpoints grouped by first
    path segment. Factual (derived from live endpoints), never
    invented."""
    groups = {}
    for e in (graph or {}).get("endpoints", []) or []:
        path = e.get("path", "/") or "/"
        seg = path.strip("/").split("/")[0] if path.strip("/") else "(root)"
        groups.setdefault(seg, []).append(e)
    comps = []
    for seg, eps in sorted(groups.items()):
        kinds = {a.get("kind") for a in (graph or {}).get("assets", [])
                 if a.get("path", "/").strip("/").split("/")[0] == seg}
        kind = sorted(kinds)[0] if kinds else "endpoint"
        comps.append({"name": "/%s" % seg if seg != "(root)" else "/",
                      "kind": kind, "endpoints": len(eps),
                      "source": "context-graph"})
    return comps


def generate_threat_model(pipeline_dir, target: str, docs=None,
                          code_path=None):
    """Generate (or re-generate) the STRIDE threat model for a target.

    docs (optional dict): the console's reading of the design docs /
    code: {"components": [{"name":, "kind":, "description":}],
    "trust_boundaries": [{"name":, "description":}], "data_flows":
    [{"from":, "to":, "description":}]}. Component kinds should be
    one of: authentication, api, endpoint, user-data, payment,
    administration, file-handling, data-store.

    When docs is None/empty the model is honest: the system overview
    is built from the recon-derived context graph only, the status is
    "not-established", and threats is [] -- NO threats are asserted
    without docs/code. When docs are supplied, one hypothesis per
    applicable STRIDE category per component is generated (status
    "hypothesis", source "derived-from-docs+graph" -- a hypothesis is
    a test target for the plan, never a confirmed threat). Re-running
    versions the model and diffs the threat list.
    """
    pipeline_dir = Path(pipeline_dir)
    graph = load_context_graph(pipeline_dir, target)
    prev = load_threat_model(pipeline_dir, target)
    version = (prev or {}).get("version", 0) + 1

    if code_path:
        _scan = scan_code_components(code_path)
        if _scan.get("status") != "ok":
            return {"status": _scan.get("status"), "target": target,
                    "reason": _scan.get("reason", ""), "threats": []}
        docs = _merge_code_into_docs(docs, _scan)

    graph_comps = _components_from_graph(graph)
    doc_comps = []
    trust_boundaries = []
    data_flows = []
    docs_supplied = bool(docs)
    if isinstance(docs, dict):
        for c in docs.get("components", []) or []:
            if isinstance(c, dict) and c.get("name"):
                doc_comps.append({
                    "name": str(c["name"]),
                    "kind": str(c.get("kind", "endpoint") or "endpoint"),
                    "description": str(c.get("description", "") or ""),
                    "source": str(c.get("source") or "docs")})
        for b in docs.get("trust_boundaries", []) or []:
            if isinstance(b, dict) and b.get("name"):
                trust_boundaries.append({
                    "name": str(b["name"]),
                    "description": str(b.get("description", "") or "")})
        for f in docs.get("data_flows", []) or []:
            if isinstance(f, dict) and f.get("from") and f.get("to"):
                data_flows.append({
                    "from": str(f["from"]), "to": str(f["to"]),
                    "description": str(f.get("description", "") or "")})
    components = doc_comps + [c for c in graph_comps
                              if c["name"] not in
                              {d["name"] for d in doc_comps}]
    if not trust_boundaries:
        # Derived boundaries (factual, from the graph): the internet
        # faces the app; 401/403 endpoints sit behind authentication.
        trust_boundaries.append({
            "name": "internet -> app",
            "description": "Unauthenticated internet callers reach the "
                           "app's endpoints."})
        assets = (graph or {}).get("assets", []) or []
        if any(a.get("status") in (401, 403) for a in assets):
            trust_boundaries.append({
                "name": "unauthenticated -> authenticated",
                "description": "Endpoints returning 401/403 sit behind "
                               "authentication; the login flow is the "
                               "crossing point."})
    if not data_flows and graph:
        login = [a for a in (graph.get("assets", []) or [])
                 if a.get("kind") == "authentication"]
        if login:
            data_flows.append({
                "from": "user", "to": login[0]["id"],
                "description": "Login flow (recon-derived): user "
                               "authenticates at %s." % login[0]["id"]})

    if not docs_supplied:
        model = {
            "version": version, "target": target,
            "generated_at": _now(),
            "status": "not-established",
            "status_reason": ("No design docs or code were provided, so "
                              "no STRIDE threats are asserted. The system "
                              "overview below is recon-derived only. "
                              "Provide docs (components, trust boundaries, "
                              "data flows) to generate STRIDE hypotheses."),
            "docs_coverage": "none",
            "components": components,
            "trust_boundaries": trust_boundaries,
            "data_flows": data_flows,
            "threats": [],
            "diff_vs_previous": {"added": [], "removed": []},
        }
    else:
        threats = []
        n = 0
        for comp in components:
            kind = comp.get("kind", "endpoint")
            for cat, spec in STRIDE_CATEGORIES.items():
                if kind not in spec["applies_to"]:
                    continue
                n += 1
                high = comp.get("kind") in ("authentication", "payment")
                threats.append({
                    "id": "T-%03d" % n,
                    "category": cat,
                    "component": comp["name"],
                    "title": "%s: %s on %s" % (cat, spec["description"]
                                               .split(".")[0].lower(),
                                               comp["name"]),
                    "description": ("%s Component %s (%s). %s"
                                    % (cat, comp["name"], kind,
                                       spec["description"])),
                    "severity": "high" if high else "medium",
                    "recommendation": spec["recommendation"],
                    "status": "hypothesis",
                    "source": "derived-from-docs+graph",
                })
        prev_ids = {t.get("id") for t in (prev or {}).get("threats", [])}
        new_ids = {t.get("id") for t in threats}
        model = {
            "version": version, "target": target,
            "generated_at": _now(),
            "status": "draft",
            "status_reason": ("STRIDE hypotheses derived from the "
                              "provided docs + the context graph. Each "
                              "threat is a HYPOTHESIS for the pentest "
                              "plan, not a confirmed finding -- the plan "
                              "tests it, validation proves or refutes it."),
            "docs_coverage": "provided",
            "components": components,
            "trust_boundaries": trust_boundaries,
            "data_flows": data_flows,
            "threats": threats,
            "diff_vs_previous": {
                "added": sorted(new_ids - prev_ids),
                "removed": sorted(prev_ids - new_ids)},
        }
    path = threat_model_path(pipeline_dir, target)
    ok = _write_json(path, model)
    model["saved_to"] = str(path) if ok else ""
    model["save_ok"] = ok
    return model


# ---------------------------------------------------------------- scope classification

CLASSIFICATIONS = ("target", "accessible", "out-of-scope")


# Durable classification state lives OUTSIDE runs/ (see A8 in the
# fix loop): runs/ is disposable, but the fact that a classification
# EXISTED must survive a runs/ reset -- otherwise a deleted
# classification file is indistinguishable from "never classified"
# (S3, 2026-11-29 bug hunt).
REGISTRIES_DIRNAME = "registries"
CLASSIFICATION_SEEN_FILE = "classification-seen.json"


def classification_path(pipeline_dir, target: str) -> Path:
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("scope-classification-%s.json" % _slug(target)))


def _classification_seen_path(pipeline_dir) -> Path:
    return (Path(pipeline_dir) / REGISTRIES_DIRNAME /
            CLASSIFICATION_SEEN_FILE)


def _mark_classification_seen(pipeline_dir, target: str,
                              domains) -> None:
    """Record that a classification existed for this target's run
    (S3). Best-effort, never raises. The marker is keyed by the
    target slug and lists the classified domains + timestamps; it is
    the only witness when the classification file itself later
    disappears mid-run."""
    try:
        path = _classification_seen_path(pipeline_dir)
        data = _read_json(path, {}) or {}
        if not isinstance(data, dict):
            data = {}
        key = _slug(target)
        entry = data.get(key) or {"target": target,
                                  "first_seen": _now(), "domains": []}
        entry["target"] = target
        entry["last_seen"] = _now()
        seen_domains = set(entry.get("domains", []) or [])
        for d in (domains or []):
            seen_domains.add(str(d))
        entry["domains"] = sorted(seen_domains)
        data[key] = entry
        _write_json(path, data)
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        pass


def classification_was_seen(pipeline_dir, target: str) -> bool:
    """True when a classification was EVER recorded for this target
    (the marker survives the classification file itself)."""
    try:
        data = _read_json(_classification_seen_path(pipeline_dir),
                          {}) or {}
        if not isinstance(data, dict):
            return False
        return bool(data.get(_slug(target)))
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        return False


def _classification_vanished(pipeline_dir, file_targets) -> bool:
    """True when at least one scope host was classified (marker
    exists) but NO scope host has a classification file now -- the
    classification existed and disappeared mid-run (S3)."""
    for ft in (file_targets or []):
        data = load_scope_classification(pipeline_dir, ft)
        if data and data.get("domains"):
            return False
    return any(classification_was_seen(pipeline_dir, ft)
               for ft in (file_targets or []))


def load_scope_classification(pipeline_dir, target: str):
    """Persisted scope classification for a target's run, or None."""
    return _read_json(classification_path(pipeline_dir, target), None)


def suggested_domains(pipeline_dir, target: str):
    """Domains pre-listed for human review: hosts a verified
    credential can reach (Phase 2 auth_verify domain discovery),
    minus domains already classified. Suggested is not classified --
    the human decides Target / Accessible / Out of scope."""
    pipeline_dir = Path(pipeline_dir)
    verification = _read_json(
        pipeline_dir / RUNS_DIRNAME / AUTH_VERIFICATION_FILE, {})
    entry = verification.get(_slug(target), {}) or {}
    discovered = entry.get("domains_accessible") or []
    classified = load_scope_classification(pipeline_dir, target) or {}

    def _norm(h):
        # Classification keys are dotted (13.206.190.44); auth
        # discovery keys are sanitized (13_206_190_44). Compare both
        # in one form so an already-classified host is never suggested.
        return str(h).strip().lower().replace(".", "_")

    done = set(_norm(d) for d in (classified.get("domains", {}) or {}).keys())
    return sorted({str(d) for d in discovered if _norm(d) not in done})


def classify_domain(pipeline_dir, target: str, domain: str,
                    classification: str, path: str = "",
                    actor: str = "human"):
    """Record a human classification for one domain (optionally
    path-scoped). Returns (ok, entry-or-reason)."""
    pipeline_dir = Path(pipeline_dir)
    classification = (classification or "").strip().lower()
    if classification not in CLASSIFICATIONS:
        return False, ("classification must be one of %s, got %r"
                       % (", ".join(CLASSIFICATIONS), classification))
    host = _host_of(domain)
    if not host:
        return False, "could not parse a host from %r" % domain
    path = (path or "").strip()
    if path and not path.startswith("/"):
        return False, "path scope must start with '/' (or be empty for the whole host)"
    data = load_scope_classification(pipeline_dir, target) or {
        "target": target, "host": _host_of(target),
        "domains": {}, "updated_at": _now()}
    data["target"] = target
    data["host"] = _host_of(target)
    data.setdefault("domains", {})[host] = {
        "classification": classification, "path": path,
        "by": actor, "ts": _now()}
    data["updated_at"] = _now()
    if _write_json(classification_path(pipeline_dir, target), data):
        _mark_classification_seen(pipeline_dir, target,
                                  list(data.get("domains", {}).keys()))
        return True, data["domains"][host]
    return False, "could not write the classification file"


def _best_match(entries, url_host: str, url_path: str):
    """Best matching classification entry for a host+path.

    entries: iterable of (domain, entry, source). Most specific wins
    (longest path prefix, then longest domain); on an exact tie,
    out-of-scope wins (AWS model). Returns (domain, entry, source)
    or (None, None, None). A path-scoped entry applies only when the
    URL path starts with its prefix; an entry with no path applies to
    the whole host. A classified domain also covers its subdomains.
    """
    best = None
    best_key = None
    best_source = None
    for domain, entry, source in entries:
        if not (url_host == domain or
                url_host.endswith("." + domain)):
            continue
        epath = entry.get("path", "") or ""
        if epath and not url_path.startswith(epath):
            continue
        key = (len(epath), len(domain))
        if best is None or key > best_key:
            best, best_key, best_source = (domain, entry), key, source
        elif key == best_key:
            # Exact tie: out-of-scope wins (AWS model).
            if (entry.get("classification") == "out-of-scope" and
                    best[1].get("classification") != "out-of-scope"):
                best, best_source = (domain, entry), source
    if best is None:
        return None, None, None
    return best[0], best[1], best_source


def _classify_url_in(data: dict, url: str) -> dict:
    """Match one URL against ONE loaded classification dict (the
    classify_url core, minus the not-established branch)."""
    url_host = _host_of(url)
    url_path = urllib.parse.urlsplit(url).path or "/"
    domain, entry, _src = _best_match(
        ((d, e, None)
         for d, e in (data.get("domains", {}) or {}).items()),
        url_host, url_path)
    if entry is None:
        return {
            "classification": "out-of-scope",
            "matched": None,
            "reason": ("Host %s is not classified in this run's scope "
                       "classification -- unlisted hosts are Out-of-scope "
                       "by default and are never probed." % url_host),
        }
    return {
        "classification": entry["classification"],
        "matched": {"domain": domain,
                    "classification": entry["classification"],
                    "path": entry.get("path", ""),
                    "by": entry.get("by", ""),
                    "ts": entry.get("ts", "")},
        "reason": ("URL %s matches %s%s -> %s"
                   % (url, domain, entry.get("path", "") or "",
                      entry["classification"])),
    }


def _apply_purpose(c: dict, url: str, purpose: str) -> dict:
    """Apply the purpose rule to a classify_url-style result. Shared
    by verified_domain_check (one file) and
    verified_domain_check_scope (all scope files) so both enforce the
    same rule: purpose "attack" is allowed only for classification
    "target" (plus "not-established", which is fail-open by design);
    purpose "navigation" is allowed for "target" and "accessible".
    Anything else is refused with a NAMED reason code so the console
    and the human know exactly which rule fired:
    "domain-out-of-scope" or "domain-accessible-attack-refused"."""
    cls = c["classification"]
    if cls == "classification-vanished":
        # S3: the authorization existed and disappeared mid-run --
        # fail closed for EVERY purpose (even navigation: the run's
        # authorization state is untrustworthy until re-classified).
        return {"allowed": False, "classification": cls,
                "code": "classification-vanished",
                "reason": c["reason"],
                "matched": None}
    if cls == "not-established":
        if purpose == "attack":
            # Fail CLOSED for attack traffic: with no classification the
            # MCP cannot prove the host is a Target, so it refuses.
            return {"allowed": False, "classification": cls,
                    "code": "classification-missing",
                    "reason": c["reason"] + " Attack traffic is refused "
                              "until the domain is classified "
                              "(fail-closed).",
                    "matched": None}
        return {"allowed": True, "classification": cls,
                "code": "not-established",
                "reason": c["reason"] + " Navigation proceeds (fail-open "
                          "for navigation only).",
                "matched": None}
    if purpose == "attack":
        if cls == "target":
            return {"allowed": True, "classification": cls,
                    "code": "ok", "reason": c["reason"],
                    "matched": c["matched"]}
        code = ("domain-out-of-scope" if cls == "out-of-scope"
                else "domain-accessible-attack-refused")
        return {"allowed": False, "classification": cls,
                "code": code,
                "reason": ("%s -- attack traffic is refused: %s is "
                           "classified %s in this run. Only Target "
                           "domains are attacked."
                           % (code, url, cls)),
                "matched": c["matched"]}
    # navigation
    if cls in ("target", "accessible"):
        return {"allowed": True, "classification": cls,
                "code": "ok", "reason": c["reason"],
                "matched": c["matched"]}
    return {"allowed": False, "classification": cls,
            "code": "domain-out-of-scope",
            "reason": ("domain-out-of-scope -- navigation is refused: "
                       "%s is classified %s in this run."
                       % (url, cls)),
            "matched": c["matched"]}


def classify_url(pipeline_dir, target: str, url: str) -> dict:
    """Classify one URL against the run's scope classification.

    Rules: no classification file -> "not-established" (the layer
    cannot enforce what the human has not done yet). Otherwise the
    most specific entry wins (longest path prefix, then longest
    domain); on an exact tie, out-of-scope wins. A path-scoped entry
    applies only when the URL path starts with its prefix; an entry
    with no path applies to the whole host. A classified domain also
    covers its subdomains.
    """
    data = load_scope_classification(pipeline_dir, target)
    if not data or not data.get("domains"):
        if classification_was_seen(pipeline_dir, target):
            # S3: a classification EXISTED for this target and is now
            # gone (deleted/moved mid-run). This is NOT "never
            # classified" -- fail closed with a named reason, so
            # attack traffic and replays cannot proceed on a vanished
            # authorization.
            return {
                "classification": "classification-vanished",
                "matched": None,
                "reason": ("A scope classification EXISTED for this "
                           "target but its file is gone (deleted or "
                           "moved mid-run) -- failing closed. Re-classify "
                           "the domains with classify_scope_domain "
                           "before any further attack traffic."),
            }
        return {
            "classification": "not-established",
            "matched": None,
            "reason": ("No scope classification exists for this target "
                       "yet -- classify domains with classify_scope_domain "
                       "before attack traffic for enforcement. Until then "
                       "the classification layer cannot refuse anything."),
        }
    return _classify_url_in(data, url)


def _bound_unclassified(pipeline_dir, url: str, c: dict) -> dict:
    """#14: 'not-established' (nothing classified yet) may proceed only
    for a host that scope.txt authorises. An unlisted host with no
    classification is refused as out-of-scope, so no navigation can
    reach a host the human never named."""
    if c.get("classification") != "not-established":
        return c
    host = _host_of(url)
    if _scope_covers_host(Path(pipeline_dir), host):
        return c
    return {"classification": "out-of-scope", "matched": None,
            "reason": ("Host %s is not in scope.txt and has no scope "
                       "classification -- unlisted hosts are never probed "
                       "(ownership check, #14)." % host)}


def verified_domain_check(pipeline_dir, target: str, url: str,
                          purpose: str = "attack") -> dict:
    """Verified-domain ownership check, before attack traffic.

    purpose "attack": allowed only for classification "target"
    (plus "not-established", which is fail-open by design -- see
    classify_url). purpose "navigation" (login flows, liveness
    GET/HEAD, read-only fetch): allowed for "target" and
    "accessible". Anything else is refused with a NAMED reason code
    so the console and the human know exactly which rule fired:
    "domain-out-of-scope" or "domain-accessible-attack-refused".
    """
    if purpose not in ("attack", "navigation"):
        return {"allowed": False, "classification": "error",
                "code": "bad-purpose",
                "reason": "purpose must be 'attack' or 'navigation', "
                          "got %r" % purpose}
    return _apply_purpose(_bound_unclassified(
        pipeline_dir, url, classify_url(pipeline_dir, target, url)),
        url, purpose)


def verified_domain_check_scope(pipeline_dir, file_targets, url: str,
                                purpose: str = "attack") -> dict:
    """Verified-domain check against EVERY classification file that
    belongs to the current scope (one file per scope host).

    This is the enforcement entry point for the attack-traffic tools.
    The file key must be the RUN's authorization set, never the probed
    URL's own host: a probe to a subdomain (or a second scope host)
    has no classification file of its own, and keying the check by
    the probe host fails open ("not-established") even though the
    run's classification covers it -- by subdomain inheritance, or by
    the unlisted-hosts-are-out-of-scope default (B1, found by the
    independent Phase 3 verifier 2026-11-29). Consulting every scope
    host's file closes that: a URL is allowed only if it matches a
    Target entry in some scope file (Accessible for navigation), and
    is refused when files exist but it matches none of them. When NO
    scope host has a classification file at all, the result is
    "not-established" (fail-open, same as the single-file check --
    scope.txt is the authorization until the human classifies).
    The best match across files follows the same rules as
    classify_url (most specific wins; exact tie -> out-of-scope);
    `matched` names the file it came from as "source_target".
    """
    if purpose not in ("attack", "navigation"):
        return {"allowed": False, "classification": "error",
                "code": "bad-purpose",
                "reason": "purpose must be 'attack' or 'navigation', "
                          "got %r" % purpose}
    url_host = _host_of(url)
    url_path = urllib.parse.urlsplit(url).path or "/"
    entries = []
    any_file = False
    for ft in (file_targets or []):
        data = load_scope_classification(pipeline_dir, ft)
        if not data or not data.get("domains"):
            continue
        any_file = True
        for domain, entry in (data.get("domains", {}) or {}).items():
            entries.append((domain, entry, ft))
    if not any_file:
        if _classification_vanished(pipeline_dir, file_targets):
            # S3: a classification EXISTED for this run's scope and
            # every file is now gone (deleted mid-run). Fail closed
            # -- this is not the documented "never classified"
            # fail-open; the run's authorization vanished and attack
            # traffic / replays must not proceed on nothing.
            c = {"classification": "classification-vanished",
                 "matched": None,
                 "reason": ("A scope classification EXISTED for this "
                            "run but every classification file is gone "
                            "(deleted or moved mid-run) -- failing "
                            "closed. Re-classify the domains with "
                            "classify_scope_domain before any further "
                            "attack traffic.")}
            return _apply_purpose(c, url, purpose)
        c = {"classification": "not-established", "matched": None,
             "reason": ("No scope classification exists for this run "
                        "yet -- classify domains with "
                        "classify_scope_domain before attack traffic "
                        "for enforcement. Until then the classification "
                        "layer cannot refuse anything.")}
        c = _bound_unclassified(pipeline_dir, url, c)
        return _apply_purpose(c, url, purpose)
    domain, entry, source = _best_match(entries, url_host, url_path)
    if entry is None:
        c = {"classification": "out-of-scope", "matched": None,
             "reason": ("Host %s is not classified in this run's scope "
                        "classification -- unlisted hosts are Out-of-scope "
                        "by default and are never probed." % url_host)}
        return _apply_purpose(c, url, purpose)
    matched = {"domain": domain,
               "classification": entry["classification"],
               "path": entry.get("path", ""),
               "by": entry.get("by", ""),
               "ts": entry.get("ts", ""),
               "source_target": source}
    c = {"classification": entry["classification"], "matched": matched,
         "reason": ("URL %s matches %s%s -> %s"
                    % (url, domain, entry.get("path", "") or "",
                       entry["classification"]))}
    return _apply_purpose(c, url, purpose)


# ---------------------------------------------------------------- planner

# Managed task set (AWS model, research Step 4): a static, curated
# task set per risk type -- guaranteed coverage. HexStrike tools map
# naturally to the managed set; the console executes them via the
# existing stage tools. Guided tasks (dynamic, app-specific) come
# after, from the context graph.
MANAGED_RISK_TYPES = [
    # --- Web injection / input attacks ---
    ("sqli",            "SQL injection",                   "sqlmap",
     "Test injectable parameters with sqlmap (time/boolean/error "
     "based); confirm with a deterministic PoC, never a scanner claim alone."),
    ("xss",             "Cross-site scripting",            "dalfox",
     "Test reflected/stored XSS with dalfox on every injectable parameter "
     "and header."),
    ("ssti",            "Server-side template injection",  "dalfox",
     "Test template injection in rendered fields; confirm with a benign "
     "marker, never a destructive payload."),
    ("xxe",             "XML external entity",             "deterministic_probe",
     "Test XML parsers with a benign external-entity probe; confirm "
     "out-of-band, never exfiltrate real data."),
    ("lfi",             "Local file inclusion",            "ffuf",
     "Fuzz path/query parameters with LFI wordlists (/etc/passwd, "
     "../../../ traversal chains); confirm with a benign read."),
    ("path-traversal",  "Path traversal",                  "ffuf",
     "Test file-serving endpoints and upload paths for directory traversal; "
     "confirm with a known-safe read, never destructive."),
    ("nosqli",          "NoSQL injection",                 "nuclei",
     "Test API and form parameters for NoSQL injection (MongoDB, "
     "CouchDB operator injection); confirm with a benign payload."),
    ("header-injection","HTTP header injection",           "deterministic_probe",
     "Test Host, X-Forwarded-For, X-Forwarded-Host and similar headers "
     "for response-splitting and cache-poisoning vectors."),

    # --- Access / auth attacks ---
    ("auth",            "Authentication / authorization",  "auth_verify",
     "Re-verify auth per role (auth_verify + low-priv vs admin probes); "
     "test broken access control on every protected route."),
    ("idor",            "Insecure direct object reference","deterministic_probe",
     "Test object references (ids in paths/params) across roles -- a "
     "low-priv credential must not reach another user's object."),
    ("jwt",             "JWT / session token flaws",       "deterministic_probe",
     "Test token validation: none-alg, weak secret, alg confusion, "
     "missing expiry, role tampering."),
    ("csrf",            "Cross-site request forgery",      "deterministic_probe",
     "Test state-changing forms for missing CSRF tokens; confirm that "
     "a cross-origin request is rejected without the token."),
    ("cors",            "CORS misconfiguration",           "deterministic_probe",
     "Test CORS origin reflection, null-origin acceptance, and "
     "credentials=true on permissive origins."),
    ("account-enum",    "Account enumeration",             "deterministic_probe",
     "Test login/forgot-password endpoints for distinguishable responses "
     "that reveal valid usernames or emails."),
    ("oauth-misconfig", "OAuth / OIDC misconfiguration",   "deterministic_probe",
     "Test redirect_uri validation, state parameter CSRF, implicit flow "
     "token leakage, and scope escalation."),

    # --- Server-side / infra attacks ---
    ("ssrf",            "Server-side request forgery",     "deterministic_probe",
     "Test URL-fetching parameters against internal/metadata targets; "
     "confirm with an out-of-band signal where the class admits it."),
    ("rce",             "Remote code execution",           "nuclei",
     "Run nuclei RCE templates; test command-injection parameters "
     "identified by GATE 0; confirm with a benign out-of-band probe, "
     "never execute destructive commands."),
    ("deserial",        "Deserialization",                 "nuclei",
     "Test Java/PHP/Python deserialization endpoints with ysoserial / "
     "nuclei gadget-chain templates; confirm with a benign SSRF-style "
     "callback, never destructive."),
    ("file-upload",     "Unrestricted file upload",        "nuclei",
     "Test upload endpoints: bypass extension/MIME checks, attempt "
     "webshell upload to a non-executable path, confirm execution "
     "risk without leaving files on server."),
    ("cache-poison",    "Web cache poisoning",             "nuclei",
     "Test unkeyed header injection into cacheable responses "
     "(Host, X-Forwarded-Host, X-Original-URL)."),
    ("api-abuse",       "API abuse / mass assignment",     "httpx",
     "Test REST endpoints for mass assignment, over-posting, verb "
     "tampering, and rate-limit bypass."),

    # --- Privilege escalation / post-exploitation ---
    ("privesc",         "Privilege escalation",            "pentagi_sweep",
     "Conditional: only after a confirmed shell foothold. PentAGI "
     "reasons about SUID, sudo misconfigs, writable paths, cron, "
     "kernel version and chains to root."),

    # --- Misconfiguration / exposure ---
    ("sec-headers",     "Missing security headers",        "deterministic_probe",
     "Check for missing CSP, HSTS, X-Frame-Options, X-Content-Type, "
     "Referrer-Policy, Permissions-Policy on all responses."),
    ("open-redirect",   "Open redirect",                   "deterministic_probe",
     "Test redirect parameters (?next=, ?url=, ?return=) for "
     "unvalidated redirect to external origins."),
    ("secrets",         "Secrets / file exposure",         "nuclei",
     "Run nuclei file-exposure templates: .git, .env, backup files, "
     "phpinfo, DS_Store, AWS credential paths."),
    ("dir-enum",        "Directory / file enumeration",    "gobuster",
     "Enumerate hidden paths, admin panels, backup files, and config "
     "endpoints with gobuster common + raft wordlists."),
    ("default-creds",   "Default credentials",             "nuclei",
     "Run nuclei default-credentials templates against admin panels, "
     "login endpoints, and exposed services."),
    ("crypto-exposure", "Cryptographic / TLS exposure",    "deterministic_probe",
     "Check TLS configuration (weak ciphers, expired cert, HTTP "
     "downgrade), cleartext auth, and sensitive data in transit."),

    # --- Browser / client-side ---
    ("dom-xss",         "DOM-based XSS",                   "pentagi_sweep",
     "Test client-side sinks (innerHTML, document.write, eval) with "
     "injected payloads in URL fragments and postMessage channels."),
    ("websocket",       "WebSocket injection",             "pentagi_sweep",
     "Test WebSocket message injection, cross-origin WebSocket "
     "hijacking, and authentication bypass."),
    ("prototype-pollution", "Prototype pollution",         "pentagi_sweep",
     "Inject __proto__ / constructor payloads in query params and POST "
     "bodies; confirm via observable property on the response object."),

    # --- Complex / AI-driven ---
    ("business-logic",  "Business-logic abuse",            "pentagi_sweep",
     "Console-driven: walk real workflows (purchase, transfer, state "
     "changes) and test each step's assumptions -- price, quantity, "
     "order, and role checks."),
    ("graphql",         "GraphQL abuse",                   "nuclei",
     "Test GraphQL endpoints for introspection, batching attacks, "
     "field-level auth bypass, and deeply nested query DoS (depth "
     "limit only -- no volumetric queries)."),
]


# R10 (Phase 4): per-worker (per-risk-type) timeouts, seconds.
# Mirrors discovery_validation.TASK_TIMEOUTS by design.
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
}
TASK_TIMEOUT_DEFAULT = 900

# Full list of risk type ids for quick membership checks
_ALL_RISK_IDS = frozenset(rid for rid, *_ in MANAGED_RISK_TYPES)


def managed_task_set(fp=None):
    """Return managed tasks filtered by app type when a fingerprint is given.

    Without a fingerprint every task is included (safe fallback for callers
    that have not run GATE 0 yet).  With a fingerprint the set is filtered
    to the app type's default_tasks list from APP_TYPE_PROFILES, so a PHP
    app does not get SPA-only tasks and vice versa.  Tasks in the
    fingerprint's new surface fields (graphql_endpoints, deserial_indicators,
    rce_param_hints) are always included regardless of app type — they were
    detected and must be tested.

    Each task carries its R10 per-worker timeout (seconds) — a worker that
    exceeds it is marked timed-out (terminal), never silently left running.
    The timeout map mirrors discovery_validation.TASK_TIMEOUTS by design;
    keep the values in sync.
    """
    # Determine which task ids to include
    if fp is not None:
        app_type = fp.get("app_type", "generic")
        profile = _sf.APP_TYPE_PROFILES.get(
            app_type, _sf.APP_TYPE_PROFILES["generic"])
        allowed = set(profile.get("default_tasks") or [])

        # Always add tasks for surfaces that GATE 0 explicitly detected
        surfaces = fp.get("surfaces") or {}
        if surfaces.get("graphql_endpoints"):
            allowed.add("graphql")
        if surfaces.get("deserial_indicators"):
            allowed.add("deserial")
        if surfaces.get("rce_param_hints"):
            allowed.add("rce")
        if surfaces.get("file_upload"):
            allowed.add("file-upload")
        if surfaces.get("xml_endpoints"):
            allowed.add("xxe")
        if surfaces.get("login_endpoints"):
            allowed.update({"auth", "account-enum", "default-creds"})
        if surfaces.get("api_endpoints"):
            allowed.update({"cors", "api-abuse", "nosqli"})

        # Keep only ids that exist in MANAGED_RISK_TYPES
        allowed &= _ALL_RISK_IDS
    else:
        # No fingerprint — include everything so callers never get an empty set
        allowed = _ALL_RISK_IDS

    return [{"id": "managed-%s" % rid, "risk_type": rid,
             "title": title, "tool": tool,
             "description": desc, "status": "pending",
             "kind": "managed",
             "timeout_seconds": TASK_TIMEOUTS.get(rid, TASK_TIMEOUT_DEFAULT)}
            for rid, title, tool, desc in MANAGED_RISK_TYPES
            if rid in allowed]


def plan_path(pipeline_dir, target: str) -> Path:
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("plan-%s.json" % _slug(target)))


def load_plan(pipeline_dir, target: str):
    """Persisted plan for a target, or None."""
    return _read_json(plan_path(pipeline_dir, target), None)


def _plan_tasks(plan):
    # A1 follow-up (2026-11-29 dry-run fix pass): the old one-liner
    # `managed or [] + guided or []` parsed as `managed or
    # ([] + guided) or []` (+ binds tighter than `or`), so whenever
    # managed tasks existed the guided tasks were silently dropped
    # from the count. Parenthesise explicitly: managed + guided.
    return (((plan or {}).get("managed_tasks") or [])
            + ((plan or {}).get("guided_tasks") or []))


def _derive_guided(graph, findings, validated, notes):
    """#6: guided tasks derived from the context graph, the findings
    and the validated findings. Pure (no I/O). Never invents an
    endpoint, finding or asset. Shared by generate_plan and
    refresh_guided_tasks (post-sweep refresh)."""
    guided = []
    # (a) Unexplored resources, grouped by first path segment.
    groups = {}
    for e in graph.get("endpoints", []) or []:
        url = e.get("url", "")
        linked = any(a.get("url") == url and a.get("findings")
                     for a in graph.get("assets", []) or [])
        if linked:
            continue
        path = e.get("path", "/") or "/"
        seg = path.strip("/").split("/")[0] if path.strip("/") else "(root)"
        groups.setdefault(seg, []).append(e)
    for seg, eps in sorted(groups.items()):
        prefix = "/%s" % seg if seg != "(root)" else "/"
        guided.append({
            "id": "guided-unexplored-%s" % re.sub(
                r"[^A-Za-z0-9]+", "-", seg).strip("-")[:40],
            "kind": "unexplored",
            "title": "Explore %s (%d live endpoints, no findings yet)"
                     % (prefix, len(eps)),
            "description": ("Live endpoints under %s have no finding "
                            "linked yet. Probe them (parameters, auth, "
                            "methods) and record what each one does."
                            % prefix),
            "refs": {"endpoints": [e["url"] for e in eps],
                     "findings": [], "assets": []},
            "status": "proposed",
            "timeout_seconds": TASK_TIMEOUT_DEFAULT,
            "source": "derived-from-context-graph"})
    # (b) Vulnerability chains: finding -> critical asset.
    critical = [a for a in graph.get("assets", []) or []
                if a.get("critical")]
    chain_n = 0
    for f in validated + [x for x in findings
                          if x not in validated]:
        furl = str(f.get("url") or f.get("target") or "")
        fpath = urllib.parse.urlsplit(furl).path or "/"
        for asset in critical:
            apath = asset.get("path", "/") or "/"
            # Segment-based common prefix (NOT character-based:
            # "apiary" must not chain to "api").
            _s1 = [s for s in fpath.strip("/").split("/") if s]
            _s2 = [s for s in apath.strip("/").split("/") if s]
            _shared_segs = []
            for _a, _b in zip(_s1, _s2):
                if _a == _b:
                    _shared_segs.append(_a)
                else:
                    break
            shared = "/".join(_shared_segs)
            if not shared and fpath != apath:
                continue
            chain_n += 1
            _first = shared.split("/")[0] if shared else None
            via = [a["id"] for a in graph.get("assets", []) or []
                   if _first and
                   (a["path"].strip("/").split("/") or [""])[0] == _first
                   and a["id"] != asset["id"]][:5]
            guided.append({
                "id": _guided_chain_id(
                f.get("finding", f.get("title", "?")),
                asset["id"]),
                "kind": "chain",
                "title": "Chain: %s -> %s"
                         % (f.get("finding", f.get("title", "?"))[:60],
                            asset["id"]),
                "description": ("Finding %r and critical asset %s "
                                "(%s, business impact %s) share the "
                                "path prefix /%s. Test whether the "
                                "finding is a step toward the asset."
                                % (f.get("finding", f.get("title", "?")),
                                   asset["id"], asset.get("kind"),
                                   asset.get("business_impact"),
                                   shared)),
                "refs": {"endpoints": [furl],
                         "findings": [f.get("finding",
                                          f.get("title", "?"))],
                         "assets": [asset["id"]]},
                "status": "proposed",
                "timeout_seconds": 1200,
                "source": "derived-from-context-graph"})
            if chain_n >= 50:
                notes.append("chain candidates capped at 50 -- "
                             "refine the plan after the first 50.")
                break
        if chain_n >= 50:
            break
    return guided


def generate_plan(pipeline_dir, target: str,
                  playbook: str = "verdict-standard"):
    """Generate the contextual test plan from the site fingerprint +
    context graph + threat model + discovered endpoints + validated findings.

    Brain-driven adaptive model (2026-12-03):
      * Loads the GATE 0 site fingerprint (site_fingerprint.py) first.
      * If fingerprint says no attack surface exists → returns an abort
        plan with the reason; no tasks are generated.
      * Managed tasks are enriched with concrete mcp_tool, surfaces, and
        skip_reason from the fingerprint (factual, never invented).
      * Tool recommendations from the fingerprint are attached to the plan
        so the brain knows exactly which tools to run and why.
      * Maintenance tools (prune_build_cache, disk_status) are hard-excluded
        from managed tasks at this level — not a convention, enforced in code.
      * Guided tasks are DERIVED, not invented: (a) unexplored resources;
        (b) vulnerability chains from the context graph.
      * Without a context graph, guided tasks are skipped (not an error).
    """
    pipeline_dir = Path(pipeline_dir)

    # --- GATE 0: load site fingerprint ---
    fp = _sf.load_fingerprint(pipeline_dir, target)
    fingerprint_summary = None
    tool_recommendations = []
    if fp is not None:
        fingerprint_summary = {
            "built_at": fp.get("built_at"),
            "app_type": fp.get("app_type"),
            "tech_stack": fp.get("tech_stack", []),
            "waf_detected": (fp.get("waf") or {}).get("detected", False),
            "depth_tier": fp.get("depth_tier"),
            "has_attack_surface": fp.get("has_attack_surface", True),
        }
        tool_recommendations = fp.get("tool_recommendations", [])

        # Abort condition: no attack surface found
        if not fp.get("has_attack_surface", True):
            return _sf.abort_plan(target, fp)

    graph = load_context_graph(pipeline_dir, target)
    model = load_threat_model(pipeline_dir, target)
    prev = load_plan(pipeline_dir, target)
    version = (prev or {}).get("version", 0) + 1
    findings = _findings_for_host(pipeline_dir, _host_of(target))
    validated = [f for f in findings
                 if str(f.get("poc_status", "")).lower() == "validated"]
    notes = []
    guided = []
    if graph is None:
        notes.append("no context graph for this target -- guided tasks "
                     "cannot be derived; build the context graph first. "
                     "Managed tasks below are the coverage floor.")
    else:
        guided = _derive_guided(graph, findings, validated, notes)
        if not guided:
            notes.append("no guided tasks derived: every live endpoint "
                         "already has a finding linked, or there are no "
                         "critical assets and no findings to chain.")

    # Build and enrich managed tasks — pass fp so the set is filtered
    # to this app type's default tasks + any surfaces GATE 0 detected.
    tasks = managed_task_set(fp)
    if fp is not None:
        tasks = _sf.enrich_managed_tasks(tasks, fp)
        # Note tasks that will be skipped
        skipped = [t["id"] for t in tasks if t.get("skip_reason")]
        if skipped:
            notes.append("tasks with no surface detected (re-evaluate "
                         "after recon): %s" % ", ".join(skipped))

    # 2026-12-06 DEPTH: attach the actually-discovered surface (crawl + Deep Eye
    # + surface catalog) and the concrete cross-user ID set to the tasks that
    # need them, so whichever executor runs works the REAL endpoints
    # (/accounts/1, doc_001..., /profile/update) instead of staying on the login
    # page (FORENSICS-2026-12-05-HUMANBANK). Factual only: paths/ids come from
    # what was crawled, never invented.
    try:
        smap = _sc.build_surface_map(pipeline_dir, target)
    except Exception as _smap_exc:
        smap = {}
        _degraded.note("context_planning surface map", _smap_exc)
    _eps = smap.get("endpoints") or []
    _ids = smap.get("id_patterns") or {}
    if _eps:
        # Concrete cross-user IDOR targets: the REAL per-id endpoint paths that
        # were crawled (e.g. /accounts/1, /docs/download/doc_001.pdf) -- taken
        # verbatim from the discovered surface so an executor can request each
        # one directly. Never reconstructed from id fragments (which would give
        # a wrong path like /doc/doc_001.pdf).
        # §3.1–3.2: also include paths with UUID path segments and paths where
        # the surface catalog recorded ID-like query params (user_id, account_id,
        # etc.). Cap raised 24→48 to support exhaustive enumeration (brief §3.4).
        _qip = smap.get("query_id_params") or {}
        _idor_targets = list(dict.fromkeys(
            [e for e in _eps
             if re.search(r"/\d+(/|$)|_\d{2,}\.|"
                          r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                          r"[0-9a-f]{4}-[0-9a-f]{12}(/|$)", e, re.I)]
            + list(_qip.keys())
        ))[:48]
        for _t in tasks:
            if _t.get("skip_reason"):
                continue
            _rid = _t.get("risk_type")
            if _rid in ("idor", "auth", "api-abuse", "business-logic"):
                # IDOR/auth tasks get the ID set + the resource paths.
                _seed = list(dict.fromkeys((_t.get("surfaces") or [])
                                           + _idor_targets
                                           + [e for e in _eps
                                              if "account" in e or "doc" in e
                                              or "profile" in e
                                              or "ticket" in e]))[:20]
                _t["surfaces"] = _seed
                _t["discovered_ids"] = _ids
            elif _rid in ("xss", "sqli", "ssti", "lfi", "path-traversal",
                          "file-upload", "xxe", "nosqli"):
                # Injection/upload tasks get the crawled form/endpoint list.
                _seed = list(dict.fromkeys((_t.get("surfaces") or [])
                                           + _eps))[:20]
                _t["surfaces"] = _seed
        # A dedicated cross-user IDOR guided task with CONCRETE refs (the real
        # /accounts/N and doc_NNN URLs), so the executor is told exactly which
        # object references to swap across roles -- the highest-value gap the
        # HumanBank run left untouched.
        if _idor_targets:
            _base = target.rstrip("/")
            guided = list(guided)
            guided.insert(0, {
                "id": "guided-cross-user-idor",
                "kind": "custom",
                "title": "Exhaustive cross-user IDOR on %d discovered object id(s)"
                         % len(_idor_targets),
                "description": (
                    "§3 IDOR enumeration (testing improvement brief): test EVERY "
                    "endpoint below — do NOT stop after the first hit. "
                    "For each endpoint: (1) request it as User A (owner) and record "
                    "the response; (2) request it as User B (non-owner) and compare. "
                    "A 200 with foreign data = validated IDOR. "
                    "Also test horizontal (same role, different user) AND vertical "
                    "(lower role, higher-privilege object). "
                    "Also test UI forms AND API endpoints for the same operation. "
                    "Query-param endpoints (%s): test with a foreign ID in the param. "
                    "Coverage rule: every endpoint must be tested and marked "
                    "tested/vulnerable/not-vulnerable — a single class finding "
                    "does NOT satisfy the full matrix. "
                    "Endpoints: %s"
                    % (", ".join(list(_qip.keys())[:5]) or "none found",
                       ", ".join(_idor_targets[:48]))),
                "mcp_tool": "deterministic_probe",
                "execution_mode": "sequential",
                "multi_user_required": True,
                "coverage_requirements": {
                    "must_test_all_endpoints": True,
                    "endpoint_count": len(_idor_targets),
                    "test_both_ui_and_api": True,
                    "roles_required": ["owner", "non-owner"],
                },
                "refs": {"endpoints": [_base + p for p in _idor_targets[:48]],
                         "findings": [], "assets": []},
                "status": "proposed",
                "timeout_seconds": 1800,
                "source": "discovered-surface-idor"})
        # Record the discovered surface on the plan so the console + tools see
        # exactly what was mapped.
        notes.append("discovered surface: %d endpoint(s), %d id group(s) "
                     "(%s) -- attached to the IDOR/injection tasks"
                     % (len(_eps), len(_ids),
                        ", ".join(sorted(_ids.keys()))[:120] or "none"))


    if fp is None:
        notes.append("no site fingerprint found -- run site_fingerprint "
                     "(GATE 0) first for tool-specific surface mapping. "
                     "Managed tasks use defaults without surface targeting.")

    cls = load_scope_classification(pipeline_dir, target)
    plan = {
        "version": version, "target": target,
        "playbook": playbook,
        "generated_at": _now(),
        "context_graph_version": (graph or {}).get("version"),
        "threat_model_version": (model or {}).get("version"),
        "threat_model_status": (model or {}).get("status",
                                                 "not-established"),
        "threat_hypotheses": len((model or {}).get("threats", []) or []),
        "scope_classification": (
            {d: e["classification"]
             for d, e in (cls or {}).get("domains", {}).items()}
            if cls else "not-established"),
        "fingerprint_summary": fingerprint_summary,
        "tool_recommendations": tool_recommendations,
        "managed_tasks": tasks,
        "guided_tasks": guided,
        "notes": notes,
    }
    path = plan_path(pipeline_dir, target)
    plan["saved_to"] = str(path) if _write_json(path, plan) else ""
    return plan


PLAN_TASK_STATUSES = ("pending", "in-progress", "done", "failed",
                      "skipped", "timed-out")
PLAN_TASK_TERMINAL = ("done", "failed", "skipped", "timed-out")


def check_plan_timeouts(pipeline_dir, target: str, now=None):
    """R10 (Phase 4): sweep in-progress plan tasks whose started_at
    + timeout_seconds has passed and mark them timed-out (terminal,
    with a history note). A timed-out task is never silently left
    running. Returns the list of task ids timed out in this sweep."""
    import time as _time
    pipeline_dir = Path(pipeline_dir)
    plan = load_plan(pipeline_dir, target)
    if plan is None:
        return []
    now = _time.time() if now is None else float(now)
    timed_out = []
    for t in _plan_tasks(plan):
        if t.get("status") != "in-progress":
            continue
        started = t.get("started_at") or ""
        if not started:
            continue
        try:
            start_ts = datetime.fromisoformat(
                str(started).replace("Z", "+00:00")).timestamp()
        except Exception as _exc:
            _degraded.note('context_planning', _exc)
            continue
        timeout = int(t.get("timeout_seconds") or TASK_TIMEOUT_DEFAULT)
        if now - start_ts <= timeout:
            continue
        t["status"] = "timed-out"
        t["updated_at"] = _now()
        t.setdefault("history", []).append({
            "ts": _now(),
            "note": ("timed out after %d s (limit %d s for this task)"
                     % (int(now - start_ts), timeout))})
        timed_out.append(t.get("id"))
    if timed_out:
        _write_json(plan_path(pipeline_dir, target), plan)
    return timed_out


def update_plan_task(pipeline_dir, target: str, task_id: str,
                     status: str, note: str = ""):
    """Update one plan task's status. Terminal states (done/failed/
    skipped/timed-out) cannot be re-opened; skipped requires a reason
    (the note). Moving to in-progress stamps started_at (the R10
    clock). Every call first sweeps for timed-out tasks, so a timed
    out task is surfaced even if nobody polls it. Returns (ok,
    task-or-reason)."""
    pipeline_dir = Path(pipeline_dir)
    status = (status or "").strip()
    if status not in PLAN_TASK_STATUSES:
        return False, ("status must be one of %s, got %r"
                       % (", ".join(PLAN_TASK_STATUSES), status))
    if status == "skipped" and not (note or "").strip():
        return False, ("skipped needs a reason -- pass it as note "
                       "(a skipped task with no reason is a silent "
                       "coverage cut)")
    plan = load_plan(pipeline_dir, target)
    if plan is None:
        return False, "no plan for this target -- generate it first"
    task = None
    for t in _plan_tasks(plan):
        if t.get("id") == task_id:
            task = t
            break
    if task is None:
        return False, "no task %r in the plan for this target" % task_id
    if task.get("status") in PLAN_TASK_TERMINAL:
        return False, ("task %s is %s (terminal) -- it cannot move to "
                       "%s. If the work really must re-run, add a new "
                       "guided task instead." % (task_id,
                                                task.get("status"),
                                                status))
    # R10: sweep for timed-out tasks before applying the update, so
    # a task that timed out is never silently moved to done.
    check_plan_timeouts(pipeline_dir, target)
    plan = load_plan(pipeline_dir, target)
    for t in _plan_tasks(plan):
        if t.get("id") == task_id:
            task = t
            break
    if task.get("status") in PLAN_TASK_TERMINAL:
        return False, ("task %s timed out while the update was in "
                       "flight -- it is %s (terminal)"
                       % (task_id, task.get("status")))
    task["status"] = status
    task["updated_at"] = _now()
    if status == "in-progress" and not task.get("started_at"):
        task["started_at"] = _now()
    if note:
        task.setdefault("history", []).append({"ts": _now(),
                                               "note": note})
    if _write_json(plan_path(pipeline_dir, target), plan):
        return True, task
    return False, "could not write the plan file"


def add_guided_task(pipeline_dir, target: str, title: str, kind: str,
                    refs, description: str = "",
                    timeout_seconds: int = 0):
    """Add a guided task to the plan. Every reference must cite a
    REAL graph node -- an endpoint URL in the context graph, a
    finding title in findings.json for this target, or an asset id
    in the graph -- otherwise the task is refused and the bad ref is
    named. Guided tasks evolve with responses; they never invent
    endpoints. timeout_seconds is the R10 per-worker timeout
    (60-7200 s; default TASK_TIMEOUT_DEFAULT)."""
    pipeline_dir = Path(pipeline_dir)
    kind = (kind or "").strip()
    if kind not in ("unexplored", "chain", "custom"):
        return False, ("kind must be unexplored, chain, or custom, got "
                       "%r" % kind)
    title = (title or "").strip()
    if not title:
        return False, "a guided task needs a title"
    plan = load_plan(pipeline_dir, target)
    if plan is None:
        return False, "no plan for this target -- generate it first"
    graph = load_context_graph(pipeline_dir, target)
    if graph is None:
        return False, ("no context graph for this target -- build it "
                       "first; guided tasks must cite real graph nodes")
    refs = refs or {}
    if isinstance(refs, str):
        try:
            refs = json.loads(refs)
        except Exception as exc:
            return False, "refs must be a JSON object: %s" % exc
    if not isinstance(refs, dict):
        return False, "refs must be an object with endpoints/findings/assets lists"
    graph_urls = {e.get("url") for e in graph.get("endpoints", []) or []}
    graph_urls |= {a.get("url") for a in graph.get("assets", []) or []}
    graph_assets = {a.get("id") for a in graph.get("assets", []) or []}
    finding_titles = {str(f.get("finding", f.get("title", "")))
                      for f in _findings_for_host(pipeline_dir,
                                                  _host_of(target))}
    for url in refs.get("endpoints", []) or []:
        if url not in graph_urls:
            return False, ("endpoint ref %r is not in the context graph "
                           "-- guided tasks must cite real endpoints "
                           "(build/refresh the graph first)" % url)
    for f in refs.get("findings", []) or []:
        if str(f) not in finding_titles:
            return False, ("finding ref %r is not a finding for this "
                           "target -- guided tasks must cite real "
                           "findings" % f)
    for a in refs.get("assets", []) or []:
        if a not in graph_assets:
            return False, ("asset ref %r is not in the context graph -- "
                           "guided tasks must cite real assets" % a)
    n = len(plan.get("guided_tasks", []) or []) + 1
    try:
        timeout = int(timeout_seconds or 0) or TASK_TIMEOUT_DEFAULT
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        timeout = TASK_TIMEOUT_DEFAULT
    if timeout < 60 or timeout > 7200:
        return False, ("timeout_seconds must be 60-7200, got %r"
                       % timeout_seconds)
    task = {"id": "guided-custom-%03d" % n, "kind": kind,
            "title": title,
            "description": description or "",
            "refs": {"endpoints": list(refs.get("endpoints", []) or []),
                     "findings": list(refs.get("findings", []) or []),
                     "assets": list(refs.get("assets", []) or [])},
            "status": "proposed",
            "timeout_seconds": timeout,
            "source": "console-added-guided-task",
            "created_at": _now()}
    plan.setdefault("guided_tasks", []).append(task)
    if _write_json(plan_path(pipeline_dir, target), plan):
        return True, task
    return False, "could not write the plan file"


# ---------------------------------------------------------------- playbooks + readiness

# Playbook registry (Perception model: a playbook is a reusable,
# versioned template -- objectives + agents + inputs + trigger).
# Verdict's playbooks are human-authored and versioned; unlike
# Microsoft's current release, Verdict CAN let the user define new
# ones (a Verdict advantage, not a gap) -- that is a later addition,
# not this phase.
PLAYBOOKS = {
    "verdict-standard": {
        "name": "verdict-standard",
        "version": "1.0",
        "description": ("The standard Verdict pipeline: A recon -> B "
                        "discovery -> C sweep -> D white-box -> E "
                        "validation -> F triage -> G fix-PR -> R report, "
                        "human-gated at every execution."),
        "stages": ["A", "B", "C", "D", "E", "F", "G", "R"],
        "required_inputs": ["target", "scope_authorization",
                            "tools_ready", "auth_status_known",
                            "auth_requirement_met", "playbook"],
    },
}

# Every MCP tool the readiness check expects (24 pre-Phase-3 + the
# 11 Phase 3 tools). The check counts @mcp.tool() in server.py and
# verifies each name is defined -- a run cannot start with a tool
# missing.
EXPECTED_TOOLS = [
    "verdict_status", "get_findings", "add_scope_target",
    "remove_scope_target", "redamon_recon", "deepeye_scan",
    "pentagi_sweep", "shannon_whitebox", "strix_validate",
    "redamon_triage", "redamon_fixpr", "triage_findings",
    "draft_fixpr", "hexstrike_tool", "deterministic_probe",
    "generate_report", "import_validated_findings",
    "redamon_recon_status", "mark_stage_done", "mark_stage_na",
    "disk_status", "prune_build_cache", "auth_verify", "auth_status",
    # Phase 3 (Context + planning):
    "build_context_graph", "generate_threat_model",
    "classify_scope_domain", "get_scope_classification",
    "generate_plan", "update_plan_task", "add_guided_task",
    "start_run", "get_session_record", "verify_domain",
    "record_session_event",
    # Phase 4 (Discovery + validation smarts):
    "audit_finding", "debate_finding", "prove_finding",
    "validate_finding", "deepeye_corroborate", "deepeye_corroborate_batch", "get_evidence_package", "dedup_findings",
    "record_personalization", "build_attack_paths",
    "prioritize_findings", "mint_collaborator_token",
    "collaborator_callbacks", "pause_run", "resume_run",
    "wait_for_stage_terminal", "cleanup_run", "dry_run",
    "run_config", "velocity_status",
    # Phase 5 (Fix loop + reporting):
    "revalidate_finding", "retest_previous_findings", "diff_scan",
    "build_fix_package", "record_shield", "retire_shield",
    "list_shields", "close_finding", "usage_dashboard",
    "end_of_run", "end_of_run_action", "record_reproduction",
    "mfa_submit_code", "gvm_solo",
]


def list_playbooks():
    """The playbook registry (name, version, stages, required inputs)."""
    return [{k: v[k] for k in ("name", "version", "description",
                              "stages", "required_inputs")}
            for v in PLAYBOOKS.values()]


def check_run_readiness(pipeline_dir, target: str,
                        playbook_name: str = "verdict-standard",
                        playbook_version: str = "") -> dict:
    """Playbook-input contract (Perception model): every run declares
    its required inputs up front; a run cannot start until all of
    them are satisfied. Checks, in order:

    target -- a target was named and parses to a host;
    scope_authorization -- scope.txt is non-empty and covers the
    target's host (the authorization record);
    tools_ready -- server.py compiles and registers every expected
    MCP tool (a run cannot start with a tool missing);
    auth_status_known -- auth_verify has been run for this target
    (the auth status is ESTABLISHED, even when the answer is "no
    credentials" -- the status must be known, not assumed);
    playbook -- the named playbook exists at the requested version
    ("" means latest).
    """
    pipeline_dir = Path(pipeline_dir)
    checks = []

    def _check(name, ok, detail):
        checks.append({"input": name,
                       "status": "pass" if ok else "fail",
                       "detail": detail})
        return ok

    host = _host_of(target)
    _check("target", bool(host),
           "target %r parses to host %r" % (target, host)
           if host else "no target named (or it has no host)")
    _check("scope_authorization",
           bool(host) and _scope_covers_host(pipeline_dir, host),
           ("target host %s is covered by scope.txt" % host
            if host and _scope_covers_host(pipeline_dir, host) else
            "scope.txt does not authorize this target -- add it via "
            "add_scope_target first (trainer names it, approves the "
            "proposal)"))
    # tools_ready: server.py must compile and register every tool.
    server_py = Path(__file__).resolve().parent / "server.py"
    tools_ok, tools_detail = False, ""
    try:
        import py_compile
        py_compile.compile(str(server_py), doraise=True)
        src = server_py.read_text(encoding="utf-8")
        n_tools = len(re.findall(r"@mcp\.tool\(\)", src))
        missing = [t for t in EXPECTED_TOOLS
                   if not re.search(r"^def %s\(" % re.escape(t), src,
                                   re.MULTILINE)]
        tools_ok = (n_tools == len(EXPECTED_TOOLS) and not missing)
        tools_detail = ("%d MCP tools registered, all %d expected "
                        "present" % (n_tools, len(EXPECTED_TOOLS))
                        if tools_ok else
                        "%d MCP tools registered (expected %d); missing: "
                        "%s" % (n_tools, len(EXPECTED_TOOLS),
                                ", ".join(missing) or "none"))
    except Exception as exc:
        tools_detail = "server.py does not compile: %s" % exc
    _check("tools_ready", tools_ok, tools_detail)
    verification = _read_json(
        pipeline_dir / RUNS_DIRNAME / AUTH_VERIFICATION_FILE, {})
    auth_known = _slug(target) in verification
    _check("auth_status_known", auth_known,
           ("auth_verify has been run for this target (status "
            "established)" if auth_known else
            "auth_verify has not been run for this target -- run it "
            "first, even when the answer is 'no credentials' (the "
            "status must be established, not assumed)"))
    # auth_requirement_met (plan: Auth gate A2, 2026-11-29): when the TARGET
    # requires Basic Auth and it is not satisfied (Failed: no credentials or
    # rejected; Unverified; or no basic state recorded), the run does not start.
    # A target that does not challenge, or whose credentials succeed, passes.
    _vrec = verification.get(_slug(target), {}) if isinstance(verification, dict) else {}
    _bstate = (_vrec.get("states") or {}).get("basic") if auth_known else None
    _breason = (_vrec.get("reasons") or {}).get("basic", "")
    if not auth_known:
        _check("auth_requirement_met", False,
               "auth status not established yet -- run auth_verify first")
    elif _bstate in ("Success", "Not required"):
        _check("auth_requirement_met", True,
               "target basic-auth requirement met (%s)" % _bstate)
    elif _bstate is None:
        _check("auth_requirement_met", False,
               "no basic-auth state recorded for this target -- re-run "
               "auth_verify (the target's Basic challenge is not known)")
    else:
        _check("auth_requirement_met", False,
               "target basic-auth requirement NOT met (%s%s) -- authenticated "
               "stages would refuse; supply the credentials, then re-run "
               "auth_verify" % (_bstate, (": " + _breason) if _breason else ""))
    pb = PLAYBOOKS.get(playbook_name or "")
    pb_ok = pb is not None and (
        not playbook_version or
        playbook_version == pb["version"])
    _check("playbook", bool(pb_ok),
           ("playbook %s v%s" % (playbook_name,
                                 pb["version"] if pb else "?")
            if pb_ok else
            "unknown playbook %r (or version %r is not %s)"
            % (playbook_name, playbook_version,
               pb["version"] if pb else "known")))
    _contract = check_playbook_contract(playbook_name)
    _check("playbook_contract", _contract["ok"], _contract["detail"])
    missing = [c["input"] for c in checks if c["status"] == "fail"]
    return {"ready": not missing, "checks": checks,
            "missing": missing,
            "playbook": playbook_name,
            "playbook_version": (pb or {}).get("version", "")}


# ---------------------------------------------------------------- immutable session record

def _session_file(pipeline_dir, session_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:120]
    return Path(pipeline_dir) / RUNS_DIRNAME / ("session-%s.json" % safe)


def _head_file(pipeline_dir, session_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:120]
    return Path(pipeline_dir) / RUNS_DIRNAME / ("session-%s.head.json" % safe)


def _write_session(pipeline_dir, session_id: str, session: dict) -> bool:
    """Atomic session write + head anchor (#16). The record goes to a temp
    file that is os.replace'd into place, so a crash cannot leave a half-
    written record; then the anchor {events, head_hash} is replaced the
    same way. verify_session_record checks the record against the anchor,
    so a truncated tail or a wholesale re-hashed rewrite no longer
    verifies. A crash between the two writes shows as an anchor mismatch
    (fails closed, never silently passes). Never raises."""
    events = session.get("events", []) or []
    anchor = {"session_id": session_id, "events": len(events),
              "head_hash": events[-1]["hash"] if events else "0" * 64,
              "anchored_at": _now()}
    try:
        for dest, payload in ((_session_file(pipeline_dir, session_id), session),
                              (_head_file(pipeline_dir, session_id), anchor)):
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(dest.name + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, dest)
        return True
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        return False


def _current_session_file(pipeline_dir) -> Path:
    return Path(pipeline_dir) / RUNS_DIRNAME / "current-session.json"


def _event_hash(prev_hash: str, event: dict) -> str:
    """sha256(prev_hash + canonical event JSON). The hash chain is
    what makes the record append-only in a verifiable sense: any
    later edit to any event changes its hash and breaks every hash
    after it."""
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")
                         ).hexdigest()


def _append_event_to_session(session: dict, event_type: str,
                             summary: str, actor: str = "mcp",
                             stage: str = "", tool: str = "",
                             details=None) -> dict:
    """Append one event to a session dict (in memory). Returns the
    session dict. The event carries its sequence number and its hash
    chained to the previous event."""
    events = session.setdefault("events", [])
    prev_hash = events[-1]["hash"] if events else "0" * 64
    event = {"seq": len(events) + 1, "ts": _now(),
             "type": event_type, "actor": actor,
             "stage": stage or "", "tool": tool or "",
             "summary": summary or "",
             "details": details or {},
             "prev_hash": prev_hash}
    event["hash"] = _event_hash(prev_hash, event)
    events.append(event)
    session["updated_at"] = _now()
    return session


def create_session(pipeline_dir, target: str, playbook: str,
                   playbook_version: str, readiness: dict) -> dict:
    """Create a run's session record and make it current. Returns
    the session dict (with saved_to)."""
    pipeline_dir = Path(pipeline_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    rand = os.urandom(2).hex()
    session_id = "%s-%s-%s" % (_slug(target), stamp, rand)
    session = {
        "session_id": session_id, "target": target,
        "playbook": playbook, "playbook_version": playbook_version,
        "created_at": _now(), "updated_at": _now(),
        "status": "active", "version": 1,
        "readiness": {"ready": readiness.get("ready"),
                      "missing": readiness.get("missing", [])},
        "events": [],
    }
    _append_event_to_session(
        session, "run-started",
        "Run started: target %s, playbook %s v%s (readiness: %s)"
        % (target, playbook, playbook_version,
           "ready" if readiness.get("ready") else
           "missing: %s" % ", ".join(readiness.get("missing", []))),
        actor="mcp", details={"readiness": readiness})
    _write_session(pipeline_dir, session_id, session)
    _write_json(_current_session_file(pipeline_dir),
                {"session_id": session_id, "target": target,
                 "started_at": session["created_at"]})
    session["saved_to"] = str(_session_file(pipeline_dir, session_id))
    return session


def load_session(pipeline_dir, session_id: str):
    """A session record, or None."""
    if not session_id:
        return None
    return _read_json(_session_file(pipeline_dir, session_id), None)


def current_session(pipeline_dir):
    """The current session pointer ({session_id, target}), or None."""
    return _read_json(_current_session_file(pipeline_dir), None)


def append_session_event(pipeline_dir, session_id: str,
                         event_type: str, summary: str,
                         actor: str = "mcp", stage: str = "",
                         tool: str = "", details=None):
    """Append one event to a session record. Returns (ok, reason).
    Never raises. Refuses when the session does not exist or is
    sealed -- the record is append-only, and a sealed record takes
    no more events."""
    pipeline_dir = Path(pipeline_dir)
    session = load_session(pipeline_dir, session_id)
    if session is None:
        return False, "no session %r" % session_id
    if session.get("status") == "sealed":
        return False, "session %s is sealed -- it takes no more events" % session_id
    _append_event_to_session(session, event_type, summary,
                            actor=actor, stage=stage, tool=tool,
                            details=details)
    if _write_session(pipeline_dir, session_id, session):
        return True, ""
    return False, "could not write the session file"


def append_session_event_current(pipeline_dir, event_type: str,
                                 summary: str, actor: str = "mcp",
                                 stage: str = "", tool: str = "",
                                 details=None) -> bool:
    """Append an event to the CURRENT session, if one exists. False
    when there is no current session (not an error -- runs predate
    sessions) or the append failed. Never raises: the session record
    must never break a tool call."""
    try:
        cur = current_session(pipeline_dir)
        if not cur or not cur.get("session_id"):
            return False
        ok, _ = append_session_event(
            pipeline_dir, cur["session_id"], event_type, summary,
            actor=actor, stage=stage, tool=tool, details=details)
        return ok
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        return False


def verify_session_record(pipeline_dir, session_id: str) -> dict:
    """Verify a session record: sequence numbers contiguous from 1,
    timestamps non-decreasing, hash chain intact. Any tampering with
    any event breaks the chain at that event. Returns
    {valid, events, reason}."""
    session = load_session(pipeline_dir, session_id)
    if session is None:
        return {"valid": False, "events": 0,
                "reason": "no session %r" % session_id}
    events = session.get("events", []) or []
    prev_hash = "0" * 64
    prev_ts = ""
    for i, ev in enumerate(events):
        if ev.get("seq") != i + 1:
            return {"valid": False, "events": len(events),
                    "reason": "sequence break at event %d (expected "
                              "seq %d, got %r)"
                              % (i, i + 1, ev.get("seq"))}
        if prev_ts and ev.get("ts", "") < prev_ts:
            return {"valid": False, "events": len(events),
                    "reason": "timestamps decrease at seq %d" % (i + 1)}
        prev_ts = ev.get("ts", "")
        if ev.get("prev_hash") != prev_hash:
            return {"valid": False, "events": len(events),
                    "reason": "hash chain break at seq %d (prev_hash "
                              "mismatch -- the record was edited)"
                              % (i + 1)}
        ev_no_hash = {k: v for k, v in ev.items() if k != "hash"}
        if ev.get("hash") != _event_hash(prev_hash, ev_no_hash):
            return {"valid": False, "events": len(events),
                    "reason": "hash mismatch at seq %d (event content "
                              "was edited after it was written)"
                              % (i + 1)}
        prev_hash = ev["hash"]
    anchor = _read_json(_head_file(pipeline_dir, session_id), None)
    if not isinstance(anchor, dict):
        return {"valid": True, "events": len(events), "anchored": False,
                "reason": ("hash chain intact (%d events); no head anchor "
                          "(record predates the anchor)" % len(events))}
    if anchor.get("events") != len(events) or \
            anchor.get("head_hash") != prev_hash:
        return {"valid": False, "events": len(events), "anchored": True,
                "reason": ("head anchor mismatch: the record has %d events "
                          "ending %s..., the anchor says %s events ending "
                          "%s... -- events were removed, appended outside the "
                          "MCP, or the record was rewritten (an interrupted "
                          "write also shows here)"
                          % (len(events), prev_hash[:12],
                             anchor.get("events"),
                             str(anchor.get("head_hash", ""))[:12]))}
    return {"valid": True, "events": len(events), "anchored": True,
            "reason": "hash chain intact (%d events), matches head anchor"
                      % len(events)}


def seal_session(pipeline_dir, session_id: str, reason: str):
    """Seal a session: append the final session-sealed event, then
    mark it sealed. Further appends are refused. Returns
    (ok, reason)."""
    pipeline_dir = Path(pipeline_dir)
    session = load_session(pipeline_dir, session_id)
    if session is None:
        return False, "no session %r" % session_id
    if session.get("status") == "sealed":
        return True, "already sealed"
    _append_event_to_session(session, "session-sealed",
                            "Session sealed: %s" % (reason or ""),
                            actor="mcp",
                            details={"reason": reason or ""})
    session["status"] = "sealed"
    session["sealed_at"] = _now()
    if not _write_session(pipeline_dir, session_id, session):
        return False, "could not write the session file"
    cur = current_session(pipeline_dir)
    if cur and cur.get("session_id") == session_id:
        try:
            _current_session_file(pipeline_dir).unlink()
        except Exception as _exc:
            _degraded.note('context_planning', _exc)
            pass
    return True, ""


def seal_current_session(pipeline_dir, reason: str) -> bool:
    """Seal the current session, if one exists. Best-effort, never
    raises (a scope replace must never fail because the session
    record could not be sealed)."""
    try:
        cur = current_session(pipeline_dir)
        if not cur or not cur.get("session_id"):
            return False
        ok, _ = seal_session(pipeline_dir, cur["session_id"], reason)
        return ok
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        return False


# ---------------------------------------------------------------- R4 pause/resume
# A run can be paused after preflight and resumed within 7 days with
# the SAME run ID and version+1 (AWS model). Pausing writes a
# checkpoint (stage snapshot + plan version + findings count); a
# resume refuses when the checkpoint no longer matches (the run's
# state changed while paused -- e.g. stages were reset by a scope
# replace). A paused session still takes session events (the pause
# and resume themselves are recorded); a sealed session takes none.
RESUME_WINDOW_SECONDS = 7 * 24 * 3600


def checkpoint_path(pipeline_dir, session_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:120]
    return (Path(pipeline_dir) / RUNS_DIRNAME /
            ("checkpoint-%s.json" % safe))


def _stage_snapshot(pipeline_dir):
    """The current stage state as a plain snapshot (gate status +
    honest run state per stage), or {} when unreadable."""
    try:
        data = _read_json(Path(pipeline_dir) / "stages_state.json", {})
        stages = (data or {}).get("stages", {}) or {}
        return {s: {"status": (e or {}).get("status"),
                    "run_status": (e or {}).get("run_status")}
                for s, e in stages.items()}
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        return {}


def checkpoint_session(pipeline_dir, session_id: str) -> dict:
    """Write the checkpoint for a session: stage snapshot + plan
    version + findings count + session version. Returns the
    checkpoint dict (with saved_to)."""
    pipeline_dir = Path(pipeline_dir)
    session = load_session(pipeline_dir, session_id)
    target = (session or {}).get("target", "")
    plan = load_plan(pipeline_dir, target) if target else None
    findings = _findings_for_host(pipeline_dir, _host_of(target)) \
        if target else []
    checkpoint = {
        "session_id": session_id, "target": target,
        "version": (session or {}).get("version", 1),
        "created_at": _now(),
        "stages": _stage_snapshot(pipeline_dir),
        "plan_version": (plan or {}).get("version"),
        "findings_count": len(findings),
        "scope": _load_scope_entries(pipeline_dir),
    }
    # saved_to is set BEFORE the write, so the persisted checkpoint
    # carries its own pointer (a write-then-set order would leave
    # the file without saved_to).
    saved_to = str(checkpoint_path(pipeline_dir, session_id))
    checkpoint["saved_to"] = saved_to
    if not _write_json(checkpoint_path(pipeline_dir, session_id),
                       checkpoint):
        checkpoint["saved_to"] = ""
    return checkpoint


def load_checkpoint(pipeline_dir, session_id: str):
    return _read_json(checkpoint_path(pipeline_dir, session_id), None)


def pause_session(pipeline_dir, session_id: str):
    """Pause a run: only an ACTIVE session can pause. Writes the
    checkpoint, appends the run-paused event, sets status paused.
    Returns (ok, session-or-reason)."""
    pipeline_dir = Path(pipeline_dir)
    session = load_session(pipeline_dir, session_id)
    if session is None:
        return False, "no session %r" % session_id
    if session.get("status") == "sealed":
        return False, "session %s is sealed -- it cannot pause" % session_id
    if session.get("status") == "paused":
        return False, "session %s is already paused" % session_id
    checkpoint = checkpoint_session(pipeline_dir, session_id)
    session["status"] = "paused"
    session["paused_at"] = _now()
    session["checkpoint"] = checkpoint.get("saved_to", "")
    _append_event_to_session(
        session, "run-paused",
        "Run paused (checkpoint: %d stages snapshotted, plan v%s, "
        "%d findings)"
        % (len(checkpoint.get("stages", {})),
           checkpoint.get("plan_version"),
           checkpoint.get("findings_count", 0)),
        actor="mcp",
        details={"checkpoint": checkpoint.get("saved_to", "")})
    if not _write_session(pipeline_dir, session_id, session):
        return False, "could not write the session file"
    return True, session


def resume_session(pipeline_dir, session_id: str, mode: str = "same",
                   overrides=None):
    """Resume a paused run: same run ID, version+1. Modes (AWS):
    same (resume as-is), current (re-read the current config --
    recorded, the console applies it), overrides (record the
    override JSON -- e.g. budget_requests -- in the session; the
    console applies it; the MCP never applies credential overrides
    itself). Refuses when the session is not paused, when the
    7-day window has passed, or when the checkpoint no longer
    matches the current stage state. Returns
    (ok, session-or-reason)."""
    pipeline_dir = Path(pipeline_dir)
    mode = (mode or "same").strip()
    if mode not in ("same", "current", "overrides"):
        return False, ("mode must be same, current or overrides, got "
                       "%r" % mode)
    session = load_session(pipeline_dir, session_id)
    if session is None:
        return False, "no session %r" % session_id
    if session.get("status") == "sealed":
        return False, "session %s is sealed -- it cannot resume" % session_id
    if session.get("status") != "paused":
        return False, ("session %s is %s -- only a paused session can "
                       "resume" % (session_id, session.get("status")))
    paused_at = session.get("paused_at") or ""
    try:
        paused_ts = datetime.fromisoformat(
            str(paused_at).replace("Z", "+00:00")).timestamp()
    except Exception as _exc:
        _degraded.note('context_planning', _exc)
        paused_ts = 0.0
    if time.time() - paused_ts > RESUME_WINDOW_SECONDS:
        return False, ("the 7-day resume window has passed (paused at "
                       "%s) -- start a new run instead" % paused_at)
    checkpoint = load_checkpoint(pipeline_dir, session_id)
    if checkpoint is not None:
        now_stages = _stage_snapshot(pipeline_dir)
        for s, snap in (checkpoint.get("stages") or {}).items():
            cur = now_stages.get(s)
            if cur is None or cur.get("status") != snap.get("status"):
                return False, ("checkpoint mismatch: stage %s was %s "
                               "at pause and is %s now -- the run's "
                               "state changed while paused (e.g. a "
                               "scope replace reset the stages); "
                               "resume is refused, start a new run"
                               % (s, snap.get("status"),
                                  (cur or {}).get("status")))
    session["version"] = int(session.get("version", 1)) + 1
    session["status"] = "active"
    session["resumed_at"] = _now()
    session["resume_mode"] = mode
    if mode == "overrides":
        if not isinstance(overrides, dict):
            return False, "overrides mode needs a JSON object of overrides"
        session["resume_overrides"] = overrides
    _append_event_to_session(
        session, "run-resumed",
        "Run resumed (same run ID, version %d, mode %s)"
        % (session["version"], mode),
        actor="mcp",
        details={"mode": mode,
                 "overrides": overrides if mode == "overrides" else {}})
    if not _write_session(pipeline_dir, session_id, session):
        return False, "could not write the session file"
    return True, session


# ==================================================================
# WS-CONTEXT additions (2026-11-29): mechanisms #1 graph schema,
# #6 guided refresh, #7 STRIDE from code, #15 per-stage playbook
# contract, #18 least-privilege stage identity, #22 threat-intel
# converter. Bookkeeping or local read-only analysis only: nothing
# here sends traffic, writes scope.txt / stages_state.json /
# findings.json, or stores secret values.
# ==================================================================

GRAPH_SCHEMA = "verdict.context/1"


def _ingest_openapi(spec, target: str):
    """Documented endpoints from an OpenAPI 3.x or Swagger 2.0 dict.
    Nothing is fetched and no server is invented: the base URL is the
    target's own scheme + host. Returns (endpoints, note)."""
    if spec is None:
        return [], None
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return [], ("openapi refused: not an OpenAPI/Swagger document "
                    "with a 'paths' object")
    if not (spec.get("openapi") or spec.get("swagger")):
        return [], "openapi refused: missing 'openapi' or 'swagger' key"
    parts = urllib.parse.urlsplit(target)
    base = "%s://%s" % (parts.scheme or "http", parts.netloc)
    global_sec = bool(spec.get("security"))
    out = []
    for path, item in spec["paths"].items():
        if not isinstance(item, dict) or not str(path).startswith("/"):
            continue
        for m in ("get", "post", "put", "patch", "delete", "head",
                  "options"):
            op = item.get(m)
            if not isinstance(op, dict):
                continue
            if "security" in op:
                sec = bool(op.get("security"))
            else:
                sec = global_sec
            out.append({"url": base + path, "path": path,
                        "method": m.upper(), "status": None,
                        "source": "openapi", "live": False,
                        "security_required": sec})
            if len(out) >= 2000:
                break
    return out, ("openapi: %d operation(s) ingested from the supplied "
                 "document (documented, not probed)" % len(out))


def _derive_trust_boundaries(graph: dict) -> list:
    """Trust boundaries inferred from the graph itself. Each one names
    its evidence; the auth boundary is always marked inferred."""
    tbs = []
    host = graph.get("host") or graph.get("target") or ""
    eps = graph.get("endpoints") or []
    if eps:
        tbs.append({"id": "tb-internet-edge",
                    "name": "internet -> %s" % host,
                    "kind": "network", "inferred": False,
                    "evidence": ["%d endpoint(s) in the graph" % len(eps)]})
    chains = graph.get("identity_chains") or []
    if chains:
        tbs.append({"id": "tb-auth",
                    "name": "anonymous -> authenticated",
                    "kind": "authentication", "inferred": True,
                    "evidence": ["%d login-protects link(s) "
                                 "(identity_chains)" % len(chains)]})
    return tbs


def _derive_data_flows(graph: dict) -> list:
    """Data flows the graph supports: login credential flow to the
    protected assets, and untrusted request bodies into write
    endpoints. Nothing beyond what the graph records."""
    flows = []
    for c in graph.get("identity_chains") or []:
        flows.append({"from": c.get("from"), "to": c.get("to"),
                      "carries": "session credential (cookie/bearer)",
                      "kind": "login-protects",
                      "source": "identity_chains"})
    for e in graph.get("endpoints") or []:
        method = str(e.get("method", "GET")).upper()
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            flows.append({"from": "client", "to": e.get("url"),
                          "carries": "request body (untrusted input)",
                          "kind": "input",
                          "source": e.get("source", "liveness")})
    return flows


def _owners_from(repo_info):
    """Owners come only from the supplied repo_info. Never guessed."""
    owners = []
    if isinstance(repo_info, dict):
        for o in repo_info.get("owners", []) or []:
            if isinstance(o, dict) and o.get("name"):
                owners.append({"name": str(o["name"]),
                               "scope": str(o.get("scope", "") or ""),
                               "source": "repo_info"})
    note = None
    if not owners:
        note = ("no owners supplied (repo_info.owners) -- owners is "
                "empty, not guessed")
    return owners, note


# ---------------------------------------------------------------- #6

def _guided_chain_id(finding_title: str, asset_id: str) -> str:
    """Content-hashed id: a sequential id (guided-chain-001...) would
    collide with an earlier plan's chain after a refresh and silently
    drop a new candidate. The hash depends only on the pair."""
    raw = "%s|%s" % (finding_title, asset_id)
    return "guided-chain-" + hashlib.sha256(
        raw.encode("utf-8")).hexdigest()[:12]


def refresh_guided_tasks(pipeline_dir, target: str) -> dict:
    """#6 managed-then-guided, after the sweep: re-derive the guided
    tasks from the CURRENT context graph and findings, and ADD only the
    candidates whose id is not yet in the plan. Existing tasks keep
    their status and wording; nothing is removed. Bookkeeping only --
    no traffic, no approval needed. Never invents a reference: the
    derivation is the same pure function generate_plan uses."""
    pipeline_dir = Path(pipeline_dir)
    plan = load_plan(pipeline_dir, target)
    if not plan:
        return {"status": "not-established", "added": 0,
                "reason": "no plan for this target -- generate_plan first"}
    graph = load_context_graph(pipeline_dir, target)
    if graph is None:
        return {"status": "not-established", "added": 0,
                "reason": ("no context graph -- build_context_graph first; "
                           "no guided task is invented")}
    findings = _findings_for_host(pipeline_dir, _host_of(target))
    validated = [f for f in findings
                 if str(f.get("poc_status", "")).lower() == "validated"]
    notes = []
    candidates = _derive_guided(graph, findings, validated, notes)
    existing = {t.get("id") for t in plan.get("guided_tasks", []) or []}
    added = [t for t in candidates if t.get("id") not in existing]
    if added:
        plan.setdefault("guided_tasks", []).extend(added)
        plan["refreshed_at"] = _now()
        plan["guided_refresh_count"] = (
            int(plan.get("guided_refresh_count", 0) or 0) + 1)
        plan.setdefault("notes", []).append(
            "guided refresh at %s added %d task(s)"
            % (plan["refreshed_at"], len(added)))
        if not _write_json(plan_path(pipeline_dir, target), plan):
            return {"status": "error", "added": 0,
                    "reason": "could not write the plan file"}
    return {"status": "ok", "added": len(added),
            "ids_added": [t["id"] for t in added],
            "total_guided": len(plan.get("guided_tasks", []) or []),
            "notes": notes}


# ---------------------------------------------------------------- #7

CODE_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__",
                  "dist", "build", ".tox", ".mypy_cache"}
CODE_SKIP_NAME_RE = re.compile(
    r"(^\.env|\.(pem|key|p12|pfx|crt|jks)$|secret|credential|password)",
    re.I)
CODE_SOURCE_EXTS = (".py", ".js", ".ts", ".java", ".go", ".rb", ".php")
CODE_MAX_FILES = 2000
CODE_MAX_BYTES = 512 * 1024
CODE_MAX_ROUTES = 500
CODE_ROUTE_PATTERNS = [
    ("flask-fastapi", re.compile(
        r"@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete)"
        r"\(\s*['\"]([^'\"]+)['\"]")),
    ("express", re.compile(
        r"\b(?:app|router)\.(?:get|post|put|patch|delete|all)"
        r"\(\s*['\"]([^'\"]+)['\"]")),
    ("spring", re.compile(
        r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\(\s*"
        r"(?:value\s*=\s*)?['\"]([^'\"]+)['\"]")),
    ("django", re.compile(
        r"\b(?:re_)?path\(\s*r?['\"]([^'\"]*)['\"]")),
]
CODE_AUTH_RE = re.compile(
    r"login_required|requires_auth|passport\.authenticate|"
    r"@PreAuthorize|verify_jwt|verify_token|isAuthenticated\(|"
    r"@auth_required")
CODE_DATA_RE = re.compile(
    r"sqlite3\.connect|psycopg2?\.connect|pymongo\.MongoClient|"
    r"mysql\.connector|sequelize|typeorm|create_engine\(")


def scan_code_components(code_path) -> dict:
    """#7 STRIDE from code: a read-only static scan of a local source
    tree for declared routes, auth checks and data-store access.
    Output holds names, relative paths and line numbers only -- never
    file contents, connection strings, or secret-looking files (skipped
    by name). Symlinks that resolve outside the root are skipped; the
    scan never follows directory symlinks. Returns
    {status, reason, components, trust_boundaries, data_flows, routes,
     files_scanned}. status is "refused" for a bad path and
    "not-established" when no source files are found."""
    empty = {"components": [], "trust_boundaries": [], "data_flows": [],
             "routes": 0, "files_scanned": 0}
    try:
        root = Path(str(code_path)).expanduser().resolve()
    except Exception as exc:
        return dict(empty, status="refused",
                    reason="bad code path (%s)" % type(exc).__name__)
    if not root.is_dir():
        return dict(empty, status="refused",
                    reason="code path is not an existing directory")
    routes, auth_sites, data_sites = [], [], []
    files = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in CODE_SKIP_DIRS]
        for fn in sorted(filenames):
            if files >= CODE_MAX_FILES:
                break
            if CODE_SKIP_NAME_RE.search(fn):
                continue
            if not fn.endswith(CODE_SOURCE_EXTS):
                continue
            p = Path(dirpath) / fn
            try:
                if p.is_symlink():
                    continue
                real = p.resolve()
                try:
                    rel = str(real.relative_to(root))
                except ValueError:
                    continue
                if real.stat().st_size > CODE_MAX_BYTES:
                    continue
                text = real.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            files += 1
            for ln, line in enumerate(text.splitlines(), 1):
                for fw, rx in CODE_ROUTE_PATTERNS:
                    if fw == "django" and fn != "urls.py":
                        continue
                    m = rx.search(line)
                    if m and len(routes) < CODE_MAX_ROUTES:
                        routes.append({"framework": fw, "route": m.group(1),
                                       "file": rel, "line": ln})
                if CODE_AUTH_RE.search(line):
                    auth_sites.append({"file": rel, "line": ln})
                if CODE_DATA_RE.search(line):
                    data_sites.append({"file": rel, "line": ln})
    if files == 0:
        return dict(empty, status="not-established",
                    reason="no source files found under the code path")
    by_seg = {}
    for r in routes:
        seg = r["route"].strip("/").split("/")[0] if r["route"].strip("/") \
            else "(root)"
        by_seg.setdefault(seg, []).append(r)
    comps = []
    for seg, rs in sorted(by_seg.items()):
        name = "/%s" % seg if seg != "(root)" else "/"
        comps.append({"name": name, "kind": "api",
                      "description": ("%d route(s) declared in code, e.g. "
                                      "%s (%s:%d)" % (len(rs), rs[0]["route"],
                                                      rs[0]["file"],
                                                      rs[0]["line"])),
                      "source": "code"})
    if auth_sites:
        a = auth_sites[0]
        comps.append({"name": "auth-checks", "kind": "authentication",
                      "description": ("%d auth check site(s) in code, first "
                                      "at %s:%d" % (len(auth_sites), a["file"],
                                                    a["line"])),
                      "source": "code"})
    if data_sites:
        d = data_sites[0]
        comps.append({"name": "datastore-access", "kind": "data-store",
                      "description": ("%d data-store access site(s), first "
                                      "at %s:%d" % (len(data_sites), d["file"],
                                                    d["line"])),
                      "source": "code"})
    tbs = []
    if routes and auth_sites:
        tbs.append({"name": "anonymous -> authenticated",
                    "description": ("auth checks found in code; inferred "
                                    "from code -- verify at runtime")})
    flows = [{"from": "client", "to": c["name"],
              "description": "HTTP requests to routes declared in code"}
             for c in comps if c["kind"] == "api"]
    if data_sites:
        flows.append({"from": "api", "to": "datastore-access",
                      "description": "application reads/writes the data "
                                     "store"})
    return {"status": "ok", "reason": "", "components": comps,
            "trust_boundaries": tbs, "data_flows": flows,
            "routes": len(routes), "files_scanned": files}


def _merge_code_into_docs(docs, scan: dict) -> dict:
    """Fold a code scan into the docs dict generate_threat_model takes."""
    merged = dict(docs) if isinstance(docs, dict) else {}
    for key, add in (("components", scan.get("components", [])),
                     ("trust_boundaries", scan.get("trust_boundaries", [])),
                     ("data_flows", scan.get("data_flows", []))):
        merged[key] = list(merged.get(key, []) or []) + list(add or [])
    return merged


# ---------------------------------------------------------------- #18

# Least-privilege identity per stage (#18): each stage declares the
# action classes it may perform. A stage asking for anything outside
# its declaration fails closed with a named code. Actions:
#   probe:read     GET/HEAD-style requests to the target
#   probe:payload  requests carrying test payloads (fuzzing)
#   probe:poc      minimal proof-of-exploit requests (E only)
#   tool:run       running a scanner/tool binary against the target
#   source:read    reading the local source tree (D only)
#   state:run      writing the run / stage bookkeeping
#   state:findings writing candidate or validated findings
#   repo:write-draft  writing a fix draft to the local tree (G)
#   pr:open-draft  opening a draft PR (G; human merges)
#   report:write   writing the report file (R)
STAGE_CAPABILITIES = {
    "A": ("probe:read", "state:run"),
    "B": ("probe:read", "probe:payload", "state:run", "state:findings"),
    "C": ("probe:read", "probe:payload", "tool:run", "state:run",
          "state:findings"),
    "D": ("source:read", "probe:read", "probe:poc", "state:run"),
    "E": ("probe:read", "probe:poc", "state:findings", "state:run"),
    "F": ("state:findings", "state:run"),
    "G": ("state:run", "repo:write-draft", "pr:open-draft"),
    "R": ("state:run", "report:write"),
}


def check_stage_capability(stage, action) -> dict:
    """Allowed only when the stage declares the action class. Never
    raises. Named codes: ok / capability-exceeded / unknown-stage /
    unknown-action."""
    s = str(stage or "").strip().upper()
    a = str(action or "").strip()
    known_actions = {x for caps in STAGE_CAPABILITIES.values() for x in caps}
    if s not in STAGE_CAPABILITIES:
        return {"allowed": False, "code": "unknown-stage", "stage": s,
                "action": a,
                "reason": "stage %r has no declared identity" % stage}
    if a not in known_actions:
        return {"allowed": False, "code": "unknown-action", "stage": s,
                "action": a,
                "reason": "action %r is not a known capability class" % a}
    if a in STAGE_CAPABILITIES[s]:
        return {"allowed": True, "code": "ok", "stage": s, "action": a,
                "reason": "stage %s declares %s" % (s, a)}
    return {"allowed": False, "code": "capability-exceeded", "stage": s,
            "action": a,
            "reason": ("stage %s may only: %s; %s exceeds its declared "
                       "identity and is refused (least privilege, #18)."
                       % (s, ", ".join(STAGE_CAPABILITIES[s]), a))}


# ---------------------------------------------------------------- #15

# Per-stage declared inputs and outputs (#15). RUN_INPUTS are supplied
# by the run itself (see check_run_readiness); every other input must
# be produced by an EARLIER stage in the playbook.
RUN_INPUTS = {"target", "scope_authorization", "tools_ready",
              "auth_status_known", "auth_requirement_met", "playbook"}
STAGE_IO = {
    "A": {"requires": ["target", "scope_authorization"], "optional": [],
          "produces": ["endpoints", "liveness"]},
    "B": {"requires": ["target", "endpoints"], "optional": [],
          "produces": ["discovery_candidates"]},
    "C": {"requires": ["target", "endpoints", "discovery_candidates"],
          "optional": ["context_graph"], "produces": ["sweep_results"]},
    "D": {"requires": [], "optional": ["source_repo", "staging_url"],
          "produces": ["whitebox_candidates"]},
    "E": {"requires": ["discovery_candidates", "sweep_results"],
          "optional": ["whitebox_candidates"],
          "produces": ["validated_findings"]},
    "F": {"requires": ["validated_findings"], "optional": [],
          "produces": ["triage_verdicts"]},
    "G": {"requires": ["triage_verdicts"], "optional": ["source_repo"],
          "produces": ["fix_drafts"]},
    "R": {"requires": ["triage_verdicts"], "optional": ["fix_drafts"],
          "produces": ["report"]},
}


def check_playbook_contract(playbook_name: str = "verdict-standard",
                            stages=None) -> dict:
    """Every stage's required inputs must be a run input or produced by
    an earlier stage. `stages` overrides the playbook's order (tests use
    it to prove an out-of-order playbook is refused)."""
    pb = PLAYBOOKS.get(playbook_name)
    if pb is None and stages is None:
        return {"ok": False, "problems": ["unknown playbook %r"
                                          % playbook_name],
                "detail": "unknown playbook %r" % playbook_name}
    order = list(stages) if stages is not None else list(pb["stages"])
    available = set(RUN_INPUTS)
    problems = []
    for st in order:
        io = STAGE_IO.get(st)
        if io is None:
            problems.append("stage %s has no declared inputs/outputs" % st)
            continue
        for need in io["requires"]:
            if need not in available:
                problems.append("stage %s requires %r, which no earlier "
                                "stage or run input produces" % (st, need))
        available |= set(io["produces"])
    ok = not problems
    detail = ("playbook %s: every stage's required inputs are produced "
              "upstream (%d stages)" % (playbook_name, len(order))
              if ok else "; ".join(problems))
    return {"ok": ok, "problems": problems, "detail": detail}


# ---------------------------------------------------------------- #22

THREAT_INTEL_MAX_BYTES = 5 * 1024 * 1024


def _ti_severity(cvss, kev: bool) -> str:
    try:
        score = float(cvss)
    except (TypeError, ValueError):
        score = None
    if score is None:
        sev = "medium" if kev else "low"
    elif score >= 9.0:
        sev = "critical"
    elif score >= 7.0:
        sev = "high"
    elif score >= 4.0:
        sev = "medium"
    else:
        sev = "low"
    if kev and sev in ("low", "medium"):
        sev = "high"
    return sev


def threat_intel_candidates(pipeline_dir, target: str,
                            feed_path=None) -> dict:
    """#22 threat intel -> structured CANDIDATES. Reads one local feed
    file the human names (no network). A record matches when its product
    name appears in this target's findings or context-graph endpoints
    (case-insensitive substring; a low-confidence signal by design).
    Every candidate is poc_status "unvalidated" and labelled NOT
    CONFIRMED: threat intel never proves a vulnerability. Written to
    runs/threat-intel-<host>.json, never into findings.json. No feed ->
    not-established, nothing invented."""
    pipeline_dir = Path(pipeline_dir)
    if not feed_path:
        return {"status": "not-established", "candidates": [],
                "reason": "no threat-intel feed configured -- N/A (name a "
                          "local feed file to enable this converter)"}
    try:
        fp = Path(str(feed_path)).expanduser().resolve()
        if not fp.is_file():
            return {"status": "refused", "candidates": [],
                    "reason": "feed path is not an existing file"}
        if fp.stat().st_size > THREAT_INTEL_MAX_BYTES:
            return {"status": "refused", "candidates": [],
                    "reason": "feed file exceeds 5 MB"}
        raw = json.loads(fp.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"status": "refused", "candidates": [],
                "reason": "feed unreadable (%s)" % type(exc).__name__}
    records = raw.get("records") if isinstance(raw, dict) else raw
    if not isinstance(records, list):
        return {"status": "refused", "candidates": [],
                "reason": "feed must be a JSON list or {records: [...]}"}
    graph = load_context_graph(pipeline_dir, target) or {}
    findings = _findings_for_host(pipeline_dir, _host_of(target))
    corpus = []
    for f in findings:
        corpus.append(("finding:%s" % (f.get("finding") or f.get("title")
                                       or "?"),
                       " ".join(str(f.get(k, "")) for k in
                                ("finding", "title", "evidence", "url"))))
    for e in graph.get("endpoints", []) or []:
        corpus.append(("endpoint:%s" % e.get("url", ""),
                       str(e.get("url", ""))))
    cands, skipped = [], 0
    for rec in records:
        if not isinstance(rec, dict) or not rec.get("id") or \
                not rec.get("product"):
            skipped += 1
            continue
        product = str(rec["product"]).strip().lower()
        if not product:
            skipped += 1
            continue
        hit = next((src for src, text in corpus
                    if product in text.lower()), None)
        if hit is None:
            continue
        kev = bool(rec.get("kev"))
        cands.append({
            "id": "ti-%s-%s" % (re.sub(r"[^A-Za-z0-9]+", "-",
                                       str(rec["id"]))[:40].strip("-"),
                                _slug(target)),
            "finding": "%s (%s) -- threat-intel match, NOT CONFIRMED"
                       % (rec["id"], rec["product"]),
            "severity": _ti_severity(rec.get("cvss"), kev),
            "poc_status": "unvalidated",
            "confidence": "low",
            "source": "threat-intel",
            "cve_cwe": str(rec["id"]),
            "kev": kev,
            "url": str(rec.get("url", "") or ""),
            "target": target,
            "evidence": ("product %r matched %s in feed %s; a feed record "
                         "is a lead, not a proof -- validate before any "
                         "claim" % (rec["product"], hit, fp.name)),
        })
    out_path = (pipeline_dir / RUNS_DIRNAME /
                ("threat-intel-%s.json" % _slug(target)))
    saved = _write_json(out_path, {"target": target, "feed": fp.name,
                                   "generated_at": _now(),
                                   "records_read": len(records),
                                   "records_skipped": skipped,
                                   "candidates": cands})
    return {"status": "ok" if saved else "error", "candidates": cands,
            "records_read": len(records), "records_skipped": skipped,
            "saved_to": str(out_path) if saved else "",
            "reason": "" if saved else "could not write candidates file"}
