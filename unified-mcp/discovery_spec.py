"""Web surface & endpoint discovery spec, mapped onto Verdict's stages (2026-11-30).

Source spec: CRAWLER_PIPELINE_TOOLS.md (external design note) (five discovery
subsystems, normalization / structural dedupe / artifact assembly, scope
governance).

What this module is:
  * COVERAGE -- one row per spec item: which stage owns it, how it is wired,
    and an honest status. tests/test_discovery_spec.py checks that every spec
    item is mapped, so a missing feature shows up as a failing check.
  * REDAMON_DISCOVERY_FLAGS -- the RedAmon project flags Stage A sets when it
    creates the project for a recon run (subsystems A, B, C, D, E).
  * Pure parsers and planners (robots.txt, sitemaps, well-known metadata,
    HTML forms, API-version candidates, HTTP verb matrix, JSON key miner,
    structural trap clustering, response diffing).

What this module is NOT:
  * It sends no requests, starts no process and writes no file. Every probe
    it describes is sent by an existing gated tool: redamon_recon (Stage A,
    through RedAmon's own modules) or deterministic_probe / hexstrike_tool
    (Stage C and E, one approval per call). Nothing here bypasses the gate.
"""
import html
import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin

MAX_ITEMS = 500
MAX_URLS = 5000

# ---------------------------------------------------------------------------
# Stage A: RedAmon project flags. Applied when _redamon_create_project makes
# the project for an approved recon run. Values are RedAmon's camelCase
# project fields (verified against webapp/prisma/schema.prisma).
# ---------------------------------------------------------------------------
REDAMON_DISCOVERY_FLAGS = {
    # A. Dynamic client runtime and script analysis
    "katanaEnabled": True,          # hybrid DOM-aware spider
    "katanaJsCrawl": True,          # JS-aware crawl pass
    "jsReconEnabled": True,         # JS bundle analysis (off by default)
    "jsReconSourceMaps": True,      # SourceMap reconstruction
    "jsluiceEnabled": True,         # JS endpoint extraction (JSFinder equivalent)
    # B. Passive historical ingestion (third-party archives, no target traffic)
    "gauEnabled": True,             # GAU: OTX / Wayback / CommonCrawl (off by default)
    # C. Protocol crawling and content discovery
    "hakrawlerEnabled": True,       # stream-oriented static parser
    "ffufEnabled": True,            # path fuzzing (off by default)
    # D. Structured API and protocol introspection
    "openapiEnabled": True,
    "openapiAutoDiscover": True,    # probe /openapi.json, /swagger/... (off by default)
    "kiterunnerEnabled": True,      # API route discovery (off by default)
    "graphqlSecurityEnabled": True, # GraphQL introspection (off by default)
    "graphqlCopEnabled": True,      # graphql-cop checks (off by default)
    # E. Parameter discovery
    "arjunEnabled": True,           # GET/POST/JSON parameter mining
    # DELIBERATELY NOT SET: vhostSniEnabled. VHost enumeration sends Host-header
    # variations to the target IP. On a shared IP (CDN, quick tunnel, shared
    # hosting) that reaches other tenants, which scope governance forbids.
    # Enable it per target only with a human decision on a dedicated IP.
}

# RedAmon runs JS recon only when its module is listed in scanModules. The
# flag above is not enough: on the 2026-11-30 DVWA run the project used the
# default module list (no js_recon), so no JS analysis ran.
REDAMON_SCAN_MODULES = ["domain_discovery", "port_scan", "http_probe",
                        "resource_enum", "vuln_scan", "js_recon"]

# ---------------------------------------------------------------------------
# Coverage map: every item in the spec, the stage that owns it, and its status.
# Status vocabulary (tests enforce it):
#   wired            -- on in a stage today (flag or Verdict code path)
#   partial          -- on, but a sub-part of the spec item is not covered
#   console-plan     -- helper here plans the probes; the console runs them
#                       through a gated tool (one approval per call or batch)
#   alternate        -- the spec tool is not installed; another tool covers it
#   policy-off       -- deliberately off, with the reason in `how`
#   gap              -- not covered; `how` says what is missing
# ---------------------------------------------------------------------------
COVERAGE = [
    # Subsystem A
    {"item": "Playwright / Chromium engine", "subsystem": "A", "stage": "C",
     "status": "partial", "how": "katanaJsCrawl (Stage A) parses JS endpoints; no Verdict-side Playwright (not installed). Chrome is console-only (stages/C)."},
    {"item": "Katana", "subsystem": "A", "stage": "A+C", "status": "wired",
     "how": "RedAmon katanaEnabled (Stage A); hexstrike_tool katana in Stage C with in-scope catalog ingest (server.py)."},
    {"item": "JSFinder (JS surface miner)", "subsystem": "A", "stage": "A", "status": "alternate",
     "how": "RedAmon jsluiceEnabled + jsReconEnabled extract JS endpoints; JSFinder itself is not installed."},
    {"item": "SourceMap reconstruction", "subsystem": "A", "stage": "A", "status": "wired",
     "how": "RedAmon jsReconSourceMaps with jsReconEnabled (both set by REDAMON_DISCOVERY_FLAGS)."},
    # Subsystem B
    {"item": "GAU (multi-provider history)", "subsystem": "B", "stage": "A", "status": "wired",
     "how": "RedAmon gauEnabled (sxcurity/gau image). Passive: third-party archives, no target traffic."},
    {"item": "Wayback archive extractor", "subsystem": "B", "stage": "A", "status": "partial",
     "how": "Via GAU's wayback provider. waybackurls is not installed on the host."},
    # Subsystem C
    {"item": "Hakrawler", "subsystem": "C", "stage": "A", "status": "wired",
     "how": "RedAmon hakrawlerEnabled (jauderho/hakrawler image)."},
    {"item": "FFUF path fuzzing", "subsystem": "C", "stage": "A+C", "status": "wired",
     "how": "RedAmon ffufEnabled (Stage A); hexstrike_tool ffuf in Stage C (per-run wrapper)."},
    {"item": "Feroxbuster recursive brute force", "subsystem": "C", "stage": "A", "status": "alternate",
     "how": "Not installed. RedAmon ffuf tiers and kiterunner cover recursive path discovery."},
    {"item": "Robots.txt and sitemap parsing", "subsystem": "C", "stage": "C", "status": "wired",
     "how": "deterministic_probe parses /robots.txt and /sitemap.xml responses (postprocess_probe). Parsed output is returned to the console, not persisted (sitemap URLs are not merged into the catalog yet)."},
    {"item": "Virtual host enumeration", "subsystem": "C", "stage": "A", "status": "policy-off",
     "how": "vhostSniEnabled deliberately not set (shared-IP tenant risk; see REDAMON_DISCOVERY_FLAGS)."},
    # Subsystem D
    {"item": "OpenAPI / Swagger processor", "subsystem": "D", "stage": "A+C", "status": "wired",
     "how": "RedAmon openapiEnabled + openapiAutoDiscover (Stage A); Verdict ingests a supplied spec through build_context_graph(openapi_json)."},
    {"item": "GraphQL fingerprint and introspection", "subsystem": "D", "stage": "A", "status": "partial",
     "how": "RedAmon graphqlSecurityEnabled + graphqlCopEnabled. graphw00f and InQL are not installed."},
    {"item": "RFC 8615 well-known metadata", "subsystem": "D", "stage": "C", "status": "console-plan",
     "how": "discovery_spec.WELL_KNOWN_PATHS planned for bulk liveness; deterministic_probe parses openid-configuration (postprocess_probe). Parsed output is returned to the console, not persisted."},
    {"item": "API version and route differential", "subsystem": "D", "stage": "C", "status": "console-plan",
     "how": "discovery_spec.api_version_candidates builds v1..v3 siblings; the console checks them with bulk liveness."},
    # Subsystem E
    {"item": "Arjun parameter discovery", "subsystem": "E", "stage": "A", "status": "partial",
     "how": "RedAmon arjunEnabled runs. Arjun output is NOT ingested into the Verdict parameter index yet (gap)."},
    {"item": "x8 parameter scanner", "subsystem": "E", "stage": "A", "status": "alternate",
     "how": "Not installed. Arjun (GET, POST, JSON) covers the same input-vector mining."},
    {"item": "HTTP method matrix", "subsystem": "E", "stage": "C", "status": "console-plan",
     "how": "discovery_spec.verb_matrix_plan (bulk {url, method} liveness) + verb_matrix_diff."},
    {"item": "JSON body schema miner", "subsystem": "E", "stage": "C", "status": "console-plan",
     "how": "discovery_spec.json_key_plan (one key per probe, benign values) + diff_responses."},
    # Artifact assembly
    {"item": "Normalization (scheme, host, port, slashes, query names)", "subsystem": "Artifact", "stage": "A",
     "status": "wired", "how": "surface_catalog.normalize_url (2026-11-30)."},
    {"item": "Structural dedupe (calendars, routing traps)", "subsystem": "Artifact", "stage": "A+C",
     "status": "wired", "how": "discovery_spec.cluster_traps: clusters by structural key; the catalog keeps every record, only the probe set is capped."},
    {"item": "Route catalog", "subsystem": "Artifact", "stage": "A", "status": "wired",
     "how": "surface_catalog writes runs/surface-<target>.json from the RedAmon graph (2026-11-30)."},
    {"item": "Form and interaction map", "subsystem": "Artifact", "stage": "C", "status": "partial",
     "how": "discovery_spec.extract_forms runs on every HTML 200 from deterministic_probe (action, method, fields, defaults). Per-probe, not a persisted catalog yet."},
    {"item": "Parameter index", "subsystem": "Artifact", "stage": "A+C", "status": "partial",
     "how": "URL query names (catalog) and form field names (probe). Arjun output not ingested (gap)."},
    {"item": "API schemas (reconstructed endpoints, GraphQL types)", "subsystem": "Artifact", "stage": "A", "status": "partial",
     "how": "Supplied OpenAPI specs only (build_context_graph). Reconstructed schemas are not built."},
    # Scope governance
    {"item": "Strict scope enforcement", "subsystem": "Governance", "stage": "all", "status": "wired",
     "how": "target_in_scope, verified-domain check and out-of-scope URL drops (surface_catalog, deterministic_probe)."},
    {"item": "Adaptive rate limiting and concurrency", "subsystem": "Governance", "stage": "all", "status": "wired",
     "how": "OPT_SCAN_RATE_RPS, velocity guardrail, request budgets (server.py)."},
    {"item": "State and session isolation", "subsystem": "Governance", "stage": "all", "status": "wired",
     "how": "Per-run credential isolation; auth attached in memory only (target_credentials.py)."},
]

ALLOWED_STATUS = {"wired", "partial", "console-plan", "alternate", "policy-off", "gap"}

# ---------------------------------------------------------------------------
# Subsystem C/D helpers: well-known metadata and API version differential
# ---------------------------------------------------------------------------
WELL_KNOWN_PATHS = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/security.txt",
    "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association",
    "/.well-known/change-password",
    "/.well-known/host-meta",
    "/.well-known/webfinger",
)

_VER_SEG = re.compile(r"^v\d{1,2}$", re.IGNORECASE)


def api_version_candidates(paths, versions=("v1", "v2", "v3")):
    """Sibling versions for every versioned path segment (/api/v2/x -> /api/v1/x,
    /api/v3/x), plus an unversioned API root per /api/ prefix seen (/api/v1/).
    Returns candidate paths not already in `paths`, capped at MAX_ITEMS."""
    known = set(paths)
    out = []

    def add(cand):
        if cand not in known and cand not in out and len(out) < MAX_ITEMS:
            out.append(cand)

    for p in paths:
        segs = str(p).split("/")
        for i, seg in enumerate(segs):
            if _VER_SEG.match(seg):
                for v in versions:
                    if v.lower() != seg.lower():
                        add("/".join(segs[:i] + [v] + segs[i + 1:]))
        lowered = [s.lower() for s in segs]
        if "api" in lowered:
            base = "/".join(segs[:lowered.index("api") + 1])
            for v in versions:
                add(base + "/" + v + "/")
    return out


# ---------------------------------------------------------------------------
# Subsystem C: robots.txt and sitemap parsing (no network)
# ---------------------------------------------------------------------------
def parse_robots(text):
    """Disallow / Allow / Sitemap / User-agent lines. Comments stripped.
    Bounded: MAX_ITEMS entries per bucket, values capped at 500 characters."""
    out = {"disallow": [], "allow": [], "sitemaps": [], "user_agents": []}
    buckets = {"user-agent": "user_agents", "disallow": "disallow",
               "allow": "allow", "sitemap": "sitemaps"}
    for raw in str(text or "")[:200000].splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        bucket = buckets.get(key.strip().lower())
        val = val.strip()[:500]
        if not bucket or not val:
            continue
        if len(out[bucket]) < MAX_ITEMS and val not in out[bucket]:
            out[bucket].append(val)
    return out


_LOC_RE = re.compile(r"<loc>\s*([^<\s]{1,2048})\s*</loc>", re.IGNORECASE)


def parse_sitemap(text):
    """<loc> URLs from a sitemap or sitemap index. A document that declares
    DOCTYPE or ENTITY is refused (no entity expansion); the reason is returned."""
    body = str(text or "")[:2000000]
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", body, re.IGNORECASE):
        return {"refused": "doctype/entity declarations are not parsed",
                "is_index": False, "urls": []}
    urls = []
    for m in _LOC_RE.finditer(body):
        u = html.unescape(m.group(1)).strip()
        if u.lower().startswith(("http://", "https://")) and u not in urls:
            urls.append(u)
            if len(urls) >= MAX_URLS:
                break
    return {"refused": None,
            "is_index": bool(re.search(r"<sitemapindex\b", body, re.IGNORECASE)),
            "urls": urls}


# ---------------------------------------------------------------------------
# Subsystem D: well-known metadata
# ---------------------------------------------------------------------------
def parse_openid_configuration(text):
    """Issuer and endpoint URLs from an OpenID Connect discovery document.
    Returns {"issuer", "endpoints": {name: url}} or {"refused": reason}."""
    try:
        doc = json.loads(str(text or "")[:500000])
    except ValueError:
        return {"refused": "not valid JSON"}
    if not isinstance(doc, dict):
        return {"refused": "not a JSON object"}
    endpoints = {}
    for k, v in doc.items():
        if isinstance(v, str) and (k.endswith("_endpoint") or k == "jwks_uri"):
            endpoints[k] = v[:2048]
        if len(endpoints) >= MAX_ITEMS:
            break
    issuer = doc.get("issuer") if isinstance(doc.get("issuer"), str) else None
    return {"refused": None, "issuer": (issuer or "")[:2048] or None,
            "endpoints": endpoints}


# ---------------------------------------------------------------------------
# Subsystem E: HTTP verb matrix and JSON key miner (planners + differ)
# ---------------------------------------------------------------------------
VERBS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")


def verb_matrix_plan(urls, verbs=VERBS):
    """[{url, method}] for the bulk liveness probe. GET first so the diff has a
    baseline. Capped at MAX_URLS entries in total."""
    plan = []
    for u in urls:
        for m in verbs:
            if len(plan) >= MAX_URLS:
                return plan
            plan.append({"url": u, "method": m})
    return plan


def verb_matrix_diff(status_by_method):
    """Verbs whose status differs from GET's, ignoring 404 / 405 / 501 (verb not
    handled, not an authorisation boundary). Typical hits: GET 401 with POST 200,
    or GET 200 with PUT 200 (write capability)."""
    if not isinstance(status_by_method, dict) or "GET" not in status_by_method:
        return {"refused": "no GET baseline", "interesting": []}
    base = status_by_method["GET"]
    interesting = []
    for m, s in sorted(status_by_method.items()):
        if m == "GET" or s == base or s in (404, 405, 501):
            continue
        interesting.append({"method": m, "status": s, "vs_get": base})
    return {"refused": None, "interesting": interesting}


_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def json_key_plan(candidate_keys, value="verdict-probe", cap=50):
    """One JSON body per candidate key, each with a single benign string value.
    Keys come from observed parameter names and form fields only; the planner
    never adds privileged keys (role, is_admin, price) on its own."""
    bodies, seen = [], set()
    for k in candidate_keys or []:
        k = str(k).strip()
        if not _KEY_RE.match(k) or k in seen:
            continue
        seen.add(k)
        bodies.append(json.dumps({k: value}, separators=(",", ":")))
        if len(bodies) >= cap:
            break
    return bodies


def diff_responses(baseline, probe, min_bytes=50, min_ratio=0.2):
    """Compare two {status, length} observations. Differs when the status changed
    or the body length moved by more than min_ratio and min_bytes."""
    reasons = []
    if baseline.get("status") != probe.get("status"):
        reasons.append("status %s -> %s" % (baseline.get("status"), probe.get("status")))
    b_len = int(baseline.get("length") or 0)
    p_len = int(probe.get("length") or 0)
    delta = abs(p_len - b_len)
    if delta >= min_bytes and delta > min_ratio * max(b_len, 1):
        reasons.append("length %d -> %d" % (b_len, p_len))
    return {"differs": bool(reasons), "reasons": reasons}


# ---------------------------------------------------------------------------
# Structural dedupe: calendars and routing traps
# ---------------------------------------------------------------------------
_DATE_SEG = re.compile(r"^\d{4}-\d{1,2}(-\d{1,2})?$")
_NUM_SEG = re.compile(r"^\d+$")
_ID_SEG = re.compile(r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$", re.IGNORECASE)


def structural_key(path):
    """Path with numeric, date, UUID and long-hex segments replaced by tokens."""
    out = []
    for seg in str(path or "").split("/"):
        if _DATE_SEG.match(seg):
            out.append("{date}")
        elif _NUM_SEG.match(seg):
            out.append("{n}")
        elif _ID_SEG.match(seg):
            out.append("{id}")
        else:
            out.append(seg)
    return "/".join(out)


def cluster_traps(paths, cap=5):
    """Group paths by structural key. A group larger than `cap` is a probable
    trap (a calendar or an endless ID range). The probe set keeps `cap` of its
    members; the catalog keeps all of them. Nothing is deleted."""
    groups = {}
    for p in paths:
        groups.setdefault(structural_key(p), []).append(p)
    probe_set, traps = [], {}
    for key, members in sorted(groups.items()):
        if len(members) > cap:
            traps[key] = {"count": len(members), "sampled": members[:cap]}
            probe_set.extend(members[:cap])
        else:
            probe_set.extend(members)
    return {"probe_set": probe_set, "trap_clusters": traps}


# ---------------------------------------------------------------------------
# Subsystem C/E artifact: HTML forms (action, method, fields, defaults)
# ---------------------------------------------------------------------------
class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form" and len(self.forms) < 100:
            self._cur = {"action": a.get("action", ""),
                         "method": (a.get("method") or "GET").upper()[:10],
                         "enctype": a.get("enctype", "")[:100],
                         "fields": []}
            self.forms.append(self._cur)
        elif self._cur is not None and tag in ("input", "textarea", "select", "button"):
            name = a.get("name", "")
            if not name or len(self._cur["fields"]) >= 200:
                return
            if tag == "input":
                ftype, value = (a.get("type") or "text").lower(), a.get("value", "")
            elif tag == "button":
                ftype, value = "button", a.get("value", "")
            else:
                ftype, value = tag, ""
            self._cur["fields"].append({"name": name[:200], "type": ftype[:40],
                                        "value": value[:200]})

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def extract_forms(html_text, base_url=None):
    """Forms in an HTML page. A relative action is resolved against base_url
    when one is given (the URL of the page the response came from)."""
    p = _FormParser()
    try:
        p.feed(str(html_text or "")[:1000000])
    except Exception:
        pass
    for f in p.forms:
        if base_url and f["action"]:
            f["action_url"] = urljoin(base_url, f["action"])[:2048]
        else:
            f["action_url"] = f["action"] or (base_url or "")
    return p.forms


# ---------------------------------------------------------------------------
# Post-processing for deterministic_probe: no extra requests, only a parse of
# the response it has already read.
# ---------------------------------------------------------------------------
def _header(headers, name):
    for k, v in (headers or {}).items():
        if str(k).lower() == name:
            return str(v)
    return ""


def postprocess_probe(path, status, headers, text, page_url):
    """Extra keys for a probe result, chosen by path and content type. Empty dict
    when there is nothing to parse. `page_url` is the absolute URL that was
    probed; relative form actions resolve against it."""
    if status != 200 or not text:
        return {}
    p = str(path or "").split("?", 1)[0]
    extra = {}
    if p == "/robots.txt":
        extra["robots"] = parse_robots(text)
    elif p == "/sitemap.xml":
        extra["sitemap"] = parse_sitemap(text)
    elif p == "/.well-known/openid-configuration":
        extra["openid_configuration"] = parse_openid_configuration(text)
    if "html" in _header(headers, "content-type").lower():
        forms = extract_forms(text, page_url)
        if forms:
            extra["forms"] = forms
    return extra


# ---------------------------------------------------------------------------
# Self-check helpers used by the tests and by docs
# ---------------------------------------------------------------------------
def coverage_counts():
    counts = {}
    for row in COVERAGE:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return counts

# ---------------------------------------------------------------------------
# Lean Stage A (lightweight plan 3b, decision D1): the spec subsystems run as
# individual hexstrike_tool calls, not through the RedAmon stack. Each call is a
# separate proposal and approval (AGENTS.md: no batch approval). katana and gau
# output lands in the surface catalog through the existing ingester.
# ---------------------------------------------------------------------------
LEAN_STAGE_A_STEPS = (
    {"tool": "subfinder", "subsystem": "A/B", "catalog": False,
     "why": "passive subdomains; the scope filter applies before anything is probed"},
    {"tool": "httpx", "subsystem": "C", "catalog": False,
     "why": "fingerprint live hosts (liveness itself is deterministic_probe bulk)"},
    {"tool": "katana", "subsystem": "A", "catalog": True,
     "why": "hybrid crawl; in-scope URLs go into the catalog"},
    {"tool": "gau", "subsystem": "B", "catalog": True,
     "why": "archived URLs from third-party providers; in-scope URLs go into the catalog"},
    {"tool": "ffuf", "subsystem": "C", "catalog": False,
     "why": "tiered path discovery"},
    {"tool": "arjun", "subsystem": "E", "catalog": False,
     "why": "parameter discovery (output not yet ingested into the catalog)"},
    {"tool": "graphql-cop", "subsystem": "D", "catalog": False,
     "why": "GraphQL checks; run only when a /graphql endpoint is in the catalog"},
)

# Not in the lean path yet, and why. Graph mode (RedAmon) covers them.
LEAN_KNOWN_GAPS = {
    "kiterunner": "needs its route wordlists on the host",
    "hakrawler": "reads its URL from stdin, so it needs a shell pipe",
    "jsluice": "needs the JS files downloaded first",
}


def lean_recon_plan(target_url):
    """The lean Stage A path as ordered steps. Every step is one hexstrike_tool
    call with its own approval. Nothing here runs a tool."""
    return [dict(step=i + 1, target=target_url, **st,
                 approval="one approval per hexstrike_tool call (AGENTS.md)")
            for i, st in enumerate(LEAN_STAGE_A_STEPS)]
