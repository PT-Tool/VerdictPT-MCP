"""Surface catalog: one normalized endpoint list per target (2026-11-30).

This is the route catalog the discovery engine spec calls "Artifact Assembly"
(normalization -> dedupe -> catalog). RedAmon's recon writes discovered
endpoints into its Neo4j graph (Endpoint nodes, scoped by project_id). Before
this module Verdict only counted them and never kept them, so the plan and the
probes had no endpoint list to work from. Here they are read out, normalized,
deduplicated and written to runs/surface-<target>.json.

Pure functions only, except write_catalog/read_catalog (atomic file I/O under
PIPELINE_DIR/runs). No network, no subprocess, no target contact.
"""
import json
import os
import re
import urllib.parse
from pathlib import Path

_DEFAULT_PORT = {"http": 80, "https": 443}
_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_PID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

# Common paths where OpenAPI/Swagger specs are served.
OPENAPI_SPEC_PATHS = [
    "/openapi.json", "/openapi.yaml",
    "/swagger.json", "/swagger.yaml",
    "/api/v1/openapi.json", "/api/v2/openapi.json",
    "/api-docs", "/api-docs/swagger.json", "/api-docs/openapi.json",
    "/v2/api-docs", "/v3/api-docs",
    "/.well-known/openapi", "/.well-known/api-catalog",
]

# Query-param names that are almost certainly object identifiers.
_ID_PARAM_RE = re.compile(
    r"^(?:id|user_id|account_id|object_id|item_id|resource_id|"
    r"ticket_id|order_id|product_id|doc_id|file_id|message_id|"
    r"post_id|comment_id|profile_id|customer_id|payment_id|"
    r"entity_id|record_id)$",
    re.I,
)


def valid_project_id(pid):
    """A RedAmon project id is embedded in a Cypher literal, so it must be a
    plain identifier. Anything else is refused before any query runs."""
    return bool(_PID_RE.match(str(pid or "")))


def normalize_url(url):
    """Scheme/host lowercased, default port dropped, duplicate slashes
    collapsed, fragment dropped. Query VALUES are dropped and only the sorted
    parameter NAMES are kept (the value is noise for mapping; the name is the
    input vector). Returns {"url", "path", "params"} or None when the input is
    not an http(s) URL with a host."""
    p = urllib.parse.urlsplit(str(url or "").strip())
    if p.scheme not in _DEFAULT_PORT or not p.hostname:
        return None
    host = p.hostname.lower()
    try:
        port = p.port
    except ValueError:
        return None
    netloc = host if port in (None, _DEFAULT_PORT[p.scheme]) else "%s:%d" % (host, port)
    path = re.sub(r"/{2,}", "/", p.path or "/")
    keys = sorted({k for k, _ in urllib.parse.parse_qsl(p.query, keep_blank_values=True)})
    return {"url": "%s://%s%s" % (p.scheme, netloc, path), "path": path, "params": keys}


def make_record(baseurl, path, method, source):
    """One endpoint record from a graph row. Returns None when the URL or the
    method cannot be normalized (the caller counts it as unparsed)."""
    m = str(method or "GET").strip().upper()
    if m not in _METHODS:
        return None
    raw = str(baseurl or "").rstrip("/") + "/" + str(path or "").lstrip("/")
    norm = normalize_url(raw)
    if norm is None:
        return None
    return {"url": norm["url"], "path": norm["path"], "method": m,
            "params": norm["params"], "sources": [str(source or "unknown").strip() or "unknown"]}


def dedupe_key(rec):
    """Same method, same URL without query values, same parameter names is one
    endpoint. Different parameter names on the same path are kept apart: they
    are different input surfaces."""
    return "%s %s %s" % (rec["method"], rec["url"], ",".join(rec.get("params") or []))


def merge(records):
    """Dedupe a list of records by dedupe_key, unioning their sources. Returns a
    sorted list. Stable: the same input always gives the same catalog."""
    by = {}
    for r in records:
        k = dedupe_key(r)
        if k in by:
            by[k]["sources"] = sorted(set(by[k]["sources"]) | set(r.get("sources") or []))
        else:
            by[k] = {"url": r["url"], "path": r["path"], "method": r["method"],
                     "params": list(r.get("params") or []),
                     "sources": sorted(set(r.get("sources") or []))}
    return sorted(by.values(), key=dedupe_key)


def parse_export_rows(text):
    """Parse cypher-shell `--format plain` output for a query that returns ONE
    column `row` = baseurl|method|source|path (path last, so it may contain '|').
    Quoted values are unquoted. Returns (records_input, unparsed) where
    records_input is a list of (baseurl, method, source, path) tuples. Header,
    row-count and timing lines are skipped; any other line that does not split
    into four fields is counted as unparsed, never silently dropped."""
    rows, unparsed = [], 0
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line == "row" or re.match(r"^\d+ rows?$", line) or line.startswith("Took"):
            continue
        if len(line) >= 2 and line[0] == '"' and line[-1] == '"':
            line = line[1:-1]
        parts = line.split("|", 3)
        if len(parts) != 4:
            unparsed += 1
            continue
        rows.append((parts[0], parts[1], parts[2], parts[3]))
    return rows, unparsed


def build_records(rows):
    """Turn parsed export rows into merged, normalized endpoint records.
    Returns (catalog_records, unparsed_count)."""
    recs, unparsed = [], 0
    for baseurl, method, source, path in rows:
        r = make_record(baseurl, path, method, source)
        if r is None:
            unparsed += 1
        else:
            recs.append(r)
    return merge(recs), unparsed


def records_from_url_lines(text, source):
    """Records from crawler output that is one URL per line (katana with
    `-field url`, or a plain URL list). Lines that are not http(s) URLs are
    skipped and counted; ANSI colour codes are stripped first. Returns
    (records_before_dedupe, skipped_count)."""
    recs, skipped = [], 0
    ansi = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    for raw in (text or "").splitlines():
        line = ansi.sub("", raw).strip()
        if not line:
            continue
        if not re.match(r"^https?://", line):
            skipped += 1
            continue
        norm = normalize_url(line)
        if norm is None:
            skipped += 1
            continue
        recs.append({"url": norm["url"], "path": norm["path"], "method": "GET",
                     "params": norm["params"], "sources": [str(source or "crawl")]})
    return recs, skipped


def summary(records):
    by_method, by_source, with_params = {}, {}, 0
    for r in records:
        by_method[r["method"]] = by_method.get(r["method"], 0) + 1
        for s in r.get("sources") or []:
            by_source[s] = by_source.get(s, 0) + 1
        if r.get("params"):
            with_params += 1
    return {"total": len(records), "by_method": by_method,
            "by_source": by_source, "with_params": with_params}


def catalog_path(pipeline_dir, target):
    slug = re.sub(r"[^A-Za-z0-9]+", "_", str(target or "")).strip("_")[:120] or "target"
    return Path(pipeline_dir) / "runs" / ("surface-%s.json" % slug)


def write_catalog(pipeline_dir, target, project_id, records, unparsed, now_iso):
    """Atomic write (temp file + os.replace). Returns the path written."""
    path = catalog_path(pipeline_dir, target)
    path.parent.mkdir(parents=True, exist_ok=True)
    # 2026-11-30 structural dedupe: every record is kept; trap_clusters only
    # names the path groups that look like calendars or ID ranges (the probe
    # set is capped from them, the catalog is not).
    import discovery_spec as _ds
    traps = _ds.cluster_traps([r.get("path", "") for r in records])["trap_clusters"]
    doc = {"target": target, "project_id": project_id, "updated_at": now_iso,
           "unparsed_rows": int(unparsed), "summary": summary(records),
           "trap_clusters": traps, "endpoints": records}
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(doc, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    return path


def read_catalog(pipeline_dir, target):
    """The catalog document for a target, or None when none was written (or it
    is unreadable -- reported as None, never as an empty catalog)."""
    try:
        return json.loads(catalog_path(pipeline_dir, target).read_text(encoding="utf-8"))
    except Exception:
        return None


def extract_query_id_params(records):
    """Return {path: [param_name, ...]} for endpoint records whose query param
    names look like object identifiers (id, user_id, account_id, etc.). Used to
    build the IDOR test matrix for query-param endpoints (/search?user_id=1)."""
    result = {}
    for rec in (records or []):
        id_params = [p for p in (rec.get("params") or [])
                     if _ID_PARAM_RE.match(p)]
        if id_params:
            result[rec.get("path", "/")] = id_params
    return result


def extract_id_patterns(paths):
    """Extract resource -> [id, ...] from a list of URL paths.

    Detects purely-numeric path segments (/accounts/1) and word_NNN[.ext]
    patterns (/docs/download/doc_001.pdf). Returns {resource: [id, ...]}.
    Pure function; never raises."""
    num_re = re.compile(r"^\d+$")
    named_re = re.compile(r"^(\w+)_(\d+)(\.[a-zA-Z]+)?$")
    resource_ids: dict = {}
    for path in paths:
        parts = [p for p in (path or "").split("/") if p]
        for i, part in enumerate(parts):
            if num_re.match(part):
                resource = parts[i - 1] if i > 0 else "root"
                resource_ids.setdefault(resource, [])
                if part not in resource_ids[resource]:
                    resource_ids[resource].append(part)
            else:
                m = named_re.match(part)
                if m:
                    resource = m.group(1)
                    resource_ids.setdefault(resource, [])
                    if part not in resource_ids[resource]:
                        resource_ids[resource].append(part)
    for k in resource_ids:
        resource_ids[k].sort()
    return resource_ids


def _host_of(url):
    try:
        return (urllib.parse.urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except Exception:
        return ""


def build_surface_map(pipeline_dir, target, deep_eye_dir=None, cap=200):
    """Consolidated discovered surface: crawl + Deep Eye + surface catalog +
    OpenAPI spec + JS bundle analysis. Normalized, target-host only, deduped,
    with concrete ID patterns. Shared by the plan builder and tool seeders.
    Cap raised from 60→200 to support exhaustive IDOR enumeration (§3 brief).
    Pure read-only; never raises. Returns
    {"endpoints": [path...], "id_patterns": {resource: [id...]},
     "query_id_params": {path: [param_name...]},
     "sources": {path: [src...]}, "total_before_cap": int}."""
    pipeline_dir = Path(pipeline_dir)
    de_dir = Path(deep_eye_dir) if deep_eye_dir else (pipeline_dir.parent / "deep-eye")
    target_host = _host_of(target)
    raw_pairs = []  # (url_string, source_name)

    # Source 1: crawl file (runs/crawl-<slug>.json). The crawl layer names it
    # from the HOST only (scheme stripped), as site_fingerprint._slug and
    # target_credentials.sanitize_target do; match both slug forms.
    host = target_host or str(target or "")
    # sanitize_target keeps internal hyphens, turns dots/other chars into "_"
    # (app.example.com -> app_example_com);
    # _sf._slug turns every separator into "_". Accept both.
    _host_sani = re.sub(r"[^a-z0-9-]+", "_", host.lower()).strip("_") or "target"
    _host_slug = re.sub(r"[^a-z0-9]+", "_", host.lower()).strip("_") or "target"
    for slug in {_host_sani, _host_slug}:
        if not slug:
            continue
        crawl_file = pipeline_dir / "runs" / ("crawl-%s.json" % slug)
        if crawl_file.exists():
            try:
                cd = json.loads(crawl_file.read_text(encoding="utf-8"))
                for u in (cd.get("urls") or []):
                    raw_pairs.append((str(u), "crawl"))
            except Exception:
                pass

    # Source 2: latest VALID Deep Eye report (discovered_urls), newest-first.
    # Only take the FIRST report that actually covers this target: a newer
    # report for a DIFFERENT target must not shadow this target's real report
    # (its URLs would all be host-filtered out and the loop would exit empty).
    try:
        import glob as _g
        for p in sorted(_g.glob(str(de_dir / "reports" / "*.json")),
                        key=os.path.getmtime, reverse=True):
            try:
                raw = json.loads(Path(p).read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(raw, dict):
                continue
            du = raw.get("discovered_urls")
            if not (isinstance(du, list) and du):
                continue
            du = [str(u) for u in du]
            if target_host and not any(_host_of(u) == target_host for u in du):
                continue  # report is for another target -- keep looking
            for u in du:
                raw_pairs.append((u, "deepeye"))
            break
    except Exception:
        pass

    # Source 3: surface catalog.
    catalog = read_catalog(pipeline_dir, target) or {}
    for rec in (catalog.get("endpoints") or []):
        if isinstance(rec, dict) and rec.get("url"):
            raw_pairs.append((rec["url"], "surface-catalog"))

    # Source 4: OpenAPI/Swagger spec (written by crawl_authenticated when found).
    # Slug forms must match what crawl.py uses for its openapi file name.
    for slug in {_host_sani, _host_slug}:
        if not slug:
            continue
        openapi_file = Path(pipeline_dir) / "runs" / ("crawl-openapi-%s.json" % slug)
        if openapi_file.exists():
            try:
                od = json.loads(openapi_file.read_text(encoding="utf-8"))
                origin = str(od.get("origin", "") or "")
                for p in (od.get("paths") or []):
                    if isinstance(p, str) and p.startswith("/"):
                        full = (origin.rstrip("/") + p) if origin else p
                        raw_pairs.append((full if "://" in full
                                         else "https://" + target_host + p,
                                         "openapi"))
            except Exception:
                pass
            break  # one slug match is enough

    # Source 5: JS bundle analysis (runs/js-analysis-<host>.json).
    for slug in {_host_sani, _host_slug, re.sub(r"[^a-z0-9_]", "_", host.lower()).strip("_")}:
        if not slug:
            continue
        js_file = Path(pipeline_dir) / "runs" / ("js-analysis-%s.json" % slug)
        if js_file.exists():
            try:
                jd = json.loads(js_file.read_text(encoding="utf-8"))
                for ep in (jd.get("endpoints_found") or []):
                    ep_path = str(ep.get("endpoint", "") or "")
                    if ep_path.startswith("/"):
                        raw_pairs.append(("https://" + target_host + ep_path, "js-bundle"))
                    elif ep_path.startswith("http"):
                        raw_pairs.append((ep_path, "js-bundle"))
            except Exception:
                pass
            break

    path_sources: dict = {}
    # Also track full records for query-param extraction.
    path_records: dict = {}
    for url_str, src in raw_pairs:
        norm = normalize_url(url_str)
        if norm is None:
            continue
        # FAIL-CLOSED: if the target's own host could not be parsed, refuse
        # every URL rather than letting a stale/other-target endpoint through.
        if not target_host or _host_of(norm["url"]) != target_host:
            continue
        path = norm["path"]
        path_sources.setdefault(path, set()).add(src)
        if norm["params"] and path not in path_records:
            path_records[path] = norm["params"]

    all_paths = sorted(path_sources.keys())
    total_before_cap = len(all_paths)
    capped = all_paths[:cap] if len(all_paths) > cap else all_paths
    # Build a minimal records list for query_id_params extraction.
    _recs_for_qip = [{"path": p, "params": path_records.get(p, [])} for p in all_paths]
    return {
        "endpoints": capped,
        "id_patterns": extract_id_patterns(all_paths),
        "query_id_params": extract_query_id_params(_recs_for_qip),
        "sources": {p: sorted(path_sources[p]) for p in capped},
        "total_before_cap": total_before_cap,
    }

