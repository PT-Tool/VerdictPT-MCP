#!/usr/bin/env python3
"""Surface catalog checks (2026-11-30): URL normalization, dedupe, the
cypher-shell export parser, the catalog file round trip, and the Stage A
integration (the RedAmon endpoint export is stubbed; the gate and the stage
writes run for real).

Temp PIPELINE_DIR, offline, no fixed ports, no live state. Usage:
  <hexstrike venv python> -I tests/test_surface_catalog.py
"""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-surface-"))
(TMP / "runs").mkdir()
os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(UNIFIED_MCP))

import surface_catalog as sc  # noqa: E402

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name} :: {extra}")


# ---------------------------------------------------------------- normalization
n = sc.normalize_url("HTTP://Example.COM:80//a//b/?y=2&x=1&x=3#frag")
check("normalize: host lowercased, default port dropped, slashes collapsed, fragment dropped",
      n is not None and n["url"] == "http://example.com/a/b/", str(n))
check("normalize: query VALUES dropped, parameter NAMES kept sorted and unique",
      n is not None and n["params"] == ["x", "y"], str(n))
n2 = sc.normalize_url("https://h.example:8443/p")
check("normalize: a non-default port is kept",
      n2 is not None and n2["url"] == "https://h.example:8443/p", str(n2))
check("normalize: non-http scheme refused", sc.normalize_url("ftp://h/x") is None)
check("normalize: no host refused", sc.normalize_url("http:///x") is None)

r = sc.make_record("http://h.example", "/login?id=1&id=2", "post", "katana")
check("make_record: method upper-cased, params from the query",
      r is not None and r["method"] == "POST" and r["params"] == ["id"] and r["url"] == "http://h.example/login",
      str(r))
check("make_record: empty path becomes /",
      sc.make_record("http://h.example", "", "GET", "x")["path"] == "/")
check("make_record: unknown method refused", sc.make_record("http://h", "/x", "FOO", "x") is None)

# ---------------------------------------------------------------- dedupe
merged = sc.merge([
    {"url": "http://h/a", "path": "/a", "method": "GET", "params": ["q"], "sources": ["katana"]},
    {"url": "http://h/a", "path": "/a", "method": "GET", "params": ["q"], "sources": ["hakrawler"]},
    {"url": "http://h/a", "path": "/a", "method": "GET", "params": ["q", "r"], "sources": ["arjun"]},
])
check("merge: same method+url+params is one endpoint with both sources",
      len(merged) == 2 and merged[0]["sources"] == ["hakrawler", "katana"], str(merged))
check("merge: different parameter names on the same path stay apart",
      sorted(len(m["params"]) for m in merged) == [1, 2], str(merged))

# ---------------------------------------------------------------- export parser
sample = "\n".join([
    "row",
    '"http://13.206.190.44|GET|redamon|/login"',
    '"http://13.206.190.44|POST|katana|/api/x|y"',   # path may contain '|'
    '"http://13.206.190.44|GET|redamon|/login"',     # duplicate row
    "garbage line without pipes",                    # unparsed, counted
    "2 rows",
    "Took 3 ms",
])
rows, unp = sc.parse_export_rows(sample)
check("parser: four-field rows parsed, path with '|' kept whole",
      len(rows) == 3 and rows[1] == ("http://13.206.190.44", "POST", "katana", "/api/x|y"), str(rows))
check("parser: header, row-count and timing lines skipped; junk line counted as unparsed",
      unp == 1, str(unp))
recs, bad = sc.build_records(rows)
check("build_records: duplicate rows merged, the path-with-pipe record kept",
      len(recs) == 2 and bad == 0, str(recs))
rows_bad_method, _ = sc.parse_export_rows('"http://h|NOPE|x|/a"')
recs2, bad2 = sc.build_records(rows_bad_method)
check("build_records: a bad method is counted as unparsed, not dropped silently",
      recs2 == [] and bad2 == 1, f"{recs2} {bad2}")

check("project id: a plain identifier passes", sc.valid_project_id("cmx2a857o002gtd012hnilkjm"))
check("project id: anything with quotes or spaces is refused",
      not sc.valid_project_id('x" DETACH DELETE n //') and not sc.valid_project_id(""))

# ---------------------------------------------------------------- file round trip
TARGET = "http://127.0.0.1:9/"
path = sc.write_catalog(TMP, TARGET, "pid-1", recs, 0, "2026-11-30T00:00:00+00:00")
doc = sc.read_catalog(TMP, TARGET)
check("catalog: written under runs/ with a target-derived name",
      path.parent == TMP / "runs" and path.name.startswith("surface-") and path.exists(), str(path))
check("catalog: read back with the same endpoints and summary",
      doc is not None and len(doc["endpoints"]) == 2 and doc["summary"]["total"] == 2, str(doc)[:200])
check("catalog: no temp file left behind after the atomic write",
      not any(p.name.endswith(".tmp") for p in (TMP / "runs").iterdir()))
check("catalog: a missing catalog reads as None, never as empty",
      sc.read_catalog(TMP, "http://nowhere.example/") is None)

# ---------------------------------------------------------------- Stage A integration
import server as S  # noqa: E402

REAL_EXPORT = S._export_redamon_endpoints  # captured before the stub below
(TMP / "scope.txt").write_text("# scope\n" + TARGET + "\n")
S._redamon_api_login_with_heal = lambda: (object(), 200, False)
S._redamon_recon_state = lambda opener, pid: (200, {"status": "completed"})
S._redamon_import_triage = lambda opener, pid, target: (3, 3)

_export = {"ret": (True, sample, "")}
S._export_redamon_endpoints = lambda pid: _export["ret"]


def _fresh_stage_a():
    st = S._default_stage_state(TARGET)
    S.save_stage_state(st)


_fresh_stage_a()
out = S.redamon_recon_status(project_id="pid-ok", target=TARGET, approved=True)
a = S.load_stage_state()["stages"]["A"]
check("stage A: endpoints exported -> catalog written and A done",
      out.get("stage_a_done") is True and a["status"] == "done", f"{out.get('stage_a_done')} {a['status']}")
check("stage A: the status response carries the catalog summary",
      out.get("surface", {}).get("status") == "ok" and out["surface"]["total"] == 2, str(out.get("surface"))[:200])
check("stage A: the catalog file exists for the target",
      sc.read_catalog(TMP, TARGET) is not None)

_fresh_stage_a()
_export["ret"] = (False, "", "cypher-shell failed: connection refused")
out = S.redamon_recon_status(project_id="pid-ok", target=TARGET, approved=True)
a = S.load_stage_state()["stages"]["A"]
check("stage A: export failure keeps A open (failed), never zero endpoints",
      out.get("stage_a_done") is False and a["status"] != "done" and a["run_status"] == "failed"
      and "endpoint export" in a.get("reason", "") and "failed" in a.get("reason", ""),
      f"{out.get('stage_a_done')} {a['status']} {a['run_status']} {a.get('reason')}")

_fresh_stage_a()
_export["ret"] = (True, "row\n", "")
out = S.redamon_recon_status(project_id="pid-ok", target=TARGET, approved=True)
a = S.load_stage_state()["stages"]["A"]
check("stage A: an export with zero rows keeps A open as complete-partial",
      out.get("stage_a_done") is False and a["status"] != "done" and a["run_status"] == "complete-partial",
      f"{out.get('stage_a_done')} {a['status']} {a['run_status']}")

# ---------------------------------------------------------------- crawl ingestion
crawl_text = "\n".join([
    "\x1b[32m[INF]\x1b[0m starting crawl",              # log noise: skipped
    "http://127.0.0.1:9/a?x=1&x=2",                      # in scope, kept
    "http://127.0.0.1:9/a?x=7",                          # same endpoint (param x): merged
    "http://192.0.2.99/out-of-scope",                    # out of scope: dropped
    "",
])
urls, skipped_lines = sc.records_from_url_lines(crawl_text, "katana")
check("crawl lines: ANSI-coloured log noise skipped and counted, URLs kept",
      len(urls) == 3 and skipped_lines == 1, f"{len(urls)} {skipped_lines}")
ing = S._ingest_crawl_output(TARGET, crawl_text, source="katana")
check("crawl ingest: out-of-scope URL dropped and counted, not stored",
      ing["out_of_scope_dropped"] == 1 and ing["added"] >= 1, str(ing))
cat = sc.read_catalog(TMP, TARGET)
stored = [e["url"] for e in (cat or {}).get("endpoints", [])]
check("crawl ingest: nothing out of scope reaches the catalog",
      not any("192.0.2.99" in u for u in stored), str(stored))
check("crawl ingest: merged with the RedAmon catalog (katana source recorded)",
      cat is not None and any("katana" in e.get("sources", []) for e in cat["endpoints"]),
      str(cat)[:200] if cat else "no catalog")
nothing = S._ingest_crawl_output(TARGET, "http://192.0.2.77/x\n", source="katana")
check("crawl ingest: all out of scope -> nothing written, nothing added",
      nothing["added"] == 0 and nothing["out_of_scope_dropped"] == 1, str(nothing))

# The REAL export refuses a bad project id before any query runs (no docker call).
ok_bad, _txt, why_bad = REAL_EXPORT('pid"; DETACH DELETE n //')
check("export: a project id with quotes is refused before any query",
      ok_bad is False and "plain identifier" in why_bad, f"{ok_bad} {why_bad}")

print()
print(f"surface-catalog checks: {PASS} passed, {FAIL} failed")
shutil.rmtree(TMP, ignore_errors=True)
if __name__ == "__main__":
    sys.exit(1 if FAIL else 0)
