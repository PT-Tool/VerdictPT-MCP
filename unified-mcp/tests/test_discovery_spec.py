#!/usr/bin/env python3
"""Checks for the discovery spec (CRAWLER_PIPELINE_TOOLS.md) mapped onto the stages.

  1. Coverage: every item in the spec is mapped to a stage with an allowed status.
  2. Stage A flags: the RedAmon profile names real project fields and leaves
     vhostSniEnabled off (shared-IP tenant risk).
  3. Parsers and planners: robots.txt, sitemaps (DOCTYPE refused), well-known
     OpenID metadata, API version candidates, verb matrix, JSON key planner,
     response diff, structural trap clusters, HTML forms.
  4. Wiring: deterministic_probe returns the parsed artifacts for a loopback
     fixture; _redamon_create_project sends the profile; the surface catalog
     keeps every record and records trap clusters.

Offline: a temp PIPELINE_DIR and a loopback fixture on an ephemeral port. No
RedAmon call (the HTTP helper is stubbed), no fixed ports, no live state.
Usage:
  <hexstrike venv python> -I tests/test_discovery_spec.py
"""
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
from pathlib import Path

UNIFIED_MCP = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="verdict-discovery-"))
(TMP / "runs").mkdir()
os.environ["PIPELINE_DIR"] = str(TMP)
sys.path.insert(0, str(UNIFIED_MCP))

import discovery_spec as ds  # noqa: E402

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


# ---------------------------------------------------------------- 1. coverage
SPEC_ITEMS = [
    "playwright", "katana", "jsfinder", "sourcemap", "gau", "wayback",
    "hakrawler", "ffuf", "feroxbuster", "robots", "virtual host", "openapi",
    "graphql", "well-known", "version", "arjun", "x8", "method matrix",
    "json body", "normalization", "dedupe", "route catalog", "form",
    "parameter index", "api schema", "scope", "rate", "state",
]
names = [row["item"].lower() for row in ds.COVERAGE]
for kw in SPEC_ITEMS:
    check("coverage: spec item mapped (%s)" % kw, any(kw in n for n in names),
          "no COVERAGE row names %r" % kw)
check("coverage: every status is in the allowed vocabulary",
      all(row["status"] in ds.ALLOWED_STATUS for row in ds.COVERAGE),
      str([r for r in ds.COVERAGE if r["status"] not in ds.ALLOWED_STATUS]))
check("coverage: every row names a stage and a mechanism",
      all(row.get("stage") and row.get("how") for row in ds.COVERAGE))
check("coverage: no row is an unlabelled gap (gap status must explain itself)",
      all(len(r["how"]) > 20 for r in ds.COVERAGE if r["status"] == "gap"))

# ---------------------------------------------------------------- 2. stage A flags
F = ds.REDAMON_DISCOVERY_FLAGS
check("flags: vhostSniEnabled is NOT set (shared-IP tenant risk)",
      "vhostSniEnabled" not in F)
check("flags: every other flag is True",
      all(v is True for k, v in F.items()))
for want in ("gauEnabled", "jsReconEnabled", "jsReconSourceMaps", "arjunEnabled",
             "kiterunnerEnabled", "openapiAutoDiscover", "graphqlCopEnabled", "ffufEnabled"):
    check("flags: %s set" % want, want in F)
SCHEMA = Path.home() / "tools/redamon/webapp/prisma/schema.prisma"
if SCHEMA.exists():
    schema_text = SCHEMA.read_text(encoding="utf-8", errors="replace")
    missing = [k for k in F if f"\n  {k} " not in schema_text]
    check("flags: every flag is a real RedAmon Project field (prisma schema)",
          not missing, str(missing))
else:
    print("SKIP: flags vs prisma schema (RedAmon schema not present)")

# ---------------------------------------------------------------- 3. parsers and planners
robots = ds.parse_robots(
    "User-agent: *\n# comment\nDisallow: /admin/   # trailing comment\n"
    "Disallow: /admin/\nAllow: /public\nSitemap: https://t.example/sitemap.xml\n"
    "garbage line\nDisallow:\n")
check("robots: disallow parsed, comment stripped, duplicate removed",
      robots["disallow"] == ["/admin/"], str(robots["disallow"]))
check("robots: allow and sitemap captured", robots["allow"] == ["/public"]
      and robots["sitemaps"] == ["https://t.example/sitemap.xml"], str(robots))
check("robots: user-agent captured", robots["user_agents"] == ["*"])

urlset = ('<?xml version="1.0"?><urlset><url><loc>https://t.example/a?x=1&amp;y=2</loc></url>'
          '<url><loc>ftp://t.example/nope</loc></url><url><loc>https://t.example/b</loc></url></urlset>')
sm = ds.parse_sitemap(urlset)
check("sitemap: urls parsed, entity decoded, non-http dropped",
      sm["urls"] == ["https://t.example/a?x=1&y=2", "https://t.example/b"], str(sm))
check("sitemap: urlset is not an index", sm["is_index"] is False)
idx = ds.parse_sitemap("<sitemapindex><sitemap><loc>https://t.example/s1.xml</loc></sitemap></sitemapindex>")
check("sitemap: sitemapindex flagged", idx["is_index"] is True and idx["urls"])
xxe = ds.parse_sitemap('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><urlset><url><loc>https://t.example/&e;</loc></url></urlset>')
check("sitemap: DOCTYPE/ENTITY refused, nothing parsed",
      xxe["refused"] and xxe["urls"] == [], str(xxe))

oid = ds.parse_openid_configuration(json.dumps({
    "issuer": "https://t.example", "authorization_endpoint": "https://t.example/auth",
    "token_endpoint": "https://t.example/token", "jwks_uri": "https://t.example/jwks",
    "scopes_supported": ["openid"]}))
check("well-known: openid endpoints extracted, non-endpoint keys skipped",
      oid["refused"] is None and oid["issuer"] == "https://t.example"
      and set(oid["endpoints"]) == {"authorization_endpoint", "token_endpoint", "jwks_uri"}, str(oid))
check("well-known: invalid JSON refused", ds.parse_openid_configuration("<html>")["refused"])
check("well-known: JSON array refused", ds.parse_openid_configuration("[1]")["refused"])

cands = ds.api_version_candidates(["/api/v2/users", "/api/v1/items"])
check("versions: sibling versions generated for a versioned path",
      "/api/v1/users" in cands and "/api/v3/users" in cands and "/api/v3/items" in cands, str(cands))
check("versions: known paths are not re-proposed",
      "/api/v2/users" not in cands and "/api/v1/items" not in cands)
check("versions: unversioned API roots proposed", "/api/v1/" in cands and "/api/v2/" in cands)
check("versions: no duplicates", len(cands) == len(set(cands)))

plan = ds.verb_matrix_plan(["https://t.example/a", "https://t.example/b"])
check("verbs: 7 verbs per URL, GET first per URL",
      len(plan) == 14 and plan[0] == {"url": "https://t.example/a", "method": "GET"}
      and plan[7] == {"url": "https://t.example/b", "method": "GET"}, str(plan[:2]))
diff = ds.verb_matrix_diff({"GET": 401, "HEAD": 401, "POST": 200, "PUT": 405, "DELETE": 404, "PATCH": 200, "OPTIONS": 200})
check("verbs: auth boundary (GET 401, POST 200) and write verbs flagged; 404/405 ignored",
      [x["method"] for x in diff["interesting"]] == ["OPTIONS", "PATCH", "POST"] or
      sorted(x["method"] for x in diff["interesting"]) == ["OPTIONS", "PATCH", "POST"], str(diff))
check("verbs: no GET baseline refused", ds.verb_matrix_diff({"POST": 200})["refused"])

keys = ds.json_key_plan(["name", "a b", "1bad", "name", "qty"], cap=10)
check("json keys: invalid and duplicate keys dropped",
      [json.loads(k) for k in keys] == [{"name": "verdict-probe"}, {"qty": "verdict-probe"}], str(keys))
check("json keys: planner adds no privileged keys on its own",
      all(k not in json.dumps(keys) for k in ("is_admin", "role", "price")))

check("diff: status change flagged",
      ds.diff_responses({"status": 200, "length": 900}, {"status": 401, "length": 900})["differs"])
check("diff: small length move not flagged",
      not ds.diff_responses({"status": 200, "length": 900}, {"status": 200, "length": 920})["differs"])
check("diff: large length move flagged",
      ds.diff_responses({"status": 200, "length": 900}, {"status": 200, "length": 2000})["differs"])

check("structural key: numeric, date, uuid segments tokenised",
      ds.structural_key("/cal/2026-11-30/42/9f8e7d6c-1111-2222-3333-444455556666")
      == "/cal/{date}/{n}/{id}", ds.structural_key("/cal/2026-11-30/42/9f8e7d6c-1111-2222-3333-444455556666"))
calendar = ["/cal/2026/%02d/%02d" % (m, d) for m in range(1, 4) for d in range(1, 11)]
traps = ds.cluster_traps(calendar + ["/about", "/contact"], cap=5)
check("traps: a 30-page calendar cluster is flagged, sampled to cap",
      len(traps["trap_clusters"]) == 1 and list(traps["trap_clusters"].values())[0]["count"] == 30
      and len([p for p in traps["probe_set"] if p.startswith("/cal/")]) == 5, str(traps)[:300])
check("traps: ordinary paths kept whole", "/about" in traps["probe_set"] and "/contact" in traps["probe_set"])

FORM_HTML = """<html><body>
<form action="login.php" method="post">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="hidden" name="user_token" value="abc123">
  <input type="submit" name="Login" value="Login">
  <input type="text" value="no name is skipped">
  <textarea name="notes">x</textarea>
  <select name="level"><option>1</option></select>
</form>
<form action="/search" method="GET"><input name="q"></form>
</body></html>"""
forms = ds.extract_forms(FORM_HTML, "https://t.example/dvwa/vulnerabilities/login/")
check("forms: two forms found", len(forms) == 2, str(len(forms)))
f0 = forms[0]
check("forms: POST method and relative action resolved against the page URL",
      f0["method"] == "POST"
      and f0["action_url"] == "https://t.example/dvwa/vulnerabilities/login/login.php", str(f0)[:200])
names_types = {(x["name"], x["type"]) for x in f0["fields"]}
check("forms: field names, types, hidden token default captured",
      ("username", "text") in names_types and ("password", "password") in names_types
      and ("notes", "textarea") in names_types and ("level", "select") in names_types
      and any(x["name"] == "user_token" and x["value"] == "abc123" for x in f0["fields"]),
      str(names_types))
check("forms: unnamed input skipped", all(x["name"] for x in f0["fields"]))
check("forms: absolute-path action resolved from the origin",
      forms[1]["action_url"] == "https://t.example/search" and forms[1]["method"] == "GET")

pp = ds.postprocess_probe("/robots.txt", 200, {}, "Disallow: /x\n", "https://t.example/robots.txt")
check("postprocess: robots.txt parsed", pp.get("robots", {}).get("disallow") == ["/x"], str(pp))
check("postprocess: non-200 returns nothing", ds.postprocess_probe("/robots.txt", 404, {}, "x", "u") == {})
check("postprocess: plain text on an ordinary path returns nothing",
      ds.postprocess_probe("/notes.txt", 200, {"Content-Type": "text/plain"}, "hi", "u") == {})
pp = ds.postprocess_probe("/page", 200, {"content-type": "text/html; charset=utf-8"},
                          FORM_HTML, "https://t.example/page")
check("postprocess: HTML response gets forms (header name case-insensitive)",
      len(pp.get("forms", [])) == 2, str(list(pp)))

# ---------------------------------------------------------------- 4. wiring
class _H(http.server.BaseHTTPRequestHandler):
    ROUTES = {
        "/robots.txt": ("text/plain", b"User-agent: *\nDisallow: /admin/\nSitemap: http://127.0.0.1/s.xml\n"),
        "/sitemap.xml": ("application/xml", b'<urlset><url><loc>http://127.0.0.1/a</loc></url></urlset>'),
        "/.well-known/openid-configuration": ("application/json",
            b'{"issuer":"http://127.0.0.1","token_endpoint":"http://127.0.0.1/token"}'),
        "/form.html": ("text/html", FORM_HTML.encode()),
    }

    def do_GET(self):
        ctype, body = self.ROUTES.get(self.path.split("?", 1)[0], ("text/plain", b"nope"))
        code = 200 if self.path.split("?", 1)[0] in self.ROUTES else 404
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


SRV = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
PORT = SRV.server_address[1]
threading.Thread(target=SRV.serve_forever, daemon=True).start()
TARGET = f"http://127.0.0.1:{PORT}/"
(TMP / "scope.txt").write_text("# scope\n" + TARGET + "\n")

import server as S  # noqa: E402


def set_stages(done=(), na=()):
    st = S._default_stage_state(TARGET)
    for s in done:
        st["stages"][s]["status"] = "done"
    for s in na:
        st["stages"][s]["status"] = "na"
    S.save_stage_state(st)


set_stages(done=["A", "B"], na=["D"])
r = S.deterministic_probe(target=TARGET, path="/robots.txt", stage="C", approved=True)
check("wiring: probe of /robots.txt returns parsed robots",
      r.get("status") == "ok" and r.get("robots", {}).get("disallow") == ["/admin/"], str(r)[:300])
r = S.deterministic_probe(target=TARGET, path="/sitemap.xml", stage="C", approved=True)
check("wiring: probe of /sitemap.xml returns sitemap urls",
      r.get("sitemap", {}).get("urls") == ["http://127.0.0.1/a"], str(r)[:300])
r = S.deterministic_probe(target=TARGET, path="/.well-known/openid-configuration", stage="C", approved=True)
check("wiring: probe of openid-configuration returns endpoints",
      r.get("openid_configuration", {}).get("endpoints", {}).get("token_endpoint") == "http://127.0.0.1/token", str(r)[:300])
r = S.deterministic_probe(target=TARGET, path="/form.html", stage="C", approved=True)
check("wiring: probe of an HTML page returns its forms, resolved to the probed page",
      len(r.get("forms", [])) == 2 and r["forms"][0]["action_url"] == f"http://127.0.0.1:{PORT}/login.php",
      str(r.get("forms"))[:300])
r = S.deterministic_probe(target=TARGET, path="/robots.txt", stage="C", approved=False)
check("wiring: an unapproved probe still returns a proposal, not parsed output",
      r.get("status") == "proposal_only" and "robots" not in r, str(r)[:200])

# Stage A project create carries the discovery profile and no vhost flag.
sent = {}


def _fake_http(opener, method, path, body=None, **kw):
    sent.update({"method": method, "path": path, "body": body})
    return 201, {"id": "proj-test-1"}


_real_http = S._redamon_http
S._redamon_http = _fake_http
try:
    pid, status, err = S._redamon_create_project(None, "https://verdict-lab.example/dvwa/")
finally:
    S._redamon_http = _real_http
body = sent.get("body") or {}
check("stage A: project create sends the discovery profile",
      pid == "proj-test-1" and all(body.get(k) is True for k in ds.REDAMON_DISCOVERY_FLAGS),
      str(sorted(body))[:300])
check("stage A: project create never sends vhostSniEnabled", "vhostSniEnabled" not in body)
check("stage A: project create keeps its own name/guardrail fields",
      body.get("targetDomain") == "verdict-lab.example" and body.get("targetGuardrailEnabled") is False)

# Catalog keeps every record and records trap clusters.
import surface_catalog as sc  # noqa: E402
recs = [sc.make_record("https://t.example", "/cal/2026/%02d/%02d" % (1, d), "GET", "katana")
        for d in range(1, 13)]
recs.append(sc.make_record("https://t.example", "/about", "GET", "katana"))
sc.write_catalog(str(TMP), "https://t.example/", "p1", recs, 0, "2026-11-30T00:00:00+00:00")
doc = sc.read_catalog(str(TMP), "https://t.example/")
check("catalog: every endpoint record kept (trap cluster is not deleted)",
      doc is not None and len(doc["endpoints"]) == len(recs), str(doc and len(doc["endpoints"])))
check("catalog: trap cluster recorded for the calendar",
      doc is not None and any(v["count"] == 12 for v in doc.get("trap_clusters", {}).values()),
      str(doc and doc.get("trap_clusters")))

SRV.shutdown()
print()
print(f"discovery-spec checks: {PASS} passed, {FAIL} failed")
shutil.rmtree(TMP, ignore_errors=True)
if __name__ == "__main__":
    sys.exit(1 if FAIL else 0)
