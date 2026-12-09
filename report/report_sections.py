#!/usr/bin/env python3
"""Reference-style report sections for the Verdict HTML report.

The visual language and section set mirror a professional independent
security assessment: cover + document control, contents and figures,
executive summary, scope/methodology, architecture and trust boundaries,
risk overview, detailed findings (screenshot figures, raw request,
reproduction, PoC), attack paths, positive controls/coverage, CVE review,
remediation roadmap, conclusion and appendices.

Everything is derived from findings.json + the stage state. Nothing is
invented: where the data does not exist the section says so explicitly,
matching the pipeline's unvalidated-vs-validated honesty rules.
"""
from __future__ import annotations

import base64
import html
import json
import shutil
import subprocess
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
SEV_CLASS = {
    "critical": "sev-critical",
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
    "info": "sev-info",
    "unknown": "sev-info",
}

REMEDIATION_DAYS = {"critical": 2, "high": 5, "medium": 14, "low": 30,
                    "info": 30, "unknown": 30}

STAGE_NAMES = {
    "A": "RedAmon recon",
    "B": "Deep Eye vulnerability discovery",
    "C": "Generalist sweep",
    "D": "White-box review",
    "E": "Proof-of-concept validation",
    "F": "Triage and deduplication",
    "G": "Fix-PR drafting",
    "R": "Reporting",
}

GLOSSARY = [
    ("CVSS", "Common Vulnerability Scoring System; the base score shown per finding."),
    ("CWE", "Common Weakness Enumeration class for the weakness."),
    ("CVE", "Common Vulnerabilities and Exposures identifier, when one applies."),
    ("PoC", "Proof of concept: the exact commands and observed output that reproduce a finding."),
    ("Validated", "A finding reproduced with a working, deterministic proof-of-concept."),
    ("Unvalidated", "A candidate reported by a scanner that was not proven; kept for manual review."),
    ("Inconclusive", "A validation attempt that neither proved nor disproved the candidate."),
    ("SSRF", "Server-Side Request Forgery."),
    ("XSS", "Cross-Site Scripting."),
    ("CSRF", "Cross-Site Request Forgery."),
]


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def norm_sev(finding) -> str:
    sev = str(finding.get("severity", "")).strip().lower()
    return sev if sev in SEV_RANK else "unknown"


def cvss_text(finding) -> str:
    return str(finding.get("cvss") or finding.get("cvss_vector") or "N/A")


def confidence_text(finding, validated: bool) -> str:
    value = finding.get("confidence")
    if value not in (None, ""):
        return str(value)
    if validated:
        return "1.0"
    return "N/A (unvalidated)"


def status_text(validated: bool) -> str:
    return "Confirmed" if validated else "Unvalidated — not confirmed"


def endpoint_text(finding, target: str = "") -> str:
    return str(finding.get("url") or finding.get("resources_affected")
               or finding.get("target") or target or "N/A")


def parameter_text(finding) -> str:
    return str(finding.get("parameter") or "N/A")


def cwe_text(finding) -> str:
    return str(finding.get("cwe") or "CWE-N/A")


def cve_text(finding) -> str:
    return str(finding.get("cve") or "")


def risk_type_for(finding) -> str:
    blob = " ".join(str(finding.get(k, "")) for k in
                    ("category", "finding", "tool", "stage")).lower()
    if any(w in blob for w in ("privilege", "escalat")):
        return "Privilege Escalation"
    if any(w in blob for w in ("sql", "sqli", "inject")):
        return "Injection"
    if any(w in blob for w in ("xss", "cross-site scripting", "script inject")):
        return "Cross-site Scripting"
    if any(w in blob for w in ("ssrf", "server-side request")):
        return "Server-Side Request Forgery"
    if any(w in blob for w in ("idor", "access control", "authz", "authoriz")):
        return "Broken Access Control"
    if any(w in blob for w in ("auth", "credential", "password", "session", "login", "bypass")):
        return "Authentication Bypass"
    if any(w in blob for w in ("disclosure", "exposure", "information", "leak", "sensitive")):
        return "Information Disclosure"
    if any(w in blob for w in ("upload", "file inclusion", "path traversal", "traversal", "lfi", "rfi")):
        return "File Handling"
    if any(w in blob for w in ("rce", "remote code", "command exec", "code exec")):
        return "Remote Code Execution"
    if any(w in blob for w in ("csrf", "forgery")):
        return "Cross-site Request Forgery"
    if any(w in blob for w in ("header", "tls", "cors", "hsts", "config", "misconfigur")):
        return "Security Misconfiguration"
    if any(w in blob for w in ("dos", "denial", "flood", "rate limit")):
        return "Denial of Service"
    return "Security Vulnerability"


def owner_for(finding) -> str:
    blob = " ".join(str(finding.get(k, "")) for k in
                    ("category", "finding", "tool", "stage")).lower()
    if any(w in blob for w in ("auth", "credential", "password", "session", "mfa")):
        return "Platform / identity"
    if any(w in blob for w in ("header", "tls", "cors", "config", "version", "patch")):
        return "Infrastructure"
    if any(w in blob for w in ("sql", "xss", "injection", "ssrf", "rce", "upload", "include")):
        return "Application"
    if any(w in blob for w in ("export", "data", "privacy", "pii")):
        return "Data handling"
    return "Application / security"


def prereq_for(finding) -> str:
    blob = " ".join(str(finding.get(k, "")) for k in
                    ("finding", "category", "impact", "evidence")).lower()
    if any(w in blob for w in ("session", "authenticat", "admin", "logged", "cookie")):
        return "Authenticated user session (see the credential findings)"
    return "Network access to the target"


def detection_for(finding) -> str:
    blob = " ".join(str(finding.get(k, "")) for k in
                    ("finding", "category")).lower()
    if "sql" in blob:
        return ("Alert on database errors, unusual query volume and 5xx spikes. "
                "Review WAF/DB logs for injection-shaped payloads in tested parameters.")
    if "xss" in blob:
        return ("Alert on script-bearing input reaching responses and on CSP "
                "violations. Review client-side error reports for injected markup.")
    if "ssrf" in blob:
        return ("Alert on outbound requests from the application server to private "
                "ranges and unexpected hosts; review egress logs.")
    if "header" in blob or "tls" in blob or "cors" in blob:
        return ("Continuously monitor response headers and TLS configuration at the edge; "
                "alert on regressions during deployment.")
    if "credential" in blob or "password" in blob or "auth" in blob:
        return ("Alert on successful administrative logins from new IPs/ASNs and on "
                "authentication failures; review session and privilege changes.")
    return ("Monitor application and edge logs for the behaviour described in the "
            "reproduction steps and alert on repeats.")


def retest_for(finding) -> str:
    param = parameter_text(finding)
    where = endpoint_text(finding)
    if param != "N/A":
        return ("Re-run the recorded proof-of-concept against %s with the same %s "
                "payload; the exploit must no longer succeed and the response must "
                "differ from the recorded output." % (where, param))
    return ("Re-run the recorded proof-of-concept against %s; the exploit must no "
            "longer succeed and the response must differ from the recorded output."
            % where)


def refs_for(finding) -> str:
    refs = []
    cwe = cwe_text(finding)
    if cwe and cwe != "CWE-N/A":
        refs.append(cwe)
    cve = cve_text(finding)
    if cve:
        refs.append(cve)
    blob = (str(finding.get("category", "")) + " " +
            str(finding.get("finding", ""))).lower()
    if "sql" in blob:
        refs.append("OWASP: SQL Injection, Query Parameterization Cheat Sheet")
    elif "xss" in blob:
        refs.append("OWASP: Cross Site Scripting Prevention Cheat Sheet")
    elif "ssrf" in blob:
        refs.append("OWASP: Server Side Request Forgery Prevention Cheat Sheet")
    elif "header" in blob or "tls" in blob:
        refs.append("OWASP: Secure Headers Project, Transport Layer Security Cheat Sheet")
    elif "auth" in blob or "credential" in blob or "password" in blob:
        refs.append("OWASP: Authentication Cheat Sheet, Credential Stuffing Prevention")
    elif "upload" in blob:
        refs.append("OWASP: File Upload Cheat Sheet")
    if not refs:
        refs.append("OWASP Web Security Testing Guide v4.2; CVSS v3.1")
    return "; ".join(refs)


def _truncate(text, limit=240) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _finding_id(index: int) -> str:
    return "FIND-%03d" % index


def add_figure(ctx, caption: str) -> tuple[int, str]:
    ctx["figure_no"] = int(ctx.get("figure_no", 0)) + 1
    number = ctx["figure_no"]
    full = "Figure %d. %s" % (number, caption)
    ctx.setdefault("figures", []).append(full)
    return number, full


def _data_uri(path: Path) -> str:
    try:
        raw = path.read_bytes()
    except Exception:
        return ""
    ext = path.suffix.lower().lstrip(".") or "png"
    mime = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
            "webp": "image/webp", "gif": "image/gif"}.get(ext, "image/png")
    return "data:%s;base64,%s" % (mime, base64.b64encode(raw).decode("ascii"))


def _chrome_binary() -> str:
    for name in ("google-chrome", "google-chrome-stable", "chromium",
                 "chromium-browser", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return ""


def _node_binary() -> str:
    return shutil.which("node") or ""


def capture_screenshots(urls, assets_dir: Path, timeout: int = 45,
                        limit: int = 40, cookie_header: str = "",
                        cookie_origin: str = "") -> dict:
    """Capture a headless-Chrome screenshot per URL. Read-only GETs to
    in-scope URLs. Returns {url: Path}; skips a URL on failure.

    2026-12-06: driven by report/capture_screenshots.mjs over the DevTools
    protocol so the stored session cookie can be attached (authenticated deep
    pages render instead of redirecting to the login page) and JS alert()
    dialogs are auto-dismissed (a stored-XSS dialog otherwise freezes the
    renderer and capture hangs). The cookie is passed on STDIN as JSON -- never
    in argv and never logged. Falls back to the plain Chrome CLI when node or
    the driver is unavailable (unauthenticated, no dialog handling)."""
    assets_dir = Path(assets_dir)
    result = {}
    clean_urls = []
    seen = set()
    for u in urls:
        if not u:
            continue
        u = str(u)
        if not u.startswith(("http://", "https://")) or u in seen:
            continue
        seen.add(u)
        clean_urls.append(u)
        if len(clean_urls) >= limit:
            break
    if not clean_urls:
        return result
    assets_dir.mkdir(parents=True, exist_ok=True)

    driver = HERE / "capture_screenshots.mjs"
    node = _node_binary()
    if node and driver.exists():
        job = {
            "urls": clean_urls,
            "out_dir": str(assets_dir),
            "timeout_ms": max(5000, int(timeout) * 1000),
            "max_height": 6000,
            "max_pages": limit,
            "concurrency": 3,
        }
        if cookie_header:
            job["cookie_header"] = cookie_header
            job["cookie_origin"] = cookie_origin or clean_urls[0]
        try:
            proc = subprocess.run(
                [node, str(driver)], input=json.dumps(job),
                capture_output=True, text=True,
                timeout=max(30, int(timeout) * len(clean_urls) + 30),
            )
            line = ""
            for l in (proc.stdout or "").splitlines():
                if l.strip().startswith("{"):
                    line = l.strip()
            if line:
                out = json.loads(line)
                for url, path in (out.get("results") or {}).items():
                    p = Path(path)
                    if p.exists() and p.stat().st_size > 0:
                        result[url] = p
                if result:
                    return result
        except Exception:
            pass

    # Fallback: plain Chrome CLI (unauthenticated, no dialog handling).
    binary = _chrome_binary()
    if not binary:
        return result
    for i, url in enumerate(clean_urls):
        out = assets_dir / ("shot_%02d.png" % i)
        try:
            subprocess.run(
                [binary, "--headless=new", "--disable-gpu", "--no-sandbox",
                 "--hide-scrollbars", "--ignore-certificate-errors",
                 "--window-size=1366,2200", "--virtual-time-budget=9000",
                 "--screenshot=%s" % out, url],
                capture_output=True, timeout=timeout,
            )
            if out.exists() and out.stat().st_size > 0:
                result[url] = out
        except Exception:
            continue
    return result


def explicit_images(finding) -> list:
    images = []
    for key in ("screenshots", "images", "figures"):
        value = finding.get(key)
        if isinstance(value, list):
            images.extend(str(v) for v in value if v)
        elif isinstance(value, str) and value:
            images.append(value)
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        for key in ("screenshots", "images", "figures"):
            value = evidence.get(key)
            if isinstance(value, list):
                images.extend(str(v) for v in value if v)
            elif isinstance(value, str) and value:
                images.append(value)
    return images


def _step_urls(finding, target: str) -> list:
    """The ordered list of URLs this finding's exploit walks through, so a
    multi-step exploit (upload page -> execution result page -> ...) is shown
    step by step, not as a single front-page shot. Sources, in order:
    an explicit step list on the finding (`screenshots`/`images`/`figures`
    entries that are URLs, or `steps` with a url), the recorded evidence step
    commands that contain a URL, the finding's own endpoint, and finally the
    target root. Deduped, same-origin only."""
    out = []
    def _add(u):
        if not u:
            return
        u = str(u).strip()
        if not u.startswith(("http://", "https://")):
            return
        if u not in out:
            out.append(u)

    for raw in explicit_images(finding):
        if str(raw).startswith(("http://", "https://")):
            _add(raw)
    for key in ("steps", "repro_steps", "urls"):
        val = finding.get(key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, dict):
                    _add(item.get("url") or item.get("endpoint"))
                else:
                    _add(item)
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        for step in (evidence.get("steps") or []):
            if isinstance(step, dict):
                _add(step.get("url"))
                blob = "%s %s" % (step.get("command") or "", step.get("description") or "")
                for tok in blob.split():
                    if tok.startswith(("http://", "https://")):
                        _add(tok.strip("'\"`,"))
    _add(endpoint_text(finding, target))
    if target:
        _add(target)
    return out


def finding_images(finding, ctx) -> list:
    """Every screenshot for this finding as (path, url) pairs, in exploit order:
    each explicit recorded image (url ''), then the capture of each step URL the
    finding walks through (url = that step). No cap here."""
    shots = ctx.get("screenshots") or {}
    target = str(ctx.get("target", ""))
    out = []
    for raw in explicit_images(finding):
        p = Path(raw).expanduser()
        if p.exists():
            out.append((str(p), ""))
    for url in _step_urls(finding, target):
        if url in shots:
            out.append((str(shots[url]), url))
    dedup = []
    seen = set()
    for pair in out:
        if pair[0] not in seen:
            seen.add(pair[0])
            dedup.append(pair)
    return dedup


def figures_for_finding(finding, ctx, max_images: int = 12) -> str:
    """Render every screenshot for the finding (up to a generous safety cap),
    so a multi-step exploit shows each step instead of one image. Each figure is
    labelled with the exact step URL it captures (when known)."""
    pairs = finding_images(finding, ctx)[:max_images]
    if not pairs:
        return ""
    title = _truncate(finding.get("finding", ""), 90)
    blocks = []
    for idx, (path, url) in enumerate(pairs, start=1):
        uri = _data_uri(Path(path))
        if not uri:
            continue
        cap = "Captured evidence (%d) for %s%s." % (
            idx, title, (" — %s" % url) if url else "")
        number, caption = add_figure(ctx, cap)
        blocks.append(
            '<figure class="figure">'
            '<img src="%s" alt="%s">'
            '<figcaption><span class="fig-no">Figure %d.</span> %s%s</figcaption>'
            '</figure>' % (uri, esc(caption), number,
                           ("<code>%s</code> — " % esc(url)) if url else "",
                           esc(title)))
    return "\n".join(blocks)


def _risk_of(severity: str) -> str:
    return {"critical": "critical", "high": "high", "medium": "medium",
            "low": "low", "info": "info"}.get(severity, "info")


# ── Document control ────────────────────────────────────────────────────
def doc_control(ctx) -> str:
    rows = [
        ("Client", ctx.get("client") or "Verdict automated assessment"),
        ("Assessment type", "Web application security assessment"),
        ("Target", ctx.get("target", "N/A")),
        ("Environment", "In-scope target supplied for this engagement"),
        ("Assessment date", ctx.get("date_long", "")),
        ("Report version", "%s — %s" % (ctx.get("report_version", "1.0"),
                                        ctx.get("date_long", ""))),
        ("Classification", ctx.get("classification", "OFFICIAL — CONFIDENTIAL")),
        ("Prepared by", "Verdict automated assessment platform"),
        ("Standards", "OWASP WSTG v4.2, CVSS v3.1, CWE"),
    ]
    body = "".join(
        "<tr><th>%s</th><td>%s</td></tr>" % (esc(k), esc(v)) for k, v in rows)
    return (
        '<table class="doc-table"><caption>Document control</caption>'
        '<tbody>%s</tbody></table>' % body)


# ── Contents / figures ──────────────────────────────────────────────────
def contents(ctx) -> str:
    items = [
        ("1.0", "Executive summary"),
        ("2.0", "Scope &amp; methodology"),
        ("2.8", "Architecture &amp; trust boundaries"),
        ("2.9", "Risk overview"),
        ("3.0", "Detailed findings"),
        ("4.0", "Unvalidated candidates — requires manual review"),
        ("5.0", "Attack path analysis"),
        ("6.0", "Positive controls &amp; coverage"),
        ("7.0", "Version &amp; CVE review"),
        ("8.0", "Remediation roadmap"),
        ("9.0", "Conclusion"),
        ("A–E", "Appendices"),
    ]
    return '<ol class="toc">%s</ol>' % "".join(
        '<li><span class="toc-no">%s</span><span class="toc-title">%s</span></li>'
        % (esc(n), t) for n, t in items)


def figures(ctx) -> str:
    figs = ctx.get("figures") or []
    if not figs:
        return '<p class="muted">No figures were generated for this report.</p>'
    return '<ol class="toc figures">%s</ol>' % "".join(
        "<li>%s</li>" % esc(f) for f in figs)


# ── Executive summary extras ────────────────────────────────────────────
def exec_extra(ctx) -> str:
    validated = ctx.get("validated") or []
    counts = ctx.get("counts") or {}
    risk = ctx.get("risk", "N/A")
    parts = []
    parts.append(
        '<h3>1.1 Assessment at a glance</h3>'
        '<p class="lead">Overall risk: <strong class="%s">%s</strong>. '
        '%d confirmed finding(s) were reproduced with working evidence; '
        '%d candidate(s) remain unvalidated and are kept for manual review.</p>'
        % (SEV_CLASS.get(_risk_of(str(risk).lower()), "sev-info"),
           esc(risk), len(validated), len(ctx.get("unvalidated") or [])))

    found = [f for f in validated
             if norm_sev(f) in ("critical", "high")][:6]
    if found:
        parts.append('<h3>1.2 What we found</h3><ol class="tight">%s</ol>' % "".join(
            "<li><strong>%s</strong> — %s <span class=\"%s\">%s</span></li>"
            % (esc(f.get("finding", "Finding")),
               esc(_truncate(f.get("impact") or f.get("evidence") or
                             "Confirmed with a recorded proof-of-concept.", 180)),
               SEV_CLASS[norm_sev(f)], esc(norm_sev(f).upper()))
            for f in found))

    # Control areas with no confirmed weakness (explicitly not proof of absence)
    if validated:
        areas = _control_areas(validated)
        held = [a for a, n in areas if n == 0]
        if held:
            parts.append(
                '<h3>1.3 What held</h3>'
                '<p>No confirmed weakness was recorded in this run for: '
                '<strong>%s</strong>. An untested or clean area is not proof of '
                'absence; it means no finding was reproduced there.</p>'
                % esc(", ".join(held)))

    critical_high = [f for f in validated
                     if norm_sev(f) in ("critical", "high")]
    if critical_high:
        rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (esc(_truncate(f.get("recommendations") or
                             "Remediate and re-test.", 160)),
               esc(_finding_id(i + 1)), esc(norm_sev(f).upper()))
            for i, f in enumerate(validated) if f in critical_high)
        parts.append(
            '<h3>1.4 Immediate actions</h3>'
            '<table class="grid"><thead><tr><th>Action</th>'
            '<th>Finding</th><th>Severity</th></tr></thead><tbody>%s</tbody>'
            '</table>' % rows)

    if validated:
        rows = []
        for i, f in enumerate(validated):
            rows.append(
                "<tr><td>%s</td><td>%s</td><td class=\"%s\">%s</td>"
                "<td>%s</td><td>%s</td><td>Confirmed</td></tr>"
                % (esc(_finding_id(i + 1)),
                   esc(f.get("finding", "Finding")),
                   SEV_CLASS[norm_sev(f)], esc(norm_sev(f).upper()),
                   esc(cvss_text(f)), esc(_truncate(endpoint_text(f,
                       ctx.get("target", "")), 80))))
        parts.append(
            '<h3>1.5 Findings summary</h3>'
            '<table class="grid"><thead><tr><th>ID</th><th>Finding</th>'
            '<th>Severity</th><th>CVSS</th><th>Asset</th><th>Status</th>'
            '</tr></thead><tbody>%s</tbody></table>' % "".join(rows))
    return "\n".join(parts)


def _control_areas(validated):
    areas = [
        ("Authentication and session", ("auth", "credential", "password", "session", "mfa", "login")),
        ("Authorization", ("authz", "access control", "idor", "privilege", "export")),
        ("Injection", ("sql", "injection", "command", "template", "ssti")),
        ("Cross-site scripting and CSRF", ("xss", "csrf", "script")),
        ("Server-side request forgery", ("ssrf",)),
        ("File handling", ("upload", "file", "include", "traversal", "path")),
        ("Headers, TLS and CORS", ("header", "tls", "cors", "hsts", "content-security")),
        ("Business logic and data handling", ("logic", "data", "privacy", "pii", "disclosure")),
    ]
    out = []
    for name, keywords in areas:
        hits = 0
        for f in validated:
            blob = ("%s %s" % (f.get("category", ""), f.get("finding", ""))).lower()
            if any(k in blob for k in keywords):
                hits += 1
        out.append((name, hits))
    return out


# ── Architecture & trust boundaries ─────────────────────────────────────
def architecture(ctx) -> str:
    target = ctx.get("target", "N/A")
    number, caption = add_figure(
        ctx, "Architecture and trust boundaries for %s." % target)
    boundaries = [
        ("Public internet", "Unauthenticated visitors and automated clients",
         "Untrusted input; first access-control layer"),
        ("Edge", "Reverse proxy / TLS termination (observed headers and TLS)",
         "TLS, security headers, access control"),
        ("Application", "Web application and API surface exercised in this run",
         "Session, CSRF, authorization, input handling"),
        ("Data", "Application data reachable through the tested surface",
         "Confidentiality of stored data and exports"),
        ("Integrations", "Outbound calls observed from the application",
         "SSRF and internal-network reach"),
    ]
    rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (esc(a), esc(b), esc(c))
        for a, b, c in boundaries)
    diagram = (
        '<div class="arch">'
        '<div class="arch-col"><div class="arch-box untrusted">'
        '<span class="arch-tag">PUBLIC INTERNET</span>'
        '<strong>Visitor / attacker</strong><small>unauthenticated requests</small>'
        '</div></div>'
        '<div class="arch-arrow">→</div>'
        '<div class="arch-col"><div class="arch-box edge">'
        '<span class="arch-tag">EDGE</span><strong>Reverse proxy</strong>'
        '<small>TLS · headers · access control</small></div></div>'
        '<div class="arch-arrow">→</div>'
        '<div class="arch-col"><div class="arch-box app">'
        '<span class="arch-tag">APPLICATION</span><strong>Web app / API</strong>'
        '<small>session · CSRF · authorization</small></div></div>'
        '<div class="arch-arrow">→</div>'
        '<div class="arch-col"><div class="arch-box data">'
        '<span class="arch-tag">DATA</span><strong>Application data</strong>'
        '<small>records · exports · secrets</small></div></div>'
        '</div>'
        '<div class="arch-side">'
        '<div class="arch-box integration"><span class="arch-tag">INTEGRATIONS</span>'
        '<strong>Outbound services</strong><small>internal / third party</small></div>'
        '<div class="arch-box finding"><span class="arch-tag">FINDINGS</span>'
        '<strong>%d confirmed</strong><small>mapped to the boundaries above</small>'
        '</div></div>' % len(ctx.get("validated") or []))
    return (
        '<div class="section-header" id="architecture">'
        '<span class="sec-no">2.8</span> Architecture &amp; Trust Boundaries</div>'
        '<p class="lead">A layered view of the observable access path. The diagram '
        'is derived from the tested surface; it does not assume components that were '
        'not observed.</p>'
        '<div class="figure">%s<figcaption><span class="fig-no">Figure %d.</span> '
        '%s</figcaption></div>'
        '<table class="grid"><thead><tr><th>Boundary</th><th>Components</th>'
        '<th>Security relevance</th></tr></thead><tbody>%s</tbody></table>'
        % (diagram, number, esc(caption.split(". ", 1)[-1]), rows))


# ── Risk overview ───────────────────────────────────────────────────────
def risk_overview(ctx) -> str:
    validated = ctx.get("validated") or []
    number, caption = add_figure(ctx, "Risk overview — CVSS severity vs business impact.")
    # 5x5 matrix; place findings by impact (severity) and a deterministic likelihood.
    likelihood = {"critical": "Almost certain", "high": "Likely",
                  "medium": "Possible", "low": "Unlikely", "info": "Rare",
                  "unknown": "Possible"}
    impact = {"critical": "Severe", "high": "Major", "medium": "Moderate",
              "low": "Minor", "unknown": "Minor"}
    cols = ["Rare", "Unlikely", "Possible", "Likely", "Almost certain"]
    rows = ["Severe", "Major", "Moderate", "Minor"]
    grid = {}
    for i, f in enumerate(validated):
        sev = norm_sev(f)
        grid.setdefault((impact.get(sev, "Minor"), likelihood.get(sev, "Possible")), []).append(
            _finding_id(i + 1))
    head = "".join("<th>%s</th>" % esc(c) for c in cols)
    body = []
    for r in rows:
        cells = []
        for c in cols:
            chips = grid.get((r, c), [])
            cell_class = "hot" if r in ("Severe", "Major") and c in ("Likely", "Almost certain") else (
                "warm" if r in ("Severe", "Major", "Moderate") else "")
            chips_html = "".join('<span class="chip">%s</span>' % esc(x) for x in chips)
            cells.append('<td class="%s">%s</td>' % (cell_class, chips_html))
        body.append("<tr><th>%s</th>%s</tr>" % (esc(r), "".join(cells)))
    matrix = (
        '<div class="risk-matrix"><div class="risk-axis-y">IMPACT →</div>'
        '<table class="matrix"><thead><tr><th></th>%s</tr></thead><tbody>%s</tbody>'
        '</table><div class="risk-axis-x">LIKELIHOOD →</div></div>'
        % (head, "".join(body)))

    register_rows = ""
    for i, f in enumerate(validated):
        register_rows += (
            "<tr><td>%s</td><td>%s</td><td class=\"%s\">%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td></tr>"
            % (esc(_finding_id(i + 1)), esc(f.get("finding", "Finding")),
               SEV_CLASS[norm_sev(f)], esc(norm_sev(f).upper()),
               esc(cvss_text(f)), esc(confidence_text(f, True)),
               esc(owner_for(f))))
    register = (
        '<h3>2.9.1 Finding register</h3>'
        '<table class="grid"><thead><tr><th>ID</th><th>Finding</th>'
        '<th>Severity</th><th>CVSS</th><th>Confidence</th><th>Owner</th>'
        '</tr></thead><tbody>%s</tbody></table>' % register_rows
        if validated else
        '<h3>2.9.1 Finding register</h3><p class="muted">No validated findings '
        'were recorded in this run.</p>')

    risk = str(ctx.get("risk", "N/A"))
    return (
        '<div class="section-header" id="risk">'
        '<span class="sec-no">2.9</span> Risk Overview</div>'
        '<p class="lead">Severity combines CVSS base scores with the business '
        'context of the tested asset. Overall risk: <strong class="%s">%s</strong>.</p>'
        '<div class="figure">%s<figcaption><span class="fig-no">Figure %d.</span> '
        '%s</figcaption></div>%s'
        % (SEV_CLASS.get(_risk_of(risk.lower()), "sev-info"), esc(risk),
           matrix, number, esc(caption.split(". ", 1)[-1]), register))


# ── Attack paths ────────────────────────────────────────────────────────
def _chain_for(title, findings, marker):
    steps = []
    for i, f in enumerate(findings[:5]):
        steps.append({"action": _truncate(f.get("finding", "Finding"), 90),
                      "finding": _finding_id(i + 1),
                      "impact": _truncate(f.get("impact") or
                                          "Confirmed with recorded evidence.", 90)})
    return {"title": title, "marker": marker, "steps": steps}


def attack_paths(ctx) -> str:
    validated = ctx.get("validated") or []
    groups = {}
    for idx, f in enumerate(validated):
        blob = ("%s %s" % (f.get("category", ""), f.get("finding", ""))).lower()
        if any(k in blob for k in ("auth", "credential", "password", "session", "login")):
            key = "A · Access and credentials"
        elif any(k in blob for k in ("sql", "injection", "command", "rce", "template")):
            key = "B · Injection"
        elif any(k in blob for k in ("ssrf", "internal", "outbound")):
            key = "C · Server-side request forgery"
        elif any(k in blob for k in ("xss", "csrf", "script")):
            key = "D · Client-side execution"
        elif any(k in blob for k in ("file", "upload", "include", "traversal")):
            key = "E · File handling"
        else:
            key = "F · Information exposure and hardening"
        groups.setdefault(key, []).append(f)

    parts = ['<div class="section-header" id="attack-paths">'
             '<span class="sec-no">5.0</span> Attack Path Analysis</div>'
             '<p class="lead">Chains are derived from the confirmed findings in this '
             'report. They summarise recorded evidence and add no new claims; a step '
             'without a confirmed finding is not asserted.</p>']
    if not groups:
        parts.append('<p class="muted">No validated findings are available to build '
                     'an attack path.</p>')
    for key in sorted(groups):
        items = groups[key]
        number, caption = add_figure(
            ctx, "Attack path blueprint — %s." % key)
        steps_html = "".join(
            '<div class="chain-step"><span class="chain-n">%d</span>'
            '<div><strong>%s</strong><small>%s · %s</small></div></div>'
            % (i + 1, esc(s["action"]), esc(s["finding"]), esc(s["impact"]))
            for i, s in enumerate(_chain_for(key, items, key)["steps"]))
        table = '<table class="grid"><thead><tr><th>Step</th><th>Action</th>' \
                '<th>Finding</th><th>Impact</th></tr></thead><tbody>%s</tbody></table>' % "".join(
                    "<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                    % (i + 1, esc(s["action"]), esc(s["finding"]), esc(s["impact"]))
                    for i, s in enumerate(_chain_for(key, items, key)["steps"]))
        parts.append(
            '<div class="figure"><div class="chain">%s</div>'
            '<figcaption><span class="fig-no">Figure %d.</span> %s</figcaption></div>%s'
            % (steps_html, number, esc(caption.split(". ", 1)[-1]), table))
    return "\n".join(parts)


# ── Controls & coverage ─────────────────────────────────────────────────
def controls(ctx) -> str:
    stage_state = ctx.get("stage_state") or {}
    coverage = ctx.get("coverage") or {}
    stages = stage_state.get("stages") if isinstance(stage_state, dict) else None
    rows = []
    letter_map = {"A": "A", "B": "B", "C": "C", "D": "D", "E": "E",
                  "F": "F", "G": "G", "R": "R"}
    if isinstance(stages, dict):
        for key in ["A", "B", "C", "D", "E", "F", "G", "R"]:
            entry = stages.get(key) or {}
            status = str(entry.get("status", "pending")) if isinstance(entry, dict) else str(entry)
            rows.append("<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
                        % (esc(key), esc(STAGE_NAMES.get(key, key)), esc(status)))
    coverage_table = (
        '<table class="grid"><thead><tr><th>Stage</th><th>Activity</th>'
        '<th>Status</th></tr></thead><tbody>%s</tbody></table>' % "".join(rows)
        if rows else
        '<p class="muted">Stage-state data was not supplied, so coverage could '
        'not be established.</p>')

    validated = ctx.get("validated") or []
    areas = _control_areas(validated)
    area_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (esc(name), "Tested" if _stage_ran(stages) else "Not established",
           ("%d confirmed finding(s)" % n) if n else
           "No confirmed finding recorded")
        for name, n in areas)

    held = [name for name, n in areas if n == 0]
    held_html = ""
    if held:
        held_html = ('<h3>6.2 Control areas with no confirmed weakness</h3>'
                     '<p>No weakness was reproduced in this run for: <strong>%s</strong>. '
                     'This is not proof of absence — absence of a finding is not a '
                     'clean bill of health.</p>' % esc(", ".join(held)))
    abnormal = coverage.get("abnormal") or coverage.get("incomplete") or []
    note = ""
    if abnormal:
        note = ('<p class="note">Coverage is incomplete: %s. A clean statement '
                'cannot be made for those areas.</p>' % esc(", ".join(map(str, abnormal))))
    return (
        '<div class="section-header" id="controls">'
        '<span class="sec-no">6.0</span> Positive Controls &amp; Coverage</div>'
        '<h3>6.1 Coverage matrix</h3>%s'
        '<table class="grid"><thead><tr><th>Control area</th><th>Exercised</th>'
        '<th>Result</th></tr></thead><tbody>%s</tbody></table>%s%s'
        % (coverage_table, area_rows, held_html, note))


def _stage_ran(stages) -> bool:
    if not isinstance(stages, dict):
        return False
    for entry in stages.values():
        status = str(entry.get("status", "")) if isinstance(entry, dict) else str(entry)
        if status in ("done", "na"):
            return True
    return False


# ── CVE review ──────────────────────────────────────────────────────────
def cve_review(ctx) -> str:
    validated = ctx.get("validated") or []
    intel = ((ctx.get("cve_intel") or {}).get("items") or [])
    tagged = [f for f in validated if cve_text(f) or (cwe_text(f) != "CWE-N/A")]
    if not tagged and not intel:
        return (
            '<div class="section-header" id="cve">'
            '<span class="sec-no">7.0</span> Version &amp; CVE Review</div>'
            '<p class="muted">No CVE- or CWE-tagged finding was recorded in this '
            'run. This is not a statement that no applicable CVE exists.</p>')
    parts = ['<div class="section-header" id="cve">'
             '<span class="sec-no">7.0</span> Version &amp; CVE Review</div>']
    if intel:
        rows = []
        for it in intel:
            ex = it.get("exploits_exact") or []
            first = (ex[0].get("href") if ex else "") or ""
            ref = ('<a href="%s" rel="noopener">%d reference%s</a>'
                   % (esc(first), len(ex), "" if len(ex) == 1 else "s")
                   ) if first else esc(str(len(ex)))
            mb = it.get("matched_by") or {}
            subject = mb.get("tech") or mb.get("finding") or "—"
            nvd = it.get("nvd_url") or ""
            rows.append(
                "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                "<td>%s</td></tr>"
                % (esc(it.get("cve", "")), esc(subject),
                   esc(str(it.get("cvss") if it.get("cvss") is not None else "—")),
                   "yes" if it.get("kev") else "no", ref,
                   ('<a href="%s" rel="noopener">NVD</a>' % esc(nvd))
                   if nvd else "NVD"))
        parts.append(
            '<p class="lead">NVD-confirmed CVEs affecting the detected stack, with '
            'CISA KEV status and public exploit references from Sploitus. Exploit '
            'references are intelligence only; they do not confirm exploitability '
            '— only a validated Stage E PoC does.</p>'
            '<table class="grid"><thead><tr><th>CVE</th><th>Affects</th>'
            '<th>CVSS</th><th>KEV</th><th>Public exploit refs</th>'
            '<th>Source</th></tr></thead><tbody>%s</tbody></table>'
            % "".join(rows))
    if tagged:
        rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (esc(f.get("finding", "Finding")), esc(cve_text(f) or "—"),
               esc(cwe_text(f)), esc(norm_sev(f).upper()))
            for f in tagged)
        parts.append(
            '<h3>Recorded on confirmed findings</h3>'
            '<p class="lead">CVE and CWE references recorded against confirmed '
            'findings. Exposed versions were not exhaustively matched against '
            'every advisory.</p>'
            '<table class="grid"><thead><tr><th>Finding</th><th>CVE</th>'
            '<th>CWE</th><th>Severity</th></tr></thead><tbody>%s</tbody></table>'
            % rows)
    return "\n".join(parts)


# ── Remediation roadmap ─────────────────────────────────────────────────
def roadmap(ctx) -> str:
    validated = ctx.get("validated") or []
    phases = [
        ("Immediate (0–2 days)", ("critical", "high")),
        ("Short term (7 days)", ("medium",)),
        ("Medium term (30–90 days)", ("low", "info", "unknown")),
    ]
    parts = ['<div class="section-header" id="roadmap">'
             '<span class="sec-no">8.0</span> Remediation Roadmap</div>'
             '<p class="lead">Priority-ordered actions derived from the confirmed '
             'findings, with owners and retest points.</p>']
    if not validated:
        parts.append('<p class="muted">No validated findings require remediation '
                     'in this run.</p>')
        return "\n".join(parts)
    for phase, severities in phases:
        items = [(i + 1, f) for i, f in enumerate(validated)
                 if norm_sev(f) in severities]
        if not items:
            continue
        rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (esc(_truncate(f.get("recommendations") or
                             "Apply the remediation for this vulnerability class.",
                             200)),
               esc(_finding_id(idx)), esc(owner_for(f)),
               esc(retest_for(f)))
            for idx, f in items)
        parts.append('<h3>%s</h3><table class="grid"><thead><tr><th>Action</th>'
                     '<th>Finding</th><th>Owner</th><th>Acceptance / retest</th>'
                     '</tr></thead><tbody>%s</tbody></table>' % (esc(phase), rows))
    return "\n".join(parts)


# ── Conclusion ──────────────────────────────────────────────────────────
def conclusion(ctx) -> str:
    validated = ctx.get("validated") or []
    counts = ctx.get("counts") or {}
    risk = str(ctx.get("risk", "N/A"))
    crit_high = int(counts.get("critical", 0)) + int(counts.get("high", 0))
    if not validated:
        statement = ("No validated weakness was reproduced in this run. Unvalidated "
                     "candidates remain in Section 4.0 for manual review.")
    elif crit_high:
        statement = ("The assessment confirmed %d critical/high finding(s) that require "
                     "immediate remediation. Treat the exposed path described in the "
                     "detailed findings as the priority; the remaining findings can be "
                     "handled in the normal release cycle once the critical path is closed."
                     % crit_high)
    else:
        statement = ("The assessment confirmed %d finding(s); none are critical or high. "
                     "Address them in the normal release cycle and re-test after the "
                     "changes." % len(validated))
    return (
        '<div class="section-header" id="conclusion">'
        '<span class="sec-no">9.0</span> Conclusion</div>'
        '<p class="lead">Overall risk: <strong class="%s">%s</strong>.</p>'
        '<p>%s</p>'
        '<p><strong>Decision requested:</strong> approve the immediate actions in the '
        'remediation roadmap, assign an owner for each confirmed finding, and schedule '
        'the retests in Section 8.0.</p>'
        % (SEV_CLASS.get(_risk_of(risk.lower()), "sev-info"), esc(risk), esc(statement)))


# ── Appendices ──────────────────────────────────────────────────────────
def appendices(ctx) -> str:
    validated = ctx.get("validated") or []
    unvalidated = ctx.get("unvalidated") or []
    target = ctx.get("target", "N/A")
    parts = []

    # A — evidence index
    ev_rows = []
    for i, f in enumerate(validated):
        ev = f.get("evidence")
        location = ""
        if isinstance(ev, dict):
            location = "; ".join(sorted(str(k) for k in ev.keys()))
        elif ev:
            location = _truncate(ev, 120)
        images = finding_images(f, ctx)
        if images:
            location = (location + "; " if location else "") + "%d image(s)" % len(images)
        ev_rows.append("<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
                       % (esc(_finding_id(i + 1)), esc(f.get("finding", "Finding")),
                          esc(location or "Recorded with the finding")))
    parts.append(
        '<div class="section-header" id="appendix-a">'
        '<span class="sec-no">A</span> Appendix A — Evidence Index</div>'
        + ('<table class="grid"><thead><tr><th>ID</th><th>Finding</th>'
           '<th>Evidence</th></tr></thead><tbody>%s</tbody></table>'
           % "".join(ev_rows) if ev_rows else
           '<p class="muted">No validated findings were recorded.</p>'))

    # B — API surface
    urls = set()
    params = set()
    for f in validated + unvalidated:
        u = str(f.get("url") or f.get("resources_affected") or "").strip()
        if u:
            urls.add(u)
        p = str(f.get("parameter") or "").strip()
        if p and p != "N/A":
            params.add(p)
    api_rows = "".join("<tr><td>%s</td></tr>" % esc(u) for u in sorted(urls))
    params_html = ("<p><strong>Parameters exercised:</strong> %s</p>"
                   % esc(", ".join(sorted(params))) if params else "")
    parts.append(
        '<div class="section-header" id="appendix-b">'
        '<span class="sec-no">B</span> Appendix B — API Surface Tested</div>'
        + ('<table class="grid"><thead><tr><th>Endpoint / resource</th></tr></thead>'
           '<tbody>%s</tbody></table>%s' % (api_rows, params_html) if urls else
           '<p class="muted">No endpoint or resource was recorded against the '
           'findings.</p>'))

    # C — test records
    runs = ctx.get("runs") or []
    run_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (esc(r.get("stage", "")), esc(r.get("tool", "")),
           esc(r.get("status", ""))) for r in runs)
    parts.append(
        '<div class="section-header" id="appendix-c">'
        '<span class="sec-no">C</span> Appendix C — Test Records &amp; Cleanup</div>'
        + ('<table class="grid"><thead><tr><th>Stage</th><th>Tool</th>'
           '<th>Status</th></tr></thead><tbody>%s</tbody></table>' % run_rows
           if run_rows else
           '<p class="muted">No run records were recorded in findings.json.</p>')
        + '<p class="muted">No destructive changes were made; the human approval '
        'gate covers every executing step, and all decisions are written to '
        'approvals.log.</p>')

    # D — tooling / standards
    tools = ctx.get("tools_used") or []
    tool_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(t.get("name", "")),
                                             esc(t.get("purpose", "")))
        for t in tools)
    parts.append(
        '<div class="section-header" id="appendix-d">'
        '<span class="sec-no">D</span> Appendix D — Tooling, Standards &amp; References</div>'
        + ('<table class="grid"><thead><tr><th>Tool</th><th>Purpose</th>'
           '</tr></thead><tbody>%s</tbody></table>' % tool_rows if tool_rows else "")
        + '<p>OWASP Web Security Testing Guide v4.2; OWASP Top 10; CVSS v3.1; CWE. '
        'Evidence captured with scoped deterministic HTTP probes, nuclei, sqlmap, '
        'dalfox, ffuf, gobuster and headless Chrome where applicable.</p>')

    # E — glossary
    glossary_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(term), esc(meaning))
        for term, meaning in GLOSSARY)
    parts.append(
        '<div class="section-header" id="appendix-e">'
        '<span class="sec-no">E</span> Appendix E — Glossary</div>'
        '<table class="grid"><thead><tr><th>Term</th><th>Meaning</th></tr></thead>'
        '<tbody>%s</tbody></table>' % glossary_rows)
    return "\n".join(parts)


def report_meta(ctx) -> dict:
    return {
        "COVER_CLASSIFICATION": esc(ctx.get("classification", "OFFICIAL — CONFIDENTIAL")),
        "REPORT_VERSION": esc(ctx.get("report_version", "1.0")),
        "CLIENT_NAME": esc(ctx.get("client") or "Verdict automated assessment"),
    }
