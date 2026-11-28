#!/usr/bin/env python3
"""Build report_template.html from original_template.html.

Extracts the <style>...</style> CSS block and the <script>...</script>
copyToClipboard block VERBATIM from the uploaded template (byte-identical,
no retyping), and writes a fresh skeleton around them with $PLACEHOLDERS
(string.Template). The skeleton contains NO finding data, NO target data,
NO payloads, NO cookies, NO secrets from the original report — only the
generic section wording (headers, methodology phases, business-impact
paragraph, next steps). Run ON the VM in ~/tools/verdict/report/.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE / "original_template.html"
OUT = HERE / "report_template.html"

html = ORIGINAL.read_text(encoding="utf-8", errors="replace")

style_start = html.index("<style>")
style_end = html.index("</style>") + len("</style>")
style_block = html[style_start:style_end]

script_start = html.index("<script>")
script_end = html.index("</script>") + len("</script>")
script_block = html[script_start:script_end]

assert "$" not in style_block, "unexpected $ in CSS"
assert "$" not in script_block, "unexpected $ in script"
assert "192.0.2.14" not in style_block and "192.0.2.14" not in script_block

skeleton = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment Report - $PAGE_TITLE</title>
    __STYLE_BLOCK__
</head>
<body>

<div class="cover-page">
    <h4>Security Assessment Report</h4>
    <h1>Automated Security<br>Assessment</h1>
    <div class="cover-divider"></div>

    <table class="cover-meta">
        <tr>
            <td>Target Entity</td>
            <td>$COVER_TARGET</td>
        </tr>
        <tr>
            <td>Primary Host</td>
            <td>$COVER_TARGET</td>
        </tr>
        <tr>
            <td>Report Date</td>
            <td>$REPORT_DATE_LONG</td>
        </tr>
        <tr>
            <td>Prepared By</td>
            <td>Automated Security Platform</td>
        </tr>
        <tr>
            <td>Classification</td>
            <td>OFFICIAL — CONFIDENTIAL</td>
        </tr>
        <tr>
            <td>Report Version</td>
            <td>v2.0</td>
        </tr>
    </table>
</div>

<div class="container">

    <!-- 1.0 EXECUTIVE SUMMARY -->
    <div class="section-header">1.0 Executive Summary</div>

    <div class="exec-stats-grid">
        <div class="exec-stat-box">
            <span class="exec-stat-label">Total Findings</span>
            <span class="exec-stat-value">$TOTAL</span>
        </div>
        <div class="exec-stat-box">
            <span class="exec-stat-label">Critical / High</span>
            <span class="exec-stat-value" style="color: var(--critical)">$CRIT_HIGH</span>
        </div>
        <div class="exec-stat-box">
            <span class="exec-stat-label">Medium</span>
            <span class="exec-stat-value" style="color: var(--medium)">$MEDIUM</span>
        </div>
        <div class="exec-stat-box">
            <span class="exec-stat-label">Low / Info</span>
            <span class="exec-stat-value" style="color: var(--low)">$LOW_INFO</span>
        </div>
        <div class="exec-stat-box">
            <span class="exec-stat-label">Est. Remediation</span>
            <span class="exec-stat-value">$REMEDIATION_DAYS <span style="font-size: 1rem;">days</span></span>
        </div>
    </div>

    <div class="risk-rating-banner">
        Overall Risk Rating: <span class="$RISK_CLASS">$RISK_RATING</span>
    </div>

    <div class="risk-rating-banner">
        Unvalidated Candidates Requiring Manual Review: $UNVALIDATED_COUNT — see Section 4.0.
        These are NOT confirmed findings and are NOT included in the totals above.
    </div>

    <p>
        An independent <strong>Automated Security Assessment</strong> was conducted against <strong>$TARGET</strong>
        using an automated multi-agent security platform. The assessment employed passive reconnaissance,
        active service enumeration, technology fingerprinting, Nuclei template scanning, differential
        parameter probing, and deterministic false-positive elimination.
    </p>

    <p>
        The assessment identified <strong>$TOTAL validated security finding(s)</strong>:
        <span class="sev-critical">$CRITICAL_COUNT Critical</span>,
        <span class="sev-high">$HIGH_COUNT High</span>,
        <span class="sev-medium">$MEDIUM_COUNT Medium</span>,
        <span class="sev-low">$LOW_COUNT Low</span>,
        <span class="sev-info">$INFO_COUNT Informational</span>.
        Of these, <strong>$IMMEDIATE_COUNT require immediate remediation</strong> as they present direct risk to the
        confidentiality, integrity, or availability of the system.
        In addition, <strong>$UNVALIDATED_COUNT unvalidated candidate(s)</strong> require manual review
        (Section 4.0) — these are not confirmed findings and are <strong>not counted</strong> in the
        totals above.
    </p>

    <p>
        <strong>Business Impact:</strong> Without remediation, the identified issues expose the target to: complete
        system compromise and unauthorised data access; privilege escalation and service disruption;
        sensitive information disclosure; security posture weaknesses exploitable via chaining. These
        risks may result in regulatory non-compliance, reputational damage, financial penalties, and customer data exposure.
    </p>

    <h4>Recommended Next Steps</h4>
    <ol>
        <li>Immediately address all Critical and High severity findings (Section 3).</li>
        <li>Assign remediation tickets using the prioritised guidance provided in the findings details.</li>
        <li>Schedule a re-assessment after remediation to verify resolution.</li>
    </ol>


    <!-- 2.0 SCOPE & METHODOLOGY -->
    <div class="section-header">2.0 Scope & Methodology</div>

    <h3>2.1 Engagement Scope</h3>
    <table class="std-table">
        <tr><th>Target URL / Host</th><td>$TARGET</td></tr>
        <tr><th>Assessment Type</th><td>AUTOMATED SECURITY ASSESSMENT</td></tr>
        <tr><th>Assessment Date</th><td>$ASSESSMENT_DATE</td></tr>
        <tr><th>Scan Mode</th><td>Autonomous</td></tr>
        <tr><th>Scope Restrictions</th><td>Restricted to specified host</td></tr>
        <tr><th>Grey Box Accounts</th><td>No</td></tr>
    </table>

    <h3>2.2 Assessment Methodology</h3>
    <table class="std-table">
        <tr><th>Phase 1 — Reconnaissance</th><td>Passive and active information gathering: DNS enumeration, subdomain discovery, WAF identification, technology fingerprinting.</td></tr>
        <tr><th>Phase 2 — Enumeration</th><td>Active attack surface mapping: HTML form extraction, JavaScript endpoint mining, directory probing, parameter identification.</td></tr>
        <tr><th>Phase 3 — Vulnerability Detection</th><td>Automated scanning with tech-aware template selection. Differential parameter probing: SQLi, XSS, SSRF.</td></tr>
        <tr><th>Phase 4 — Validation</th><td>Multi-step false-positive elimination: evidence strength scoring, manual probe simulation via precise commands.</td></tr>
        <tr><th>Phase 5 — Reporting</th><td>Vulnerability data structuring, formatting, and remediation generation.</td></tr>
    </table>

    <p>
        <strong>Recall caveat:</strong> validation is proof-based, not proof-of-absence. Strix has higher
        precision but lower recall than Claude Code in independent Ethiack testing (108 ground-truth
        vulns, Claude Code +18.83% recall), so a Strix miss does not prove a finding is false — a
        candidate Strix could not prove may still be real. That is exactly why unvalidated candidates
        are kept in full in Section 4.0, with a re-validation queue (revalidation_queue.json), instead
        of being dropped. A finding is never marked false-positive on one failed validation attempt:
        one failed PoC is inconclusive, not false; only a human, after manual review, can mark a
        finding false-positive, and that decision is logged in approvals.log.
    </p>

    <h3>2.3 Tools Used</h3>
    <table class="std-table">
        <thead>
            <tr>
                <th>Tool</th>
                <th>Purpose</th>
                <th>Configuration</th>
            </tr>
        </thead>
        <tbody>
$TOOLS_ROWS
        </tbody>
    </table>


    <!-- 3.0 DETAILED FINDINGS -->
    <div class="section-header">3.0 Detailed Findings</div>
    <p>
        In this section, we provide detailed information for the Website Penetration test that was completed.
        Included are the details regarding each finding including Impact, Recommendations, and exact command-line Proof-of-Concept (PoCs) for reliable reproduction.
    </p>

$FINDINGS_HTML
$UNVALIDATED_SECTION

    <div class="footer">
        AUTOMATED SECURITY | CONFIDENTIAL | $REPORT_DATE_ISO
    </div>
</div>

__SCRIPT_BLOCK__
</body>
</html>
"""

out = skeleton.replace("__STYLE_BLOCK__", style_block).replace("__SCRIPT_BLOCK__", script_block)
OUT.write_text(out, encoding="utf-8")
print(f"wrote {OUT} ({len(out)} bytes)")
print(f"CSS block: {len(style_block)} bytes (verbatim from original)")
print(f"script block: {len(script_block)} bytes (verbatim from original)")
# Leak check: the template must contain no data from the original report.
for bad in ["192.0.2.14", "example-vuln-id", "ExampleOrg", "EXAMPLE{", "example-session-id",
            "examplebank", "ExamplePass123", "192.0.2.14:3000"]:
    assert bad not in out, f"LEAK in template: {bad}"
print("leak check passed: no original-report data in report_template.html")
