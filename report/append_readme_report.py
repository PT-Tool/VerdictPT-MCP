#!/usr/bin/env python3
"""Append the report-stage section to the pipeline README. Idempotent."""
from pathlib import Path

p = Path(__file__).resolve().parent.parent / "README.md"
t = p.read_text()
if "## Report stage" in t:
    print("README: report stage section already present")
    raise SystemExit(0)

section = """
## Report stage — generate_report (Stage R)

After a run, generate the HTML security assessment report in the exact
format of `report/original_template.html` (cover page, 1.0 Executive
Summary, 2.0 Scope & Methodology, 3.0 Detailed Findings, footer +
copyToClipboard). CSS and the copy script are byte-identical to the
template; only data changes.

```bash
# CLI (reads findings.json, writes reports/report_<target>_<YYYYMMDD>.html)
python3 ~/tools/verdict/report/generate_report.py
# Or via the unified MCP (needs human approval, like every executing tool):
#   generate_report(target="https://example.com", approved=true)
```

Rules (enforced by generate_report.py, see its docstring):
- ONLY findings with `poc_status=validated` appear in Section 3.
  Unvalidated candidates go to Appendix A, marked UNVALIDATED.
- Counts are computed and must add up: total = critical+high+medium+low+info.
- Risk rating = highest validated severity. Remediation estimate:
  Critical 5d + High 3d + Medium 2d + Low 0.5d + Info 0d.
- Vulnerability ID: `pt-vuln-id-<6 digits>` (deterministic hash).
  CVSS: from the finding's `cvss` field if present, else "N/A" — never invented.
- PoC bash/python scripts and raw evidence use ONLY the headers/cookies/
  request data recorded in the finding's evidence. Nothing is invented.
- 1-Click PoC box appears only when the evidence has a recorded request.

Fields findings.json must contain for a finding to appear in the report:
required — `stage`, `tool`, `target`, `finding` (title), `severity`,
`poc_status` (must be `validated`); optional — `cve`, `cwe`, `cvss` /
`cvss_vector`, `port`, `parameter`, `payload`, `category`,
`resources_affected`, `impact`, `recommendations`, `evidence`.
`evidence` may be a string (recorded note) or a dict:
`{"steps": [{"description", "command"}], "request": {"method", "url",
"headers", "cookies", "body"}, "response": {"status_line", "headers",
"body"}}`. The PoC box needs `evidence.request`; without it the finding
renders like the template's no-PoC findings (evidence steps + raw evidence only).
"""
p.write_text(t.rstrip() + "\n" + section)
print("README: report stage section added")
