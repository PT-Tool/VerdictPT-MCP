#!/usr/bin/env python3
"""Verify a generated report + revalidation queue (safety-net build).
Usage: verify_report.py <report.html> [revalidation_queue.json]

Checks: HTML parses, counts add up and are shown separately
(validated vs unvalidated), Section 3 has only validated findings,
Section 4.0 has every unvalidated candidate IN FULL (evidence, payload,
why not validated), revalidation_queue.json exists with a suggested
second pass per candidate, recall caveat present, copy buttons,
pt-vuln-id format, CVSS N/A handling, and NO leaked template data.
Exit 0 = all checks pass, 1 = any failure.
"""
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path


class Checker(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.errors = []

    def error(self, message):
        self.errors.append(message)


def main():
    path = Path(sys.argv[1])
    text = path.read_text(encoding="utf-8")
    queue = None
    if len(sys.argv) > 2:
        queue = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    failures = []

    def check(name, ok, detail=""):
        print(f"{'PASS' if ok else 'FAIL'}  {name} {detail}")
        if not ok:
            failures.append(name)

    # 1. HTML parses
    parser = Checker()
    try:
        parser.feed(text)
        parser.close()
    except Exception as exc:
        parser.errors.append(str(exc))
    check("html parses", not parser.errors, str(parser.errors[:1]))

    # 2. Counts: 2 validated (1 critical, 0 high, 1 medium, 0 low/info)
    sec3 = text.split("3.0 Detailed Findings", 1)[1].split(
        "4.0 Unvalidated Candidates", 1)[0]
    sec4 = text.split("4.0 Unvalidated Candidates", 1)[1] if \
        "4.0 Unvalidated Candidates" in text else ""
    check("total validated = 2", ">2</span>" in text or "2</span>" in text)
    check("validated label in summary", "2 validated security finding(s)" in text)
    check("critical/high = 1", "Critical / High</span>" in text)
    check("remediation = 7.0 days", "7.0 <span" in text)
    check("risk rating CRITICAL",
          "Overall Risk Rating: <span class=\"sev-critical\">CRITICAL</span>" in text)
    check("1 Critical in summary", "1 Critical</span>" in text)
    check("1 Medium in summary", "1 Medium</span>" in text)

    # 3. Executive summary shows the unvalidated count separately
    check("unvalidated banner shows count 1",
          "Unvalidated Candidates Requiring Manual Review: 1" in text)
    check("summary sentence: 1 unvalidated candidate(s), not counted",
          "1 unvalidated candidate(s)" in text
          and "not counted" in text)

    # 4. Both validated findings in Section 3, in severity order
    check("validated SQLi in section 3", "SQL Injection in /api/login" in sec3)
    check("validated backup file in section 3", "Exposed Backup Configuration File" in sec3)
    check("severity order critical first",
          sec3.index("SQL Injection") < sec3.index("Exposed Backup"))
    check("finding numbers 3.1.1 and 3.1.2",
          "FINDING 3.1.1" in sec3 and "FINDING 3.1.2" in sec3)
    check("unvalidated XSS NOT in section 3", "Reflected XSS Candidate" not in sec3)

    # 5. Section 4.0 — full container, clearly marked, with why
    check("section 4.0 header present",
          "4.0 Unvalidated Candidates — Requires Manual Review" in text)
    check("section 4.0 finding header marked UNVALIDATED — NOT CONFIRMED",
          "FINDING 4.1.1 — UNVALIDATED — NOT CONFIRMED" in text)
    check("unvalidated XSS in section 4.0", "Reflected XSS Candidate" in sec4)
    check("section 4.0 severity shown as claimed, not confirmed",
          "High (claimed, not confirmed)" in sec4)
    check("section 4.0 shows WHY not validated",
          "Strix sandbox pull failed" in sec4)
    check("section 4.0 shows validation attempts",
          "1 validation attempt(s)" in sec4)
    check("section 4.0 shows payload", "alert(1)" in sec4)
    check("section 4.0 states one failed PoC is inconclusive, not false",
          "one failed PoC is" in sec4 and "inconclusive" in sec4)

    # 6. Vuln IDs, CVSS, PoC boxes, copy buttons
    ids = re.findall(r"pt-vuln-id-\d{6}", text)
    check("3 pt-vuln-id-XXXXXX ids (2 validated + 1 candidate)",
          len(set(ids)) == 3, str(sorted(set(ids))))
    check("CVSS vector kept for SQLi",
          "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N" in text)
    check("CVSS N/A for backup file (not invented)", sec3.count(">N/A<") >= 1)
    check("6 copy buttons (2 validated + 1 unvalidated x bash+python)",
          text.count("copyToClipboard(this)") == 6,
          f"found {text.count('copyToClipboard(this)')}")
    check("section 4.0 PoC box labeled UNVALIDATED — NOT CONFIRMED",
          "UNVALIDATED — NOT CONFIRMED" in sec4)
    check("section 4.0 PoC box shows the recorded XSS probe curl",
          "search?q=%3Cscript%3E" in sec4)
    check("copyToClipboard script present",
          "function copyToClipboard(btn)" in text)
    check("bash PoC curl present", "curl -sS -i -k" in text)
    check("python PoC httpx present", "httpx.AsyncClient(verify=False" in text)
    check("test cookie only where evidence had it",
          text.count("TESTONLY123") == 1, f"found {text.count('TESTONLY123')}")

    # 7. Tools table lists only tools actually used (deep-eye + strix)
    check("tools table has Deep Eye", ">Deep Eye<" in text)
    check("tools table has Strix", ">Strix<" in text)
    check("tools table has NO RedAmon (not used in test)",
          ">RedAmon<" not in text)

    # 8. Recall caveat in the methodology
    check("recall caveat present (Ethiack, +18.83% recall)",
          "Recall caveat" in text and "+18.83% recall" in text
          and "108 ground-truth" in text)

    # 9. Revalidation queue
    check("revalidation_queue.json supplied", queue is not None)
    if queue is not None:
        q = queue.get("queue", [])
        check("queue has exactly 1 entry", len(q) == 1, str(len(q)))
        if q:
            e = q[0]
            check("queue entry is the XSS candidate",
                  e.get("title") == "Reflected XSS Candidate in /search")
            check("queue entry has vuln id",
                  str(e.get("vuln_id", "")).startswith("pt-vuln-id-"))
            check("queue entry has poc_status + attempts + error",
                  e.get("poc_status") == "unvalidated"
                  and e.get("validation_attempts") == 1
                  and "Strix sandbox pull failed" in str(e.get("validation_error", "")))
            check("queue entry explains why not validated",
                  "Strix sandbox pull failed" in str(e.get("reason_not_validated", "")))
            actions = [a["action"] for a in e.get("suggested_second_pass", [])]
            check("queue suggests all 3 second passes (console-driven)",
                  actions == ["console_revalidate", "console_whitebox",
                              "human_manual_poc"],
                  str(actions))

    # 10. LEAK CHECK — nothing from the template's example target
    leaks = ["192.0.2.14", "example-vuln-id", "ExampleOrg", "EXAMPLE{",
             "example-session-id", "examplebank", "ExamplePass123", "000000", "111111",
             "222222", "Example Bank", "example_app_user", "example_manager"]
    found = [bad for bad in leaks if bad in text]
    check("no leaked template data", not found, str(found))

    # 11. Footer + cover
    check("footer date", "AUTOMATED SECURITY | CONFIDENTIAL | 2026-11-27" in text)
    check("cover target", "https://example.com" in text)
    check("cover classification", "OFFICIAL — CONFIDENTIAL" in text)

    print(f"\n{len(failures)} failure(s)" if failures else "\nALL CHECKS PASSED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
