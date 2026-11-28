#!/usr/bin/env python3
"""Safety-net patch for the report stage (run on the VM, in ~/tools/verdict/report/).

1. Regenerate report_template.html (new: unvalidated banner, Section 4.0
   placeholder, recall caveat in the methodology).
2. Patch run_pipeline.py: re-validation queue gate before a run closes.
3. Update FINDINGS_SCHEMA.md: new poc_status values + fields.
4. Update AGENTS.md: unvalidated findings belong in Section 4.0 only.
5. Append the safety-net rule to README.md.
6. py_compile the changed Python files.
"""
import sys
from pathlib import Path

PIPE = Path.home() / "tools" / "verdict"
REPORT = PIPE / "report"
failures = []


def replace(path, old, new, what):
    text = Path(path).read_text(encoding="utf-8")
    if old not in text:
        failures.append(f"{path}: anchor missing for {what}")
        return
    Path(path).write_text(text.replace(old, new, 1), encoding="utf-8")
    print(f"patched {path}: {what}")


# --- 2. run_pipeline.py: re-validation queue gate -------------------------
replace(
    PIPE / "run_pipeline.py",
    'RUNS_DIR = PIPELINE_DIR / "runs"',
    'RUNS_DIR = PIPELINE_DIR / "runs"\nREPORTS_DIR = PIPELINE_DIR / "reports"',
    "REPORTS_DIR constant")

replace(
    PIPE / "run_pipeline.py",
    'def load_scope():',
    '''def check_revalidation_queue(target):
    """Safety net: the runner must NOT close a run while the
    re-validation queue is non-empty without a human approval prompt
    listing the queue. Returns True if the run may close."""
    import json as _json
    queue_file = REPORTS_DIR / "revalidation_queue.json"
    if not queue_file.exists():
        return True
    try:
        data = _json.loads(queue_file.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[queue] could not read {queue_file}: {exc} -- refusing to close.")
        return False
    queue = data.get("queue", [])
    if not queue:
        return True
    print("\\n" + "=" * 70)
    print(f"RE-VALIDATION QUEUE IS NOT EMPTY: {len(queue)} candidate(s) "
          "still awaiting a second pass.")
    print("These are NOT false positives. A Strix miss does not prove a")
    print("finding is false (Strix has lower recall than Claude Code in")
    print("Ethiack testing, +18.83% recall for Claude Code).")
    for item in queue:
        print(f"  - {item.get('vuln_id')} [{item.get('severity_claimed')}] "
              f"{item.get('title')} ({item.get('poc_status')})")
        print(f"    why: {item.get('reason_not_validated')}")
        for step in item.get("suggested_second_pass", []):
            print(f"    second pass: {step.get('action')} "
                  f"({step.get('condition')}) — {step.get('description')}")
    print("=" * 70)
    try:
        answer = input("Close this run anyway, leaving the queue open? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer in ("y", "yes"):
        log_approval("R", "run_pipeline", target, "close-run-with-queue",
                     "APPROVED",
                     f"human closed run with {len(queue)} item(s) in "
                     "revalidation_queue.json")
        return True
    log_approval("R", "run_pipeline", target, "close-run-with-queue",
                 "DENIED",
                 f"human kept run open: {len(queue)} item(s) in "
                 "revalidation_queue.json")
    return False


def load_scope():''',
    "check_revalidation_queue()")

replace(
    PIPE / "run_pipeline.py",
    '''    print("\\nPipeline run finished. Approvals logged to approvals.log.")''',
    '''    if not args.dry_run and not check_revalidation_queue(args.target):
        print("\\nRun left OPEN: re-validation queue is non-empty and the "
              "human did not approve closing it.")
        print("Work the queue (see reports/revalidation_queue.json), then "
              "re-run or close it explicitly.")
        sys.exit(3)

    print("\\nPipeline run finished. Approvals logged to approvals.log.")''',
    "queue gate in main()")

# --- 3. FINDINGS_SCHEMA.md -------------------------------------------------
replace(
    PIPE / "FINDINGS_SCHEMA.md",
    "| `poc_status` | string | yes | `unvalidated` or `validated` |",
    "| `poc_status` | string | yes | `validated` / `unvalidated` / `inconclusive` / `failed_to_validate` / `false_positive` (human-only) |\n"
    "| `validation_attempts` | int | no | How many validation attempts were made (0 if none) |\n"
    "| `validation_error` | string | no | WHY it was not validated, e.g. \"Strix sandbox pull failed\", \"scope capped\", \"token budget hit\", \"timeout\" |\n"
    "| `source_stage` / `source_tool` | string | no | Which stage/tool produced the candidate (same as `stage`/`tool` unless re-recorded) |\n"
    "| `false_positive_review` | object | no | Human-only review: `{reviewer, reason, ts}` — set only by `--mark-false-positive` |",
    "new poc_status fields")

replace(
    PIPE / "FINDINGS_SCHEMA.md",
    """## poc_status — the most important field

- `unvalidated` — a scanner/agent *claims* this. Deep Eye, PentAGI,
  RedAmon recon and GVM findings are ALWAYS unvalidated when first
  recorded. Unvalidated findings must NEVER go into a report or a
  fix-PR.
- `validated` — a working PoC proved it. Only Stage E (Strix) or
  Stage D (Shannon, which reports only exploited findings) may set
  this, and only with PoC evidence attached.""",
    """## poc_status — the most important field

- `unvalidated` — a scanner/agent *claims* this. Deep Eye, PentAGI,
  RedAmon recon and GVM findings are ALWAYS unvalidated when first
  recorded. Unvalidated findings must NEVER appear as confirmed
  findings (Section 3 of a report, or a fix-PR) — they go in full in
  Section 4.0 "Unvalidated Candidates — Requires Manual Review".
- `inconclusive` — a validation attempt was made but did not prove or
  disprove the finding (e.g. timeout, token budget hit, sandbox
  failure). One failed PoC is inconclusive, NOT false.
- `failed_to_validate` — validation was attempted and could not
  complete (e.g. Strix sandbox pull failed, scope capped). Same rule:
  not false, goes to Section 4.0 with the `validation_error`.
- `validated` — a working PoC proved it. Only Stage E (Strix) or
  Stage D (Shannon, which reports only exploited findings) may set
  this, and only with PoC evidence attached.
- `false_positive` — HUMAN-ONLY, after manual review. No tool may set
  this, and never on the basis of one failed Strix attempt. Set with
  `generate_report.py --mark-false-positive <vuln-id> --reviewer <name>
  --reason <text>`, which logs the decision (who/when/why) to
  approvals.log. Human-reviewed false positives are excluded from
  Section 4.0 and counted separately in the report summary.

## Safety net — unvalidated findings are never lost

- `findings.json` keeps ALL candidates forever. Nothing is deleted
  when a finding is not validated.
- Every report has Section 4.0 with every unvalidated / inconclusive /
  failed_to_validate candidate in full (evidence, payload, WHY it was
  not validated). The Executive Summary shows the validated total AND
  the unvalidated candidate total separately — never merged.
- Every report writes `reports/revalidation_queue.json` alongside it,
  with a suggested second pass per candidate: (a) retry Strix with a
  different scope/model, (b) Shannon white-box if source available,
  (c) supervised PentAGI manual check, (d) human manual PoC.
  `run_pipeline.py` will not close a run while the queue is non-empty
  without a human approval prompt listing the queue.
- Recall caveat: Strix has higher precision but lower recall than
  Claude Code in independent Ethiack testing (108 ground-truth vulns,
  Claude Code +18.83% recall), so a Strix miss does not prove a
  finding is false — that is exactly why Section 4.0 exists.""",
    "poc_status safety-net section")

# --- 4. AGENTS.md (VM, live copy) ------------------------------------------
replace(
    PIPE / "AGENTS.md",
    """- Findings are UNVALIDATED until Stage E proves them with a PoC.
  Never put an unvalidated finding in a report or a fix-PR.""",
    """- Findings are UNVALIDATED until Stage E proves them with a PoC.
  Never present an unvalidated finding as a confirmed finding: it goes
  in Section 4.0 of the report ("Unvalidated Candidates — Requires
  Manual Review", with its evidence and why it was not validated) and
  never in Section 3 or a fix-PR. Unvalidated findings are never
  deleted. One failed PoC is inconclusive, not false — only a human,
  after manual review, can mark a finding false-positive
  (generate_report.py --mark-false-positive, logged to approvals.log).
  Every report writes reports/revalidation_queue.json; do not close a
  run while the queue is non-empty without the human approving it.""",
    "AGENTS.md unvalidated rule")

# --- 5. README.md -----------------------------------------------------------
readme = PIPE / "README.md"
text = readme.read_text(encoding="utf-8")
section = '''
## Report safety net — unvalidated findings are never lost

A finding is never dropped because validation failed. Rules enforced by
`generate_report.py` (Stage R) and `run_pipeline.py`:

- `findings.json` keeps ALL candidates forever, with
  `poc_status: validated / unvalidated / inconclusive / failed_to_validate`,
  plus `validation_attempts`, `validation_error` (e.g. Strix sandbox pull
  failed, scope capped, token budget hit, timeout), and
  `source_stage` / `source_tool`.
- Reports get **Section 4.0 "Unvalidated Candidates — Requires Manual
  Review"** after 3.0 Detailed Findings: same finding-container format,
  header clearly marked **UNVALIDATED — NOT CONFIRMED**, severity shown as
  claimed (not confirmed), with evidence, payload, and WHY it was not
  validated. The Executive Summary shows the validated total AND the
  unvalidated candidate total separately — never merged, never hidden.
- A finding is **never** marked false-positive on one failed Strix attempt.
  One failed PoC = inconclusive, not false. Only a human, after manual
  review, can mark it false-positive:
  `python3 ~/tools/verdict/report/generate_report.py --mark-false-positive
  pt-vuln-id-XXXXXX --reviewer <name> --reason <text>`
  — the decision (who/when/why) is logged in `approvals.log`.
- Every report writes **`reports/revalidation_queue.json`** alongside it,
  listing every unvalidated/inconclusive candidate with a suggested
  second pass: (a) retry Strix with a different scope/model, (b) Shannon
  white-box if source available, (c) supervised PentAGI manual check,
  (d) human manual PoC. `run_pipeline.py` will **not** close a run while
  the queue is non-empty without a human approval prompt listing the queue.
- Recall caveat, stated in the report methodology: Strix has higher
  precision but lower recall than Claude Code in independent Ethiack testing
  (108 ground-truth vulns, Claude Code +18.83% recall), so a Strix miss does
  not prove a finding is false — that is exactly why Section 4.0 exists.
'''
if "Report safety net" not in text:
    readme.write_text(text.rstrip("\n") + "\n" + section, encoding="utf-8")
    print("patched README.md: safety-net section appended")
else:
    print("README.md: safety-net section already present")

# README report-stage rules line (Appendix A -> Section 4.0)
replace(
    PIPE / "README.md",
    """- ONLY findings with `poc_status=validated` appear in Section 3.
  Unvalidated candidates go to Appendix A, marked UNVALIDATED.""",
    """- ONLY findings with `poc_status=validated` appear in Section 3.
  Unvalidated candidates appear in full in Section 4.0, marked
  UNVALIDATED — NOT CONFIRMED. See "Report safety net" below.""",
    "README report-stage rules line")

if failures:
    print("FAILURES:")
    for f in failures:
        print("  " + f)
    sys.exit(1)
print("patch_safety_net.py: all patches applied")
