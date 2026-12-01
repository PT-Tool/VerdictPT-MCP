# findings.json — shared findings schema

All stages append to `~/tools/verdict/findings.json`. It has three
top-level keys: `version`, `target`, `scope`, `findings`, `runs`.

## Finding object

| Field | Type | Required | Meaning |
|---|---|---|---|
| `stage` | string | yes | Pipeline stage letter: A, B, C, D, E, F, G, HEX, V (V = console-driven validation import) |
| `tool` | string | yes | Tool that produced it: redamon, deep-eye, pentagi, shannon, strix, hexstrike, console |
| `target` | string | yes | Target URL / host the finding is about |
| `finding` | string | yes | Short title, e.g. "SQL injection in /api/login" |
| `severity` | string | yes | critical / high / medium / low / info / unknown |
| `cve` | string | no | CVE id, e.g. CVE-2024-1234 ("" if none) |
| `cwe` | string | no | CWE id, e.g. CWE-89 ("" if none) |
| `poc_status` | string | yes | `validated` / `unvalidated` / `inconclusive` / `failed_to_validate` / `false_positive` (human-only) |
| `validation_attempts` | int | no | How many validation attempts were made (0 if none) |
| `validation_error` | string | no | WHY it was not validated, e.g. "scope capped", "timeout", "no model configured (unavailable_no_model)" |
| `source_stage` / `source_tool` | string | no | Which stage/tool produced the candidate (same as `stage`/`tool` unless re-recorded) |
| `false_positive_review` | object | no | Human-only review: `{reviewer, reason, ts}` — set only by `--mark-false-positive` |
| `evidence` | string | yes | Where the proof lives: report path, PoC request, log line. May be a dict: `{"steps": [{"description", "command"}], "request": {"method", "url", "headers", "cookies", "body"}, "response": {"status_line", "headers", "body"}}` — a recorded request is what the report's PoC box scripts are built from. |
| `url` | string | no | The exact URL the finding is about (Deep Eye's per-finding URL; may differ from `target`, e.g. a discovered path) |
| `parameter` | string | no | The vulnerable parameter (e.g. `username`, `quantity`), "" if none |
| `payload` | string | no | The recorded payload (e.g. `${7*7}`, `-1`), "" if none — never guessed |
| `category` | string | no | Vulnerability class / Deep Eye `type` (e.g. `Server-Side Template Injection (SSTI)`) |
| `resources_affected` | string | no | The affected resource, usually the finding's URL |
| `impact` | string | no | Impact statement (Deep Eye `description` + business impact) |
| `recommendations` | string | no | Remediation guidance (Deep Eye `remediation`) |
| `surface` | string | no | Where the probe hit (e.g. `form_post`, `cookie`) |
| `fingerprint` | string | no | Deep Eye's per-finding fingerprint — a stable identity for dedupe |
| `poc` | object | no | Recorded proof: `{"commands": [<exact commands>], "output": <observed output>, "notes": <optional>}`. The report's PoC box scripts are built from this when no `evidence.request` exists. Never invented. |
| `validated_title` | string | no | The console's title for a validated finding, when it differs from the candidate's title (the candidate title is kept, so its vuln_id is stable) |

## poc_status — the most important field

- `unvalidated` — a scanner/agent *claims* this. Deep Eye, PentAGI,
  RedAmon recon and GVM findings are ALWAYS unvalidated when first
  recorded. Unvalidated findings must NEVER appear as confirmed
  findings (Section 3 of a report, or a fix-PR) — they go in full in
  Section 4.0 "Unvalidated Candidates — Requires Manual Review".
- `inconclusive` — a validation attempt was made but did not prove or
  disprove the finding (e.g. timeout, token budget hit, sandbox
  failure). One failed PoC is inconclusive, NOT false.
- `failed_to_validate` — validation was attempted and could not
  complete (e.g. scope capped, timeout, tool unavailable). Same rule:
  not false, goes to Section 4.0 with the `validation_error`.
- `validated` — a working PoC proved it. Only
  `import_validated_findings` (console-driven PoC, human-approved) may
  set this, and only with PoC evidence attached. (Strix / Shannon /
  PentAGI cannot validate here — no per-tool model by decision
  2026-11-27.)

## Dedupe on import — a validated finding flips its candidate, never duplicates it

`import_validated_findings` matches an import against an existing
unvalidated candidate with a conservative identity rule (see
`_find_match` in the MCP server): the candidate must be unvalidated
and on the same target (scheme + trailing slash stripped), AND exactly
one identity hit — strongest first: (1) exact `vuln_id`
(`pt-vuln-id-XXXXXX`, the generator's deterministic id from
target|title|parameter, passed as `vuln_id` / `candidate_id` — the
console reads it from the report or `revalidation_queue.json`);
(2) exact `fingerprint` (Deep Eye's per-finding fingerprint);
(3) same normalized URL + same normalized type/category, and — when
the import supplies a parameter — the same normalized parameter;
(4) exact normalized title match against the candidate's `finding`
title (the literal title "finding" never matches). An identity that is
supplied but resolves to nothing does NOT fall through to a weaker
rule. Several matches = ambiguous: no flip, the import is appended as
a new validated finding. No confident match = append as new. Never
guess: same-target + same-severity or an evidence-substring hit is NOT
a match. A flipped candidate keeps its title/url/parameter (so its
vuln_id is stable) and its history (`source_stage`/`source_tool`); the
structured `poc` and the console's title (`validated_title`) are
attached, never overwriting the record. Report totals then add up with
no double-counting: one row per vulnerability, validated in Section 3
or unvalidated in Section 4.0, never both.
- `false_positive` — HUMAN-ONLY, after manual review. No tool may set
  this, and never on the basis of one failed validation attempt. Set with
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
  with a suggested second pass per candidate: (a) console-driven
  re-validation with a different deterministic tool (nuclei template,
  sqlmap, dalfox, Chrome), (b) console white-box review if source
  available, (c) human manual PoC.
  Do not close a run while the queue is non-empty without a human
  approval prompt listing the queue (AGENTS.md rule).
- Recall caveat: automated validation has lower recall than a
  human/console review in independent Ethiack testing (108
  ground-truth vulns, Claude Code +18.83% recall vs Strix), so a
  failed validation attempt does not prove a finding is false — that
  is exactly why Section 4.0 exists.

## Run object (in `runs`)

One entry per stage execution: `ts`, `stage`, `tool`, `target`,
`command`, `status` (ok/failed/skipped/not_ready), `summary`,
`output_path`. The unified MCP server writes these automatically.

## Example

```json
{
  "version": 1,
  "target": "https://example.com",
  "scope": ["example.com"],
  "findings": [
    {
      "stage": "B", "tool": "deep-eye",
      "target": "https://example.com",
      "finding": "SQL injection in /api/login",
      "severity": "high", "cve": "", "cwe": "CWE-89",
      "poc_status": "unvalidated",
      "evidence": "~/tools/deep-eye/reports/scan-2026-11-27.json"
    },
    {
      "stage": "V", "tool": "console",
      "target": "https://example.com",
      "finding": "SQL injection in /api/login",
      "severity": "high", "cve": "", "cwe": "CWE-89",
      "poc_status": "validated",
      "evidence": "console PoC: sqlmap --url https://example.com/api/login --data 'u=1' dumped 3 rows"
    }
  ],
  "runs": []
}
```
