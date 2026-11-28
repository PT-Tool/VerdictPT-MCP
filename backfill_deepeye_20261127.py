#!/usr/bin/env python3
"""One-off backfill (2026-11-27, §4.0 PoC fix): enrich the 25 thin Stage B
candidates in findings.json from the raw Deep Eye JSON of the 17:15 DVWA
run, using the SAME mapping as server._deepeye_entry (so future
deepeye_scan runs produce identical entries), and parse structured poc
for the 3 console-validated rows from their recorded evidence strings.

Matching: by (severity, evidence string) groups, paired by position
within each group; the pairing must be the identity mapping (vuln index
== entry index) or the script fails loudly WITHOUT writing anything.
No scan, no target contact, no invented values — every filled field
comes from the raw Deep Eye JSON (or, for the validated rows, from
their own recorded evidence strings). Backs up findings.json first.

Usage (venv python, so `server` imports):
  ~/tools/hexstrike-ai/hexstrike_env/bin/python \
      backfill_deepeye_20261127.py
Prints a per-candidate report and exits 0 on success.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

HOME = Path.home()
PIPELINE = HOME / "tools" / "pipeline"
FINDINGS = PIPELINE / "findings.json"
DEEP_EYE_JSON = (HOME / "tools" / "deep-eye" / "reports"
                 / "deep_eye_192.0.2.187_20261127_171838.json")
BACKUP = (HOME / "tools" / "pipeline-backups"
          / "findings.json.2026-11-27-poc-fix")
TARGET = "http://192.0.2.82"

sys.path.insert(0, str(PIPELINE / "unified-mcp"))
import server  # noqa: E402  (import-safe: defines tools, runs nothing)


def md5(path):
    return hashlib.md5(Path(path).read_bytes()).hexdigest()


def main():
    before = md5(FINDINGS)
    print(f"findings.json md5 before: {before}")
    if before != "a05ddbdd021dc7ae2c834eb651cd1588":
        print("ABORT: findings.json changed since the 2026-11-27 backup "
              "(expected a05ddbdd021dc7ae2c834eb651cd1588) — re-read it "
              "before backfilling. Nothing written.")
        return 1
    data = json.loads(FINDINGS.read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    raw = json.loads(DEEP_EYE_JSON.read_text(encoding="utf-8"))
    vulns = raw.get("vulnerabilities", [])
    print(f"raw Deep Eye vulnerabilities: {len(vulns)}")

    # --- the 25 thin Stage B candidates for this target ---
    cands = [(i, f) for i, f in enumerate(findings)
             if f.get("stage") == "B"
             and f.get("tool") == "deep-eye"
             and f.get("poc_status") == "unvalidated"
             and f.get("target") == TARGET]
    print(f"thin Stage B candidates for {TARGET}: {len(cands)}")
    if len(cands) != 25 or len(vulns) != 25:
        print("ABORT: expected 25 candidates and 25 raw vulns, "
              f"got {len(cands)} and {len(vulns)} — nothing written.")
        return 1

    # --- pair by (severity, evidence) groups, position within group ---
    def group_key_vuln(v):
        return (str(v.get("severity", "")).lower(),
                str(v.get("evidence", "") or ""))

    def group_key_entry(f):
        ev = f.get("evidence", "")
        return (str(f.get("severity", "")).lower(),
                ev if isinstance(ev, str) else "")

    from collections import defaultdict
    v_groups = defaultdict(list)
    for vi, v in enumerate(vulns):
        v_groups[group_key_vuln(v)].append(vi)
    e_groups = defaultdict(list)
    for pos, (fi, f) in enumerate(cands):
        e_groups[group_key_entry(f)].append(pos)
    if set(v_groups) != set(e_groups):
        print("ABORT: (severity, evidence) groups differ between "
              "findings.json and the raw report — nothing written.")
        print(" only in findings:", sorted(set(e_groups) - set(v_groups)))
        print(" only in raw:", sorted(set(v_groups) - set(e_groups)))
        return 1
    pairing = {}  # findings index -> vuln index
    for key in v_groups:
        vs, es = v_groups[key], e_groups[key]
        if len(vs) != len(es):
            print(f"ABORT: group {key!r} has {len(es)} candidates but "
                  f"{len(vs)} raw vulns — nothing written.")
            return 1
        for pos, vi in zip(es, vs):
            pairing[cands[pos][0]] = vi
    # The pairing must be the identity mapping (entries were appended in
    # Deep Eye order); anything else means the evidence does not prove
    # which raw vuln belongs to which entry.
    order = sorted((cands[pos][0], pairing[cands[pos][0]])
                   for pos in range(len(cands)))
    vuln_order = [vi for _, vi in order]
    if vuln_order != sorted(vuln_order) or vuln_order != list(range(25)):
        print("ABORT: pairing is not the identity mapping — "
              f"vuln indices in entry order: {vuln_order}. Nothing written.")
        return 1
    print("pairing: identity mapping confirmed (entry i <-> raw vuln i)")

    # --- back up, then enrich ---
    BACKUP.parent.mkdir(parents=True, exist_ok=True)
    BACKUP.write_bytes(FINDINGS.read_bytes())
    print(f"backup written: {BACKUP}")

    tiers = {"request": 0, "commands": 0, "probe": 0, "none": 0}
    for fi, f in cands:
        v = vulns[pairing[fi]]
        mapped = server._deepeye_entry(v, TARGET, str(DEEP_EYE_JSON))
        for key in ("finding", "severity", "cve", "cwe", "url",
                    "parameter", "payload", "category",
                    "resources_affected", "impact", "recommendations",
                    "surface", "fingerprint", "evidence"):
            f[key] = mapped[key]
        if "poc" in mapped:
            f["poc"] = mapped["poc"]
        if isinstance(mapped["evidence"], dict):
            tier = "request"
        elif "poc" in mapped:
            tier = "commands"
        elif mapped.get("parameter") or mapped.get("payload"):
            tier = "probe"
        else:
            tier = "none"
        tiers[tier] += 1
        print(f"  [{fi}] {mapped['severity']:8s} {tier:8s} "
              f"title={mapped['finding'][:90]!r} "
              f"param={mapped['parameter']!r} "
              f"payload={mapped['payload'][:60]!r}")

    # --- structured poc for the 3 console-validated rows, parsed from
    # their own recorded evidence strings ("PoC commands:\n...\nPoC
    # output:\n...") — reformatting recorded data, never inventing. ---
    enriched_validated = 0
    for f in findings:
        if f.get("poc_status") != "validated":
            continue
        ev = f.get("evidence", "")
        m = (re.match(r"^PoC commands:\n(.*?)\nPoC output:\n(.*)\Z", ev, re.S)
             if isinstance(ev, str) else None)
        if not m:
            print(f"  VALIDATED NOT-ENRICHED (evidence format not "
                  f"parseable): {f.get('finding', '')[:80]!r}")
            continue
        cmds = [ln for ln in m.group(1).splitlines() if ln.strip()]
        f["poc"] = {"commands": cmds, "output": m.group(2)}
        enriched_validated += 1
        print(f"  VALIDATED enriched: {len(cmds)} command(s): "
              f"{f.get('finding', '')[:80]!r}")

    FINDINGS.write_text(json.dumps(data, indent=2), encoding="utf-8")
    counts = {"validated": sum(1 for f in findings
                               if f.get("poc_status") == "validated"),
              "unvalidated": sum(1 for f in findings
                                 if f.get("poc_status") == "unvalidated")}
    print(f"tiers: {tiers}")
    print(f"validated rows enriched with structured poc: "
          f"{enriched_validated}/3")
    print(f"counts after backfill: {counts} total={len(findings)}")
    print(f"findings.json md5 after: {md5(FINDINGS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
