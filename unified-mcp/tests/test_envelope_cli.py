#!/usr/bin/env python3
"""Envelope CLI tests against a per-run TEMP pipeline copy (a fresh
tempfile.mkdtemp dir; see _harness.py). The real ~/tools/pipeline files are
NEVER touched. Scope is TEST-NET-1 (192.0.2.1) only, and this suite seeds its
own scope.txt, so it does not depend on any other suite's leftovers.
Each case runs `server.py --validate-envelope <file> --target 192.0.2.1`
and checks the exit code + the findings.json effect.
Usage: <hexstrike venv python> test_envelope_cli.py
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import MODULES, new_run_dir  # noqa: E402

HERE = new_run_dir("verdict-envelope-")
SERVER = HERE / "unified-mcp" / "server.py"
_LIVE_MCP = Path(__file__).resolve().parent.parent
PYTHON = os.environ.get("MCP_TEST_PYTHON", sys.executable)
SEED = HERE / "findings.seed.json"

_CANON_FINDINGS = {'findings': [{'stage': 'B', 'tool': 'deepeye', 'target': '192.0.2.1', 'title': 'Test candidate: missing security header', 'finding': 'Test candidate: missing security header', 'severity': 'low', 'fingerprint': 'test-fp-0001', 'url': 'http://192.0.2.1/', 'category': 'headers', 'poc_status': 'unvalidated', 'evidence': 'header absent in probe response', 'confidence': 'low', 'rationale': 'needs a PoC before any validated claim'}, {'stage': 'A', 'tool': 'redamon', 'target': '192.0.2.1', 'title': 'Test candidate: open port 80', 'finding': 'Test candidate: open port 80', 'severity': 'info', 'fingerprint': 'test-fp-0002', 'url': 'http://192.0.2.1:80/', 'category': 'ports', 'poc_status': 'unvalidated', 'evidence': 'Port 80 open', 'confidence': 'low', 'rationale': 'needs a PoC before any validated claim'}]}
# server.py takes PIPELINE_DIR from the environment (default
# ~/tools/pipeline) -- point it at the TEMP copy, never the real dir.
ENV = {**os.environ, "PIPELINE_DIR": str(HERE)}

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


def _refresh_temp_copy():
    """Refresh the temp copy from the LIVE modules (same list as
    test_mcp_impl.py). This suite runs server.py from the temp
    copy; without the refresh it tests a stale server (Phase 5:
    the temp copy lacked fixloop_reporting.py, so every case
    crashed on import). Only READS the live files and writes into
    /tmp -- the real pipeline files are never touched."""
    (HERE / "unified-mcp").mkdir(parents=True, exist_ok=True)
    for _mod in MODULES:
        _src = _LIVE_MCP / _mod
        if _src.exists():
            shutil.copy(_src, HERE / "unified-mcp" / _mod)


def md5(p):
    return hashlib.md5(p.read_bytes()).hexdigest()


def load():
    return json.loads((HERE / "findings.json").read_text())


def reset():
    (HERE / "findings.json").write_bytes(SEED.read_bytes())


def run_envelope(payload, target="192.0.2.1"):
    tmp = HERE / ".envelope-test.json"
    tmp.write_text(json.dumps(payload))
    r = subprocess.run([PYTHON, str(SERVER), "--validate-envelope", str(tmp),
                        "--target", target],
                       capture_output=True, text=True, timeout=120, env=ENV)
    tmp.unlink(missing_ok=True)
    try:
        return r.returncode, json.loads(r.stdout.strip().split("\n")[-1])
    except Exception:
        return r.returncode, {"parse_error": r.stdout[:300], "stderr": r.stderr[:300]}


def main():
    global PASS, FAIL
    _refresh_temp_copy()
    # Self-seed the canonical fixture (the old setup step provided it):
    # two unvalidated candidates for TEST-NET-1 -- the missing-header
    # candidate (fp-0001, flipped in case 5) and the open-port-80 candidate
    # (fp-0002, the duplicate in case 6). Unconditional, so the suite is
    # hermetic whether it runs standalone or after the impl test.
    (HERE / "findings.json").write_text(json.dumps(_CANON_FINDINGS, indent=2))
    SEED.write_bytes((HERE / "findings.json").read_bytes())
    # Self-seed the scope. validate-envelope refuses every entry when
    # scope.txt is empty, and this suite used to pass only because an
    # earlier suite left "192.0.2.1" in the shared dir (the root cause of
    # the 17/18 flake). Seeding here makes the suite order-independent.
    (HERE / "scope.txt").write_text("192.0.2.1\n")

    # 1. Malformed: not a dict with a findings list -> exit 2, unchanged.
    reset()
    before = md5(HERE / "findings.json")
    code, res = run_envelope({"nope": 1})
    check("malformed envelope (no findings list) -> exit 2",
          code == 2 and res.get("malformed") is True, f"code={code} res={res}")
    check("malformed envelope writes nothing",
          md5(HERE / "findings.json") == before)

    # 2. Malformed: empty findings list -> exit 2, unchanged.
    code, res = run_envelope({"findings": []})
    check("empty envelope -> exit 2",
          code == 2 and res.get("malformed") is True, f"code={code} res={res}")
    check("empty envelope writes nothing",
          md5(HERE / "findings.json") == before)

    # 3. Validated entry without nested poc/evidence -> rejected, exit 1.
    reset()
    code, res = run_envelope({"findings": [{
        "stage": "E", "tool": "console", "target": "192.0.2.1",
        "title": "Test candidate: missing security header",
        "severity": "low", "poc_status": "validated"}]})
    check("validated entry without poc rejected (exit 1)",
          code == 1 and len(res.get("rejected", [])) == 1
          and "evidence" in res["rejected"][0].get("reason", ""),
          f"code={code} res={res}")
    check("rejected entry not written",
          load()["findings"][0].get("poc_status") == "unvalidated")

    # 4. Validated entry with flat poc (string, not object) -> rejected.
    code, res = run_envelope({"findings": [{
        "stage": "E", "tool": "console", "target": "192.0.2.1",
        "title": "Test candidate: missing security header",
        "severity": "low", "poc_status": "validated",
        "poc": "curl http://192.0.2.1/"}]})
    check("validated entry with flat poc string rejected",
          code == 1 and any("poc must be an object" in r.get("reason", "")
                            for r in res.get("rejected", [])),
          f"code={code} res={res}")

    # 5. Validated entry with nested poc matching the seeded candidate
    # -> flipped in place, NO duplicate row.
    reset()
    code, res = run_envelope({"findings": [{
        "stage": "E", "tool": "console", "target": "192.0.2.1",
        "title": "Test candidate: missing security header",
        "severity": "low", "fingerprint": "test-fp-0001",
        "url": "http://192.0.2.1/", "category": "headers",
        "poc_status": "validated",
        "poc": {"commands": ["deterministic_probe 192.0.2.1 /"],
                "output": "HTTP/1.1 200 OK (test)"},
        "confidence": "high",
        "rationale": "header absent in probe response"}]})
    data = load()
    n_test = [f for f in data["findings"] if f.get("target") == "192.0.2.1"]
    check("validated import via envelope flips (exit 0)",
          code == 0 and res.get("flipped") == ["Test candidate: missing security header"],
          f"code={code} res={res}")
    check("flip adds no duplicate row", len(n_test) == 2, f"got {len(n_test)}")
    check("flipped entry validated with poc",
          n_test[0].get("poc_status") == "validated"
          and isinstance(n_test[0].get("poc"), dict))

    # 6. Unvalidated entry duplicating a seeded candidate -> skipped.
    code, res = run_envelope({"findings": [{
        "stage": "C", "tool": "console", "target": "192.0.2.1",
        "title": "Test candidate: open port 80",
        "severity": "info", "fingerprint": "test-fp-0002",
        "url": "http://192.0.2.1:80/", "category": "ports",
        "poc_status": "unvalidated",
        "evidence": "Port 80 open (re-observed)"}]})
    check("duplicate unvalidated entry skipped",
          res.get("skipped_duplicate") == ["Test candidate: open port 80"],
          f"res={res}")
    check("skipped entry adds no row",
          len([f for f in load()["findings"] if f.get("target") == "192.0.2.1"]) == 2)

    # 7. Unvalidated NEW entry -> appended as a candidate.
    code, res = run_envelope({"findings": [{
        "stage": "C", "tool": "console", "target": "192.0.2.1",
        "title": "Test candidate: new unvalidated finding",
        "severity": "medium", "poc_status": "unvalidated",
        "evidence": "observed in sweep",
        "confidence": "medium",
        "rationale": "needs a PoC before any validated claim"}]})
    data = load()
    n_test = [f for f in data["findings"] if f.get("target") == "192.0.2.1"]
    check("new unvalidated entry appended",
          code == 0 and res.get("appended") == ["Test candidate: new unvalidated finding"]
          and len(n_test) == 3, f"code={code} res={res} n={len(n_test)}")
    check("appended entry keeps confidence/rationale",
          n_test[2].get("confidence") == "medium"
          and "needs a PoC" in n_test[2].get("rationale", ""))

    # 8. Entry for a target NOT in scope -> rejected, never written.
    code, res = run_envelope({"findings": [{
        "stage": "C", "tool": "console", "target": "203.0.113.99",
        "title": "Out-of-scope entry", "severity": "high",
        "poc_status": "unvalidated", "evidence": "x"}]})
    check("out-of-scope envelope entry rejected",
          len(res.get("rejected", [])) == 1
          and "not in scope" in res["rejected"][0].get("reason", ""),
          f"res={res}")
    check("out-of-scope entry not written",
          all(f.get("target") != "203.0.113.99" for f in load()["findings"]))

    # 9. Unvalidated entry with NO evidence at all -> rejected.
    code, res = run_envelope({"findings": [{
        "stage": "C", "tool": "console", "target": "192.0.2.1",
        "title": "Evidence-free entry", "severity": "low",
        "poc_status": "unvalidated"}]})
    check("evidence-free unvalidated entry rejected",
          len(res.get("rejected", [])) == 1, f"res={res}")

    # 10. stdin mode: envelope via '-' reads stdin.
    reset()
    r = subprocess.run([PYTHON, str(SERVER), "--validate-envelope", "-",
                        "--target", "192.0.2.1"],
                       input=json.dumps({"findings": [{
                           "stage": "C", "tool": "console",
                           "target": "192.0.2.1",
                           "title": "Stdin envelope entry",
                           "severity": "info", "poc_status": "unvalidated",
                           "evidence": "via stdin"}]}),
                       capture_output=True, text=True, timeout=120, env=ENV)
    check("validate-envelope reads stdin with '-'",
          r.returncode == 0 and "Stdin envelope entry" in r.stdout,
          f"code={r.returncode} out={r.stdout[:200]}")

    reset()
    print(f"\nENVELOPE CLI TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
