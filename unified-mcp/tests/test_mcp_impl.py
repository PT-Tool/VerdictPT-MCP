#!/usr/bin/env python3
"""Implementation verification against a per-run TEMP pipeline copy
(a fresh tempfile.mkdtemp dir, see _harness.py). The real ~/tools/pipeline
files are NEVER touched by this script. Scope is TEST-NET-1 (192.0.2.1) only.
Checks: tool list (20), verdict_status console-driven wording,
out-of-scope refusal, stage-gate replay, evidence-gated
mark_stage_done (refusal + positive path), deterministic_probe,
triage_findings / draft_fixpr (proposal + execution), and the
import_validated_findings flip/reject rules.
Usage: <hexstrike venv python> test_mcp_impl.py
"""
import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _harness import new_run_dir  # noqa: E402

HERE = new_run_dir("verdict-mcp-impl-")
SERVER = HERE / "unified-mcp" / "server.py"
# The live modules this test file ships with (the test lives in the
# live unified-mcp/tests/ dir). The temp copy is refreshed from
# these at startup -- see _refresh_temp_copy below.
_LIVE_MCP = Path(__file__).resolve().parent.parent
PYTHON = os.environ.get("MCP_TEST_PYTHON", sys.executable)
# server.py takes PIPELINE_DIR from the environment (default
# ~/tools/pipeline) -- point it at the TEMP copy, never the real dir.
SERVER_ENV = {"PIPELINE_DIR": str(HERE),
              "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
              "HOME": os.environ.get("HOME", "")}

_CANON_FINDINGS = {'findings': [{'stage': 'B', 'tool': 'deepeye', 'target': '192.0.2.1', 'title': 'Test candidate: missing security header', 'finding': 'Test candidate: missing security header', 'severity': 'low', 'fingerprint': 'test-fp-0001', 'url': 'http://192.0.2.1/', 'category': 'headers', 'poc_status': 'unvalidated', 'evidence': 'header absent in probe response', 'confidence': 'low', 'rationale': 'needs a PoC before any validated claim'}, {'stage': 'A', 'tool': 'redamon', 'target': '192.0.2.1', 'title': 'Test candidate: open port 80', 'finding': 'Test candidate: open port 80', 'severity': 'info', 'fingerprint': 'test-fp-0002', 'url': 'http://192.0.2.1:80/', 'category': 'ports', 'poc_status': 'unvalidated', 'evidence': 'Port 80 open', 'confidence': 'low', 'rationale': 'needs a PoC before any validated claim'}]}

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


def text(res):
    return res.content[0].text if res.content and hasattr(res.content[0], "text") else str(res.content)


def as_json(res):
    return json.loads(text(res))


def _refresh_temp_copy():
    """Refresh the temp copy from the LIVE modules. The temp copy
    goes stale whenever a phase lands (it once held the 22-tool
    Phase 1 server while the live server had 53), and a stale copy
    makes this test fail on the harness, not the code. This only
    READS the live files and writes into /tmp -- the real pipeline
    files are never touched."""
    (HERE / "unified-mcp").mkdir(parents=True, exist_ok=True)
    for _mod in ("server.py", "context_planning.py",
                 "discovery_validation.py", "target_credentials.py", "degraded.py",
                 "fixloop_reporting.py", "surface_catalog.py", "discovery_spec.py",
                 "console_brain.py", "brain_stages.py"):
        _src = _LIVE_MCP / _mod
        if _src.exists():
            shutil.copy(_src, HERE / "unified-mcp" / _mod)


async def main():
    global PASS, FAIL
    _refresh_temp_copy()
    # The temp dir mirrors the real box state: the RedAmon ready marker
    # exists on the real box, so it exists here too (existence only).
    (HERE / "redamon-ready.txt").touch(exist_ok=True)
    # Self-seed the canonical fixture: a bare repo copy has no findings.json
    # (the old setup step provided one). The flip/dedupe checks need two
    # seeded unvalidated candidates for TEST-NET-1 -- the missing-header
    # candidate (fp-0001) and the open-port-80 candidate (fp-0002).
    # Unconditional: a re-run must start from the seed.
    (HERE / "findings.json").write_text(json.dumps(_CANON_FINDINGS, indent=2))
    # Self-seed scope + stage state (same story: the old setup step
    # provided them). Unconditional -- a re-run must start from the seed.
    (HERE / "scope.txt").write_text("192.0.2.1\n")
    import time as _time
    _started = _time.time() - 3600  # P6: run started an hour ago
    os.utime(HERE / "scope.txt", (_started, _started))
    _seed = {"version": 1, "target": "192.0.2.1", "stages": {}}
    for _s in ["A", "B", "C", "D", "E", "F", "G", "R"]:
        _seed["stages"][_s] = {"status": "done" if _s in ("A", "B") else "pending",
                               "ts": "2026-11-27T23:05:00" if _s in ("A", "B") else None,
                               "how": "test seed" if _s in ("A", "B") else None,
                               "reason": None}
    (HERE / "stages_state.json").write_text(json.dumps(_seed, indent=2))
    params = StdioServerParameters(command=PYTHON, args=[str(SERVER)], env=SERVER_ENV)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # 1. Tool list: 64, none missing.
            tools = await session.list_tools()
            names = [t.name for t in tools.tools]
            expected = {"verdict_status", "get_findings", "add_scope_target",
                        "remove_scope_target", "redamon_recon",
                        "redamon_recon_status", "deepeye_scan",
                        "pentagi_sweep", "shannon_whitebox", "strix_validate",
                        "import_validated_findings", "redamon_triage",
                        "redamon_fixpr", "triage_findings", "draft_fixpr",
                        "hexstrike_tool", "deterministic_probe",
                        "generate_report", "mark_stage_done", "mark_stage_na",
                        "disk_status", "prune_build_cache",
                        "auth_verify", "auth_status",
                        "build_context_graph", "generate_threat_model",
                        "classify_scope_domain", "get_scope_classification",
                        "generate_plan", "update_plan_task",
                        "add_guided_task", "start_run", "get_session_record",
                        "verify_domain", "record_session_event",
                        "audit_finding", "debate_finding", "prove_finding",
                        "validate_finding", "get_evidence_package",
                        "dedup_findings", "record_personalization",
                        "build_attack_paths", "prioritize_findings",
                        "mint_collaborator_token", "collaborator_callbacks",
                        "pause_run", "resume_run", "wait_for_stage_terminal",
                        "cleanup_run", "dry_run", "run_config",
                        "velocity_status",
                        "revalidate_finding", "retest_previous_findings",
                        "diff_scan", "build_fix_package", "record_shield",
                        "retire_shield", "list_shields", "close_finding",
                        "usage_dashboard"}
            check("67 tools listed (66 + gvm_solo)", len(names) == 67, f"got {len(names)}: {names}")
            check("no tools missing", expected - set(names) == set(),
                  f"missing {expected - set(names)}")

            # 2. verdict_status: console-driven wording, detection fields.
            st = as_json(await session.call_tool("verdict_status", {}))
            check("verdict_status ok", st.get("status") == "ok")
            check("C reports LIVE or DOWN", st["stages"]["C pentagi_sweep"].startswith(("LIVE", "DOWN")), st["stages"]["C pentagi_sweep"][:80])
            check("D reports LIVE or DOWN", st["stages"]["D shannon_whitebox"].startswith(("LIVE", "DOWN")))
            # E is CONSOLE-DRIVEN when the Strix binary exists; "missing" in a
            # bare harness (no binary) -- the console-driven path does not need it.
            check("E reports LIVE or missing", st["stages"]["E strix_validate"].startswith(("LIVE", "DOWN", "missing")),
                  st["stages"]["E strix_validate"][:80])
            check("F is CONSOLE-DRIVEN", st["stages"]["F redamon_triage"].startswith("CONSOLE-DRIVEN"))
            check("G is CONSOLE-DRIVEN", st["stages"]["G redamon_fixpr"].startswith("CONSOLE-DRIVEN"))
            check("deterministic_probe live", st["stages"]["deterministic_probe"].startswith("live"))
            check("triage_findings live", st["stages"]["triage_findings"].startswith("live"))
            check("draft_fixpr live", st["stages"]["draft_fixpr"].startswith("live"))
            check("detected_console recorded", "detected_console" in st, str(st.keys()))
            check("auto_detected_consoles present", "auto_detected_consoles" in st)

            # 3. Out-of-scope proposal refused.
            prop = as_json(await session.call_tool(
                "deepeye_scan", {"target": "https://example.com", "approved": False}))
            check("out-of-scope deepeye refused", prop.get("status") == "refused", json.dumps(prop)[:200])

            # 4. Exact gate replay: strix_validate approved while C pending.
            # E needs A,B,C,D -- C and D are both pending in the seed, so
            # the refusal names both; the point is C is named and nothing
            # runs.
            rep = as_json(await session.call_tool(
                "strix_validate", {"target": "192.0.2.1", "approved": True}))
            check("strix_validate approved while C pending refused",
                  rep.get("status") == "refused"
                  and "C" in (rep.get("missing_stages") or []),
                  json.dumps(rep)[:300])

            # 5. mark_stage_done E approved while C pending -> gate refusal.
            mde = as_json(await session.call_tool(
                "mark_stage_done", {"stage": "E", "approved": True}))
            check("mark_stage_done E refused while C pending",
                  mde.get("status") == "refused" and "C" in str(mde.get("missing_stages", [])),
                  json.dumps(mde)[:300])

            # 6. mark_stage_done C with NO sweep evidence -> evidence refusal.
            mdc = as_json(await session.call_tool(
                "mark_stage_done", {"stage": "C", "approved": True}))
            check("mark_stage_done C refused with no evidence",
                  mdc.get("status") == "refused" and "no Stage C sweep record" in mdc.get("reason", ""),
                  json.dumps(mdc)[:300])

            # 7. deterministic_probe: proposal, then an approved probe
            # against TEST-NET-1 only (expected: honest failure, no host).
            pr = as_json(await session.call_tool(
                "deterministic_probe",
                {"target": "192.0.2.1", "path": "/", "method": "GET",
                 "stage": "C", "timeout": 5, "approved": False}))
            check("deterministic_probe proposal shown",
                  pr.get("status") == "proposal_only", json.dumps(pr)[:200])
            prun = as_json(await session.call_tool(
                "deterministic_probe",
                {"target": "192.0.2.1", "path": "/", "method": "GET",
                 "stage": "C", "timeout": 5, "approved": True}))
            check("deterministic_probe approved run returns honest result",
                  (prun.get("status") in ("ok", "failed")
                   or "auth guard" in str(prun.get("reason", "")))
                  and prun.get("tool") == "deterministic_probe",
                  json.dumps(prun)[:200])
            check("deterministic_probe did not fake ok on TEST-NET-1",
                  not (prun.get("status") == "ok" and prun.get("status_code") == 200),
                  json.dumps(prun)[:200])

            # 8. (import tests run after C is done + D is na -- the
            # import tool gates on stage E, which needs C and D done/na.
            # See step 10b below.)

            # 9. Positive evidence path: seed a C sweep run, mark C done.
            from datetime import datetime, timedelta, timezone
            _ts = (datetime.now(timezone.utc)
                   - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
            data = json.loads((HERE / "findings.json").read_text())
            data.setdefault("runs", []).append(
                {"ts": _ts, "stage": "C", "tool": "hexstrike_tool",
                 "target": "192.0.2.1", "command": "nuclei -u 192.0.2.1",
                 "status": "ok", "summary": "sweep ok", "output_path": ""})
            (HERE / "findings.json").write_text(json.dumps(data, indent=2))
            # H5 residual (2026-11-29): a sweep record alone is
            # no longer coverage -- the measured template count
            # must be recorded too (manifest row with the full
            # measured set, OPT_NUCLEI_TEMPLATES).
            (HERE / "runs").mkdir(parents=True, exist_ok=True)
            with open(HERE / "runs" / "manifest.jsonl", "a",
                      encoding="utf-8") as _mf:
                _mf.write(json.dumps(
                    {"stage": "C", "tool": "nuclei",
                     "target": "192.0.2.1", "status": "ok", "ts": _ts,
                     "templates_run": 14065,
                     "requests_planned": 1000, "requests_completed": 1000}) + "\n")
            mdc2 = as_json(await session.call_tool(
                "mark_stage_done", {"stage": "C", "approved": True}))
            check("mark_stage_done C succeeds with sweep evidence",
                  mdc2.get("status") == "ok", json.dumps(mdc2)[:300])

            # 10. D with no evidence -> refused; then D na, E na.
            mdd = as_json(await session.call_tool(
                "mark_stage_done", {"stage": "D", "approved": True}))
            check("mark_stage_done D refused with no evidence",
                  mdd.get("status") == "refused" and "no Stage D record" in mdd.get("reason", ""),
                  json.dumps(mdd)[:300])
            dna = as_json(await session.call_tool(
                "mark_stage_na", {"stage": "D", "reason": "no source + staging URL in test", "approved": True}))
            check("mark_stage_na D ok", dna.get("status") == "ok", json.dumps(dna)[:200])

            # 10b. import_validated_findings (gate now passes: C done, D na).
            # No-evidence entry rejected; matching entry flips the seeded
            # candidate, no duplicate.
            bad_imp = as_json(await session.call_tool(
                "import_validated_findings",
                {"target": "192.0.2.1", "approved": True,
                 "findings_json": json.dumps([{"title": "Test candidate: missing security header",
                                                "severity": "low"}])}))
            check("import without poc evidence rejected",
                  bad_imp.get("status") == "ok" and len(bad_imp.get("rejected", [])) == 1,
                  json.dumps(bad_imp)[:300])
            good_imp = as_json(await session.call_tool(
                "import_validated_findings",
                {"target": "192.0.2.1", "approved": True,
                 "findings_json": json.dumps([{
                     "title": "Test candidate: missing security header",
                     "severity": "low", "fingerprint": "test-fp-0001",
                     "url": "http://192.0.2.1/", "category": "headers",
                     "poc": {"commands": ["deterministic_probe 192.0.2.1 /"],
                             "output": "HTTP/1.1 200 OK (test)"},
                     "confidence": "high",
                     "rationale": "header absent in probe response"}])}))
            check("validated import flips matching candidate",
                  good_imp.get("status") == "ok" and good_imp.get("matched") == ["Test candidate: missing security header"],
                  json.dumps(good_imp)[:300])
            gf = as_json(await session.call_tool(
                "get_findings", {"show_unverified": True}))
            n_test = [f for f in gf["findings"] if f.get("target") == "192.0.2.1"]
            check("no duplicate row after flip", len(n_test) == 2, f"got {len(n_test)}")
            flipped = [f for f in n_test if f.get("fingerprint") == "test-fp-0001"][0]
            check("flipped entry is validated with poc + confidence",
                  flipped.get("poc_status") == "validated"
                  and isinstance(flipped.get("poc"), dict)
                  and flipped.get("confidence") == "high",
                  json.dumps(flipped)[:300])

            # E has evidence now (the flipped validated finding). E cannot be
            # marked done while the other candidate has no disposition, so record
            # one first (exercises record_reproduction through the live server).
            rr = as_json(await session.call_tool(
                "record_reproduction", {"target": "192.0.2.1", "fingerprint": "test-fp-0002",
                                        "disposition": "observed",
                                        "commands": json.dumps(["curl -sI http://192.0.2.1:80/"]),
                                        "output": "port 80 open (fixture)", "approved": True}))
            check("record_reproduction records the remaining candidate",
                  rr.get("status") == "ok", json.dumps(rr)[:200])
            mde2 = as_json(await session.call_tool(
                "mark_stage_done", {"stage": "E", "approved": True}))
            check("mark_stage_done E succeeds with validated finding",
                  mde2.get("status") == "ok", json.dumps(mde2)[:300])

            # 11. triage_findings: proposal, then approved execution.
            tpr = as_json(await session.call_tool(
                "triage_findings", {"target": "192.0.2.1", "approved": False}))
            check("triage_findings proposal shown",
                  tpr.get("status") == "proposal_only", json.dumps(tpr)[:200])
            gf2 = as_json(await session.call_tool(
                "get_findings", {"show_unverified": True}))
            # vuln_id is deterministic: pt-vuln-id-<6 digits> from
            # sha256(target|finding|parameter) -- same formula as
            # server._candidate_vuln_id.
            import hashlib
            def cand_id(f):
                param = f.get("parameter") or ""
                digest = hashlib.sha256(
                    f"{f.get('target', '')}|{f.get('finding', '')}|{param}".encode()
                ).hexdigest()
                return f"pt-vuln-id-{int(digest[:6], 16) % 900000 + 100000}"
            flipped_id = [cand_id(f) for f in gf2["findings"]
                          if f.get("fingerprint") == "test-fp-0001"][0]
            tr = as_json(await session.call_tool(
                "triage_findings", {"target": "192.0.2.1", "approved": True,
                                    "decisions": json.dumps([{
                                        "vuln_id": flipped_id,
                                        "decision": "canonical",
                                        "rationale": "flipped validated finding"}])}))
            check("triage_findings executes with analysis",
                  tr.get("status") == "ok" and tr.get("analysis", {}).get("total") == 2,
                  json.dumps(tr)[:300])
            check("triage verdict applied",
                  len(tr.get("applied", [])) == 1, json.dumps(tr)[:200])
            # Invalid decision rejected, never written.
            tr2 = as_json(await session.call_tool(
                "triage_findings", {"target": "192.0.2.1", "approved": True,
                                    "decisions": json.dumps([{
                                        "vuln_id": "no-such-id",
                                        "decision": "keep",
                                        "rationale": "x"}])}))
            check("invalid triage decision rejected",
                  tr2.get("status") == "ok" and len(tr2.get("rejected", [])) == 1,
                  json.dumps(tr2)[:200])
            mdf = as_json(await session.call_tool(
                "mark_stage_done", {"stage": "F", "approved": True}))
            check("mark_stage_done F succeeds after triage",
                  mdf.get("status") == "ok", json.dumps(mdf)[:200])

            # 12. draft_fixpr: proposal, exact-one match, draft written.
            dpr = as_json(await session.call_tool(
                "draft_fixpr", {"repo": "test/repo",
                                "finding": "Test candidate: missing security header",
                                "target": "192.0.2.1", "approved": False}))
            check("draft_fixpr proposal shown",
                  dpr.get("status") == "proposal_only", json.dumps(dpr)[:200])
            damb = as_json(await session.call_tool(
                "draft_fixpr", {"repo": "test/repo", "finding": "Test candidate",
                                "target": "192.0.2.1", "approved": True}))
            check("draft_fixpr refuses ambiguous match",
                  damb.get("status") == "refused" and len(damb.get("candidates", [])) == 2,
                  json.dumps(damb)[:200])
            df = as_json(await session.call_tool(
                "draft_fixpr", {"repo": "test/repo",
                                "finding": "Test candidate: missing security header",
                                "fix": "Add header X-Frame-Options: DENY.",
                                "target": "192.0.2.1", "approved": True}))
            check("draft_fixpr writes a draft",
                  df.get("status") == "ok" and df.get("draft_path", "").endswith(".md"),
                  json.dumps(df)[:300])
            draft = Path(df["draft_path"]).read_text()
            check("draft is marked DRAFT ONLY, no PR opened",
                  "DRAFT ONLY -- no PR was opened" in draft
                  and "Add header X-Frame-Options: DENY." in draft)
            mdg = as_json(await session.call_tool(
                "mark_stage_done", {"stage": "G", "approved": True}))
            check("mark_stage_done G succeeds after draft",
                  mdg.get("status") == "ok", json.dumps(mdg)[:200])

            # 13. redamon_triage / redamon_fixpr: approved manual path logs
            # the approval (evidence for F/G) and points at console-driven.
            rt = as_json(await session.call_tool("redamon_triage", {"approved": True}))
            check("redamon_triage manual path has console_driven pointer",
                  rt.get("status") in ("manual", "not_ready")
                  and "console_driven" in rt, json.dumps(rt)[:200])
            rf = as_json(await session.call_tool(
                "redamon_fixpr", {"repo": "test/repo", "finding": "x", "approved": True}))
            check("redamon_fixpr manual path has console_driven pointer",
                  rf.get("status") in ("manual", "not_ready")
                  and "console_driven" in rf, json.dumps(rf)[:200])

    print(f"\nMCP IMPL TEST: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    asyncio.run(main())
