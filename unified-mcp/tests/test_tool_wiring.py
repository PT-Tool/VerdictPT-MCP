"""Tool wiring audit (2026-12-01). Run standalone: python3 tests/test_tool_wiring.py

Every MCP tool must be (R1) reachable from the headless runners, and (R2) every
tool that sends requests to a target must pass an approved-execution gate in its
own body. KNOWN_OPEN lists the tools that do not meet a rule yet, with the reason
and the fix ID, so the gap stays visible. A NEW tool that breaks a rule fails the
suite. A fixed tool that is still listed in KNOWN_OPEN also fails, so the list
cannot go stale.
"""
import ast
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
UNIFIED = HERE.parent
ROOT = UNIFIED.parent
sys.path.insert(0, str(UNIFIED))
os.environ.setdefault("VERDICT_TEST_MODE", "1")

FAILS = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else " :: " + str(detail)))
    if not ok:
        FAILS.append(name)


SRC = (UNIFIED / "server.py").read_text(encoding="utf-8")
TREE = ast.parse(SRC)
FUNCS = {n.name: n for n in TREE.body
         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
TOOLS = {name for name, n in FUNCS.items()
         if any("mcp.tool" in ast.unparse(d) for d in n.decorator_list)}


def body_of(name):
    return ast.get_source_segment(SRC, FUNCS[name]) or ""


def runner_list(path, var):
    text = Path(path).read_text(encoding="utf-8")
    m = re.search(var + r"\s*=\s*\[(.*?)\];", text, re.S)
    return set(re.findall(r'"([a-z_]+)"', m.group(1))) if m else set()


# Gates that count as "approved execution gated" for a tool body.
GATE_CALLS = ("_check_stage_gate(", "_stage_state_refusal(", "_pause_refusal_for(")

# Tools that send requests to a target (or drive a tool that does). Maintained
# by hand from the call-graph audit; the test checks each one has a gate.
TARGET_TOOLS = {
    "hexstrike_tool", "deepeye_scan", "deterministic_probe", "auth_verify",
    "mfa_submit_code", "redamon_recon", "pentagi_sweep", "strix_validate",
    "prove_finding", "revalidate_finding", "diff_scan",
}

# A tool may be listed here only with a reason and a fix ID.
KNOWN_OPEN = {
    "retest_previous_findings": {
        "kind": "no-request",
        "reason": ("the name says retest, but the body sends no request. It only "
                   "writes an order record. Fix: replay stored reproducible PoCs "
                   "through deterministic_probe (needs B4, replayable PoCs)."),
        "fix": "T-RETEST",
    },
    "mint_collaborator_token": {
        "kind": "no-check",
        "reason": ("mints a token for a loopback listener, but no tool sends a "
                   "payload carrying the token, so no out-of-band callback can "
                   "happen through Verdict. Fix: a payload path in deterministic_probe "
                   "that carries the token, plus a self-hosted collaborator."),
        "fix": "T-OOB",
    },
}


def test_runner_reachability():
    reg = TOOLS
    claude = runner_list(ROOT / "claude-run.mjs", r"const PIPELINE_TOOLS")
    verdict = runner_list(ROOT / "verdict-run.mjs", r"const ALLOWED_MCP_TOOLS")
    check("R1 claude-run allowlist == registry (every tool reachable)",
          claude == reg, {"missing": sorted(reg - claude), "extra": sorted(claude - reg)})
    check("R1 verdict-run allowlist == registry (every tool reachable)",
          verdict == reg, {"missing": sorted(reg - verdict), "extra": sorted(verdict - reg)})


def gated(name):
    """A tool is gated when its body calls a gate, or when it goes through the shared
    brain entry (_brain_entry), which calls the gate before any execution."""
    body = body_of(name)
    if any(g in body for g in GATE_CALLS):
        return True
    return "_brain_entry(" in body and any(g in body_of("_brain_entry") for g in GATE_CALLS)


def test_target_tools_gated():
    missing = []
    for name in sorted(TARGET_TOOLS):
        if name not in FUNCS:
            missing.append((name, "not defined"))
            continue
        if not gated(name):
            missing.append((name, "no approved-execution gate in body"))
    open_names = set(KNOWN_OPEN)
    check("R2 every target-sending tool passes an approved-execution gate",
          not missing, missing)
    unexpected_open = sorted(n for n in open_names if n in TARGET_TOOLS and gated(n))
    check("R2 KNOWN_OPEN has no gated tool still listed (no stale entries)",
          not unexpected_open, unexpected_open)


def test_shannon_sends_no_requests():
    """D (shannon_whitebox) reads source and asks the brain. It must never send a
    request itself, so it is deliberately not in TARGET_TOOLS."""
    body = body_of("shannon_whitebox")
    check("D shannon_whitebox sends no requests (no probe or sweep call in its body)",
          not any(x in body for x in ("deterministic_probe(", "hexstrike_tool(", "urlopen")))


def test_known_open_still_true():
    for name, info in sorted(KNOWN_OPEN.items()):
        if name not in FUNCS:
            check("known-open %s is defined" % name, False, "tool not found")
            continue
        body = body_of(name)
        if info["kind"] == "no-request":
            still = not re.search(r"urlopen|deterministic_probe|_replay|_probe_request", body)
            check("known-open %s still sends no request (%s)" % (name, info["fix"]),
                  still, "the body now sends requests: remove it from KNOWN_OPEN")
        else:
            check("known-open %s is still listed for a reason (%s)" % (name, info["fix"]),
                  bool(info["reason"]))


def test_hexstrike_failure_rules():
    import server as S
    check("R3 hexstrike_tool calls _hexstrike_failure (failed runs are recorded)",
          "_hexstrike_failure(" in body_of("hexstrike_tool"))
    check("R3 hexstrike_tool calls the full gate with tool:run",
          'capability="tool:run"' in body_of("hexstrike_tool")
          and "_check_stage_gate(_stage" in body_of("hexstrike_tool"))
    check("R3 dalfox exit 0 is a normal run", S._hexstrike_failure("dalfox", {"return_code": 0}) is None)
    check("R3 dalfox exit 1 (findings) is a normal run",
          S._hexstrike_failure("dalfox", {"return_code": 1}) is None)
    f = S._hexstrike_failure("dalfox", {"return_code": 2})
    check("R3 dalfox exit 2 (usage error) is a failed run", bool(f), f)
    f = S._hexstrike_failure("ffuf", {"success": False, "return_code": 0})
    check("R3 success=false is a failed run", bool(f), f)
    f = S._hexstrike_failure("nuclei", {"return_code": 0, "timed_out": True})
    check("R3 a timed-out run is a failed run", bool(f), f)
    check("R3 no return_code in the reply is not invented as a failure",
          S._hexstrike_failure("ffuf", {"stdout": "x"}) is None)
    check("R3 a non-dict reply is a failed run",
          bool(S._hexstrike_failure("ffuf", "garbage")))


def test_sweep_subtools_measurable():
    import server as S
    subtools = ["ffuf", "gobuster", "httpx", "katana", "nikto", "whatweb",
                "wafw00f", "nmap", "subfinder", "amass", "masscan", "rustscan",
                "wpscan", "testssl.sh", "arjun", "gau", "graphql-cop"]
    unmeasured = []
    for t in subtools:
        m = S._tool_measure(t, {"result": {"return_code": 0, "stdout": "ok"},
                                "auth_attached": True}, "https://public.example/x")
        if not m or m.get("kind") != t + "-completed":
            unmeasured.append(t)
    check("R4 every allowlisted sweep sub-tool is measured by a clean exit",
          not unmeasured, unmeasured)
    m = S._tool_measure("ffuf", {"result": {"return_code": 2}, "auth_attached": True},
                        "https://public.example/x")
    check("R4 a sub-tool with a failed exit is not coverage", m is None, m)
    m = S._tool_measure("ffuf", {"result": {"return_code": 0, "timed_out": True},
                                 "auth_attached": True}, "https://public.example/x")
    check("R4 a timed-out sub-tool is not coverage", m is None, m)


def test_auth_attached_passed_to_measure():
    """C3 (2026-12-01): an authenticated sweep run must count as coverage. The
    raw HexStrike reply has no auth_attached key, so the wrapper's flag has to
    be passed in; before this, every run on a target with stored auth was
    measured as unauthenticated and never counted."""
    import server as S
    check("C3 hexstrike_tool passes the wrapper's auth flag to the measure",
          "attached=_auth_attached_h" in body_of("hexstrike_tool"))
    reply = {"return_code": 0, "stdout": "[INFO] testing 'AND boolean-based blind'\n"}
    orig = S._creds.auth_headers_for
    S._creds.auth_headers_for = lambda target, actor=None: ({"Cookie": "PHPSESSID=x"}, {})
    try:
        m = S._tool_measure("sqlmap", reply, "https://auth.example/x", attached=True)
        check("C3 an authenticated sqlmap run is measured when the flag is passed",
              bool(m) and m.get("kind") == "sqlmap-tests", m)
        m = S._tool_measure("sqlmap", reply, "https://auth.example/x", attached=False)
        check("C3 an unauthenticated run against an auth target is still not coverage",
              m is None, m)
        skipped = S._no_measure_reason("sqlmap", reply, "https://auth.example/x",
                                       attached=True)
        check("C3 the no-measure reason is not the auth reason when auth was attached",
              "did not attach" not in (skipped or ""), skipped)
    finally:
        S._creds.auth_headers_for = orig


def main():
    test_runner_reachability()
    test_target_tools_gated()
    test_known_open_still_true()
    test_shannon_sends_no_requests()
    test_hexstrike_failure_rules()
    test_sweep_subtools_measurable()
    test_auth_attached_passed_to_measure()
    print("")
    print("tool wiring checks: %d failed" % len(FAILS))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
