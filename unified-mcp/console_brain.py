"""console_brain.py -- the one brain (Verdict, 2026-12-01).

Verdict's AI decision step: it plans which request or tool call to make next, and
Verdict's own gates then decide whether that call may run. It is the headless
technique from career-ops and claude-run.mjs: it launches the official `claude`
binary with -p, and that binary signs in with the login already saved on this
machine. No API key is read or set.

Rules this module keeps:
  * It is used only by Verdict, for Verdict's own work. It is never served as an
    HTTP endpoint or a model for another program.
  * Billing-redirect variables are removed from the child environment, so the
    saved login is the one in use.
  * No tools, no MCP servers, no session saved, an empty working directory (so no
    project instructions load), and a hard timeout.
  * It records each call (purpose, sizes, duration, status) in runs/brain-calls.jsonl.
    It never records the prompt or the reply.
"""
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

PIPELINE_DIR = Path(os.environ.get("PIPELINE_DIR", str(Path(__file__).resolve().parent.parent)))
BRAIN_CWD = Path.home() / ".local" / "state" / "verdict-brain"
CALL_LOG = PIPELINE_DIR / "runs" / "brain-calls.jsonl"

# Variables that switch Claude Code to key, token or cloud billing. Names only.
# Same list as claude-run.mjs (BILLING_ENV_VARS).
BILLING_ENV_VARS = [
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_BASE_URL", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_BASE_URL",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
]

MAX_PROMPT_CHARS = 60000


def child_env(env=None):
    """A copy of the environment with every billing variable removed."""
    out = dict(os.environ if env is None else env)
    for k in BILLING_ENV_VARS:
        out.pop(k, None)
    return out


def find_claude():
    return shutil.which("claude")


def _log(purpose, prompt, status, duration_ms, is_error, reason=""):
    try:
        CALL_LOG.parent.mkdir(parents=True, exist_ok=True)
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "purpose": purpose,
               "prompt_chars": len(prompt), "status": status,
               "duration_ms": duration_ms, "is_error": is_error}
        if reason:
            rec["reason"] = reason[:200]
        with CALL_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError:
        pass  # a log failure must never change the brain's answer


def _parse_result(stdout):
    """`claude -p --output-format json` prints one result object (or a list whose
    last element is the result). Return that object, or None."""
    try:
        data = json.loads(stdout)
    except (ValueError, TypeError):
        return None
    if isinstance(data, list):
        for item in reversed(data):
            if isinstance(item, dict) and item.get("type") == "result":
                return item
        return None
    if isinstance(data, dict) and data.get("type") == "result":
        return data
    return None


def ask(prompt, purpose, timeout_s=240, model=None):
    """Send one prompt to the brain. Returns a dict:
      status: "ok" | "error" | "unavailable" | "timeout" | "refused"
      text:   the reply text (empty unless status == "ok")
      reason: why it is not ok (empty when ok)
    Never raises."""
    if not isinstance(prompt, str) or not prompt.strip():
        return {"status": "refused", "text": "", "reason": "empty prompt"}
    if len(prompt) > MAX_PROMPT_CHARS:
        return {"status": "refused", "text": "",
                "reason": "prompt over %d characters" % MAX_PROMPT_CHARS}
    binary = find_claude()
    if not binary:
        _log(purpose, prompt, "unavailable", 0, True, "claude not on PATH")
        return {"status": "unavailable", "text": "",
                "reason": "claude is not on PATH; install Claude Code and run /login"}
    BRAIN_CWD.mkdir(parents=True, exist_ok=True)
    args = [binary, "-p", "--output-format", "json", "--no-session-persistence",
            "--strict-mcp-config", "--tools", ""]
    if model:
        args += ["--model", model]
    t0 = time.time()
    try:
        proc = subprocess.run(args, input=prompt, capture_output=True, text=True,
                              cwd=str(BRAIN_CWD), env=child_env(),
                              timeout=timeout_s)
    except subprocess.TimeoutExpired:
        ms = int((time.time() - t0) * 1000)
        _log(purpose, prompt, "timeout", ms, True, "no reply in %ss" % timeout_s)
        return {"status": "timeout", "text": "",
                "reason": "the brain gave no reply within %ss" % timeout_s}
    except OSError as exc:
        _log(purpose, prompt, "error", 0, True, str(exc))
        return {"status": "error", "text": "", "reason": "could not start claude: %s" % exc}
    ms = int((time.time() - t0) * 1000)
    result = _parse_result(proc.stdout or "")
    if result is None:
        reason = ("claude exited %s without a result: %s"
                  % (proc.returncode, (proc.stderr or proc.stdout or "")[-300:].strip()))
        _log(purpose, prompt, "error", ms, True, reason)
        return {"status": "error", "text": "", "reason": reason}
    if result.get("is_error") or proc.returncode != 0:
        reason = "claude reported an error: %s" % str(result.get("result", ""))[:200]
        _log(purpose, prompt, "error", ms, True, reason)
        return {"status": "error", "text": "", "reason": reason}
    text = str(result.get("result") or "")
    _log(purpose, prompt, "ok", ms, False)
    return {"status": "ok", "text": text, "reason": "",
            "duration_ms": ms, "session_id": result.get("session_id", "")}


def extract_json_object(text):
    """The first JSON object in a reply (the reply may wrap it in a code fence).
    Returns the parsed dict, or None. Never guesses a partial object."""
    if not isinstance(text, str):
        return None
    start = text.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[start:i + 1])
                    except ValueError:
                        break
                    return obj if isinstance(obj, dict) else None
        start = text.find("{", start + 1)
    return None
