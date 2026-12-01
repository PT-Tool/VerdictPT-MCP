"""Unit tests for the headless Claude Code backend (strix.claude_code).

Pure tests only: no `claude` binary, no subprocess, no network, no
sandbox. Subprocess behaviour is covered by the dry-run plan
(DRY-RUN-PLAN.md), on the user's own machine.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from strix.claude_code.auth import (
    claude_model_id,
    is_claude_code_model,
    resolve_claude_auth,
)
from strix.claude_code.envelope import (
    ENVELOPE_KINDS,
    apply_envelopes,
    extract_envelopes,
)
from strix.claude_code.models import resolve_model_for_agent
from strix.claude_code.resume import ClaudeResumeStore, ResumeRecord, load_resume_store
from strix.claude_code.runner import (
    parse_stream_json_lines,
    resolve_launch_target,
    run_claude,
)
from strix.claude_code.sandbox_bash import (
    BashResult,
    _as_exit_code,
    _cap_output,
    _decode_output,
    build_container_command,
    forwarded_env,
    path_mappings_from_scan,
    translate_argv_paths,
    translate_host_path,
    validate_bash_request,
)
from strix.claude_code.sandbox_bash_shim import parse_shim_argv
from strix.claude_code.tools import (
    CLAUDE_PHASE_TOOLS,
    claude_select_tools,
    claude_tools_for_phase,
    claude_tools_for_strix_tools,
)
from strix.claude_code.usage import build_claude_usage, record_claude_usage
from strix.core.agents import AgentCoordinator


class _Tool:
    def __init__(self, name: str) -> None:
        self.name = name


# --- auth: model selection -------------------------------------------------


def test_is_claude_code_model() -> None:
    assert is_claude_code_model("claude-code/sonnet")
    assert is_claude_code_model("Claude-Code/opus")
    assert is_claude_code_model("claude-code/claude-sonnet-4-6")
    assert not is_claude_code_model("openai/gpt-5")
    assert not is_claude_code_model("chatgpt/gpt-5.4")
    assert not is_claude_code_model(None)
    assert not is_claude_code_model("")


def test_claude_model_id_short_names() -> None:
    assert claude_model_id("claude-code/sonnet") == "claude-sonnet-5-5"
    assert claude_model_id("claude-code/opus") == "claude-opus-5-5"
    assert claude_model_id("claude-code/haiku") == "claude-haiku-4-5"


def test_claude_model_id_passthrough() -> None:
    assert claude_model_id("claude-code/claude-sonnet-4-6") == "claude-sonnet-4-6"


def test_resolve_claude_auth_setup_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # `claude setup-token` on the user's own headless box: the same
    # subscription login, not a different credential.
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "subscription-token")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)  # no ~/.claude here
    auth = resolve_claude_auth()
    assert auth.mode == "subscription"
    assert auth.source == "CLAUDE_CODE_OAUTH_TOKEN"


def test_resolve_claude_auth_no_login_fails_cleanly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # No subscription login anywhere: fail with a message saying to log
    # in. There is no fallback.
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)  # no ~/.claude here
    with pytest.raises(RuntimeError, match="log in with `claude`"):
        resolve_claude_auth()


def test_resolve_claude_auth_saved_login(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Saved login present (file exists; content is never read).
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / ".credentials.json").write_text("{}")
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    auth = resolve_claude_auth()
    assert auth.mode == "subscription"
    assert auth.source == "~/.claude/.credentials.json"


# --- runner: stream-json parsing -------------------------------------------


def test_parse_stream_json_lines_pong() -> None:
    lines = [
        '{"type": "system", "subtype": "init"}',
        (
            '{"type": "stream_event", "event": {"type": "content_block_delta", '
            '"delta": {"type": "text_delta", "text": "po"}}}'
        ),
        (
            '{"type": "stream_event", "event": {"type": "content_block_delta", '
            '"delta": {"type": "text_delta", "text": "ng"}}}'
        ),
        (
            '{"type": "result", "result": "pong", "is_error": false, '
            '"total_cost_usd": 0.001, "duration_ms": 1600, "session_id": "abc", '
            '"usage": {"input_tokens": 10, "output_tokens": 2}}'
        ),
        "not json at all",
        "",
    ]
    text_parts, result = parse_stream_json_lines(lines)
    assert "".join(text_parts) == "pong"
    assert result is not None
    assert result["session_id"] == "abc"
    assert result["usage"]["input_tokens"] == 10


def test_parse_stream_json_lines_no_result() -> None:
    text_parts, result = parse_stream_json_lines(['{"type": "system"}'])
    assert text_parts == []
    assert result is None


def test_resolve_launch_target_passthrough_posix(tmp_path: Path) -> None:
    binary = str(tmp_path / "claude")
    command, args = resolve_launch_target(binary, ["-p"])
    assert (command, args) == (binary, ["-p"])


# --- tools: allow-lists ------------------------------------------------------


def test_phase_tools_never_include_dangerous_tools() -> None:
    # Bash is not forbidden outright — it is gated on the sandbox broker
    # (see test_claude_tools_for_phase_bash_only_when_available).
    forbidden = {"Task", "Monitor", "DesignSync", "Write", "Edit", "MultiEdit"}
    for phase, tools in CLAUDE_PHASE_TOOLS.items():
        assert not (set(tools) & forbidden), phase
        assert "Bash" not in tools, phase
        assert tools == tuple(claude_tools_for_phase(phase))


def test_claude_tools_for_phase_bash_only_when_available() -> None:
    assert "Bash" not in claude_tools_for_phase("exploit")
    assert "Bash" not in claude_tools_for_phase("recon")
    exploit = claude_tools_for_phase("exploit", bash_available=True)
    assert exploit == [*CLAUDE_PHASE_TOOLS["exploit"], "Bash"]
    # Even the read-only fallback gains Bash when the broker is up.
    assert "Bash" in claude_tools_for_phase("no-such-phase", bash_available=True)


def test_unknown_phase_is_read_only() -> None:
    assert claude_tools_for_phase("no-such-phase") == ["Read", "Glob", "Grep"]


def test_claude_tools_for_strix_tools_mapping() -> None:
    tools = [
        _Tool("think"),
        _Tool("web_search"),
        _Tool("web_get_contents"),
        _Tool("create_vulnerability_report"),
        _Tool("view_agent_graph"),
        _Tool("call_mcp"),
        _Tool("wait_for_user"),
        _Tool("finish_scan"),
    ]
    claude, backend = claude_tools_for_strix_tools(tools)
    assert claude == ["Read", "Glob", "Grep", "WebSearch", "WebFetch"]
    assert "create_vulnerability_report" in backend
    assert "view_agent_graph" in backend
    assert "finish_scan" in backend
    # MCP and wait_for_user are backend envelope steps, not --tools.
    assert "call_mcp" in backend
    assert "wait_for_user" in backend
    assert "call_mcp" not in claude
    assert "wait_for_user" not in claude


def test_claude_select_tools_keeps_mcp_and_rest() -> None:
    # Nothing is dropped from the agent object anymore: MCP tools are
    # backend envelope steps, so the hook keeps every tool it is given.
    tools = [_Tool("web_search"), _Tool("call_mcp"), _Tool("list_mcps"), _Tool("think")]
    selected = claude_select_tools()(is_root=True, skills=[], tools=tools)
    assert [t.name for t in selected] == ["web_search", "call_mcp", "list_mcps", "think"]


def test_claude_select_tools_applies_caller_first() -> None:
    # The hook signature is (is_root, skills, tools) and the hook calls
    # this double by keyword, so is_root/skills cannot be renamed away.
    def only_web(
        *,
        is_root: bool,  # noqa: ARG001
        skills: list[str],  # noqa: ARG001
        tools: list[_Tool],
    ) -> list[_Tool]:
        return [t for t in tools if t.name == "web_search"]

    tools = [_Tool("web_search"), _Tool("think")]
    selected = claude_select_tools(only_web)(is_root=False, skills=[], tools=tools)
    assert [t.name for t in selected] == ["web_search"]


# --- envelope: parsing -------------------------------------------------------


def test_extract_envelopes_valid() -> None:
    payload = {"title": "XSS", "success": True}
    text = (
        "working notes\n"
        f'<<strix-vulnerability version="1">{json.dumps(payload)}</strix-vulnerability>\n'
        "more notes"
    )
    found = extract_envelopes(text)
    assert len(found) == 1
    assert found[0].kind == "vulnerability"
    assert found[0].valid
    assert found[0].payload == payload


def test_extract_envelopes_bad_version_and_bad_json() -> None:
    text = (
        '<<strix-vulnerability version="2">{"title": "x"}</strix-vulnerability>\n'
        '<<strix-agent-finish version="1">{not json</strix-agent-finish>\n'
        '<<strix-nope version="1">{}</strix-nope>\n'
    )
    found = extract_envelopes(text)
    assert len(found) == 2  # unknown markers are not envelopes at all
    assert all(not e.valid for e in found)
    assert "version" in (found[0].error or "")
    assert "not valid JSON" in (found[1].error or "")


def test_extract_envelopes_lifecycle_kinds_known() -> None:
    assert ENVELOPE_KINDS["agent_finish"] == "strix-agent-finish"
    assert ENVELOPE_KINDS["finish_scan"] == "strix-finish-scan"
    assert ENVELOPE_KINDS["create_agent"] == "strix-create-agent"


def test_extract_envelopes_empty_text() -> None:
    assert extract_envelopes("") == []
    assert extract_envelopes("no envelopes here") == []


# --- runner: missing binary --------------------------------------------------


@pytest.mark.asyncio
async def test_run_claude_requires_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.claude_code.runner.find_claude", lambda: "/usr/bin/claude")
    with pytest.raises(ValueError, match="non-empty --tools allow-list"):
        await run_claude("hi", tools=[])


# --- envelope: MCP + wait-for-user kinds ------------------------------------


def test_extract_envelopes_mcp_and_wait_kinds_known() -> None:
    assert ENVELOPE_KINDS["list_mcps"] == "strix-list-mcps"
    assert ENVELOPE_KINDS["search_mcp_tools"] == "strix-search-mcp-tools"
    assert ENVELOPE_KINDS["get_mcp_tool_schema"] == "strix-get-mcp-tool-schema"
    assert ENVELOPE_KINDS["describe_mcp"] == "strix-describe-mcp"
    assert ENVELOPE_KINDS["call_mcp"] == "strix-call-mcp"
    assert ENVELOPE_KINDS["wait_for_user"] == "strix-wait-for-user"


def test_extract_envelopes_mcp_call() -> None:
    payload = {"connection": "nuclei", "tool": "scan", "arguments": {"target": "x"}}
    text = f'<<strix-call-mcp version="1">{json.dumps(payload)}</strix-call-mcp>'
    found = extract_envelopes(text)
    assert len(found) == 1
    assert found[0].kind == "call_mcp"
    assert found[0].valid
    assert found[0].payload == payload


@pytest.mark.asyncio
async def test_apply_mcp_envelope_missing_tool_rejected() -> None:
    # Validation fails before any registry is touched: no MCP server,
    # no subprocess, no network.
    coordinator = AgentCoordinator()
    envelopes = extract_envelopes(
        '<<strix-call-mcp version="1">{"connection": "nuclei"}</strix-call-mcp>'
    )
    outcomes = await apply_envelopes(
        envelopes,
        agent_id="root-1",
        agent_name="Root Agent",
        is_root=True,
        coordinator=coordinator,
        context={},
    )
    assert len(outcomes) == 1
    assert not outcomes[0].success
    assert "needs a 'tool' name" in outcomes[0].summary


@pytest.mark.asyncio
async def test_apply_mcp_envelope_missing_connection_rejected() -> None:
    coordinator = AgentCoordinator()
    envelopes = extract_envelopes(
        '<<strix-search-mcp-tools version="1">{"query": "scan"}</strix-search-mcp-tools>'
    )
    outcomes = await apply_envelopes(
        envelopes,
        agent_id="root-1",
        agent_name="Root Agent",
        is_root=True,
        coordinator=coordinator,
        context={},
    )
    assert len(outcomes) == 1
    assert not outcomes[0].success
    assert "needs a non-empty 'connection'" in outcomes[0].summary


@pytest.mark.asyncio
async def test_apply_wait_for_user_refused_when_non_interactive() -> None:
    # The real wait_for_user tool, in a non-interactive run: the agent
    # is refused exactly like the SDK tool, and the loop learns that
    # from the outcome instead of parking.
    coordinator = AgentCoordinator()
    envelopes = extract_envelopes('<<strix-wait-for-user version="1">{}</strix-wait-for-user>')
    assert len(envelopes) == 1 and envelopes[0].valid
    outcomes = await apply_envelopes(
        envelopes,
        agent_id="root-1",
        agent_name="Root Agent",
        is_root=True,
        coordinator=coordinator,
        context={
            "interactive": False,
            "coordinator": coordinator,
            "agent_id": "root-1",
        },
    )
    assert len(outcomes) == 1
    assert outcomes[0].kind == "wait_for_user"
    assert not outcomes[0].success
    assert "refused" in outcomes[0].summary


# --- sandbox Bash: pure helpers ---------------------------------------------


def test_translate_host_path() -> None:
    mappings = [("/home/user/repo", "/workspace")]
    assert translate_host_path("/home/user/repo/src/a.py", mappings) == "/workspace/src/a.py"
    assert translate_host_path("/home/user/repo", mappings) == "/workspace"
    assert translate_host_path("/etc/passwd", mappings) == "/etc/passwd"
    assert translate_host_path("relative/path", mappings) == "relative/path"
    assert translate_host_path("", mappings) == ""


def test_translate_host_path_longest_prefix_wins() -> None:
    mappings = [("/home/user", "/ws1"), ("/home/user/repo", "/ws2")]
    assert translate_host_path("/home/user/repo/x", mappings) == "/ws2/x"
    assert translate_host_path("/home/user/other", mappings) == "/ws1/other"


def test_translate_argv_paths() -> None:
    mappings = [("/home/user/repo", "/workspace")]
    assert translate_argv_paths(["ls", "/home/user/repo/a.py", "rel/path"], mappings) == [
        "ls",
        "/workspace/a.py",
        "rel/path",
    ]


def test_forwarded_env_allow_list() -> None:
    env = {"TERM": "xterm", "PATH": "/usr/bin", "LANG": "en_US.UTF-8", "FOO": "bar"}
    assert forwarded_env(env) == {"TERM": "xterm", "LANG": "en_US.UTF-8"}


def test_build_container_command_c_command() -> None:
    assert build_container_command(
        command="ls -la", extra_args=[], argv=[], container_cwd="/workspace", env={}
    ) == ["bash", "-c", "cd /workspace && ls -la", "strix-sandbox-bash"]
    assert build_container_command(
        command="echo hi",
        extra_args=["$0", "a b"],
        argv=[],
        container_cwd="/workspace",
        env={"TERM": "xterm", "LANG": "en_US.UTF-8"},
    ) == [
        "env",
        "LANG=en_US.UTF-8",
        "TERM=xterm",
        "bash",
        "-c",
        "cd /workspace && echo hi",
        "strix-sandbox-bash",
        "$0",
        "a b",
    ]


def test_build_container_command_stdin_and_argv(tmp_path: Path) -> None:
    stdin_path = str(tmp_path / "stdin-1")
    assert build_container_command(
        command="cat",
        extra_args=[],
        argv=[],
        container_cwd="/workspace",
        env={},
        stdin_path=stdin_path,
    ) == ["bash", "-c", f"cd /workspace && cat < {stdin_path}", "strix-sandbox-bash"]
    assert build_container_command(
        command=None,
        extra_args=[],
        argv=["script.sh", "arg 1"],
        container_cwd="/workspace",
        env={},
    ) == ["bash", "-c", "cd /workspace && exec bash script.sh 'arg 1'"]
    assert build_container_command(
        command=None, extra_args=[], argv=[], container_cwd="/workspace", env={}
    ) == ["bash", "-c", "cd /workspace && exec bash"]


def test_validate_bash_request() -> None:
    req = validate_bash_request({"command": "ls"})
    assert req.command == "ls"
    assert req.timeout_s == 120.0
    assert req.env == {}
    # Timeouts are clamped: never below 1s, never above 600s.
    assert validate_bash_request({"command": "ls", "timeout_s": 9999}).timeout_s == 600.0
    assert validate_bash_request({"command": "ls", "timeout_s": 0}).timeout_s == 1.0
    # stdin round-trips as base64; env is re-filtered to the allow-list.
    req = validate_bash_request(
        {
            "command": "cat",
            "stdin_b64": base64.b64encode(b"hello").decode("ascii"),
            "env": {"PATH": "/usr/bin", "TERM": "xterm"},
        }
    )
    assert req.stdin_bytes == b"hello"
    assert req.env == {"TERM": "xterm"}


def test_validate_bash_request_rejects_malformed() -> None:
    with pytest.raises(ValueError, match="neither a -c command nor argv"):
        validate_bash_request({})
    with pytest.raises(ValueError, match="must be a JSON object"):
        validate_bash_request("ls")
    with pytest.raises(ValueError, match="not valid base64"):
        validate_bash_request({"command": "ls", "stdin_b64": "!!!"})
    with pytest.raises(ValueError, match="must be a list of strings"):
        validate_bash_request({"argv": ["ok", 1]})
    with pytest.raises(ValueError, match="must be an object of strings"):
        validate_bash_request({"command": "ls", "env": {"TERM": 1}})


def test_path_mappings_from_scan() -> None:
    mappings = path_mappings_from_scan(
        {"workspace_mount": "/home/u/repo", "workspace_subdir": "app"},
        [{"source_path": "/home/u/other", "workspace_subdir": "other"}],
    )
    assert mappings == [
        ("/home/u/repo", "/workspace/app"),
        ("/home/u/other", "/workspace/other"),
    ]
    # A source mounted twice maps once; no mount means no mappings.
    mappings = path_mappings_from_scan(
        {"workspace_mount": "/home/u/repo"},
        [{"source_path": "/home/u/repo", "workspace_subdir": None}],
    )
    assert mappings == [("/home/u/repo", "/workspace")]
    assert path_mappings_from_scan({}, None) == []


def test_bash_result_and_output_helpers() -> None:
    result = BashResult(stdout="out", stderr="err", exit_code=3, note="n")
    assert result.to_response() == {
        "stdout": "out",
        "stderr": "err",
        "exit_code": 3,
        "timed_out": False,
        "note": "n",
    }
    assert _decode_output(b"hi") == "hi"
    assert _decode_output("hi") == "hi"
    assert _decode_output(None) == ""
    assert isinstance(_decode_output(b"\xff"), str)
    assert _cap_output("short") == ("short", None)
    capped, note = _cap_output("x" * 300_000)
    assert note is not None and "truncated" in note
    assert len(capped.encode("utf-8")) <= 256 * 1024
    assert _as_exit_code(0) == 0
    assert _as_exit_code(3) == 3
    assert _as_exit_code("x") == 1
    assert _as_exit_code(value=True) == 1
    assert _as_exit_code(None) == 1


# --- sandbox Bash shim: argv parsing ----------------------------------------


def test_parse_shim_argv_c_command() -> None:
    assert parse_shim_argv(["-c", "ls -la"]) == {
        "command": "ls -la",
        "extra_args": [],
        "argv": [],
        "login": False,
    }
    # -l/--login is skipped; args after the command become $0, $1, ...
    assert parse_shim_argv(["-l", "-c", "pwd", "extra"]) == {
        "command": "pwd",
        "extra_args": ["extra"],
        "argv": [],
        "login": True,
    }
    assert parse_shim_argv(["--login", "-c", "id"])["login"] is True


def test_parse_shim_argv_non_c_passthrough() -> None:
    assert parse_shim_argv(["script.sh", "a"]) == {
        "command": None,
        "extra_args": [],
        "argv": ["script.sh", "a"],
        "login": False,
    }


def test_parse_shim_argv_rejects_empty_and_interactive() -> None:
    with pytest.raises(ValueError, match="no command given"):
        parse_shim_argv([])
    with pytest.raises(ValueError, match="no command given"):
        parse_shim_argv(["-l"])
    with pytest.raises(ValueError, match="interactive bash is not supported"):
        parse_shim_argv(["-i", "-c", "x"])
    with pytest.raises(ValueError, match="no command string"):
        parse_shim_argv(["-c"])


# --- models: per-agent resolution -------------------------------------------


def _clear_model_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "STRIX_CLAUDE_MODELS",
        "STRIX_CLAUDE_MODEL_ROOT",
        "STRIX_CLAUDE_MODEL_CHILD",
        "STRIX_CLAUDE_MODEL_SKILL_XSS",
        "STRIX_CLAUDE_MODEL_SKILL_SQLI",
    ):
        monkeypatch.delenv(name, raising=False)


def test_resolve_model_default(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_model_env(monkeypatch)
    assert (
        resolve_model_for_agent(is_root=True, skills=[], default="claude-code/sonnet")
        == "claude-sonnet-5-5"
    )
    assert resolve_model_for_agent(is_root=False, skills=[], default=None) is None


def test_resolve_model_overrides_root_child_skill(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_model_env(monkeypatch)
    overrides = {"root": "opus", "child": "haiku", "skill:xss": "sonnet"}
    assert (
        resolve_model_for_agent(
            is_root=True,
            skills=["xss"],
            default="claude-code/haiku",
            overrides=overrides,
        )
        == "claude-opus-5-5"
    )
    assert (
        resolve_model_for_agent(
            is_root=False,
            skills=["xss"],
            default="claude-code/haiku",
            overrides=overrides,
        )
        == "claude-haiku-4-5"
    )
    # A skill override wins over the child default, first skill wins.
    assert (
        resolve_model_for_agent(
            is_root=False,
            skills=["xss", "sqli"],
            default="claude-code/haiku",
            overrides={"skill:sqli": "opus", "skill:xss": "sonnet"},
        )
        == "claude-sonnet-5-5"
    )
    # The root ignores a child override; an empty override is ignored.
    assert (
        resolve_model_for_agent(
            is_root=True,
            skills=[],
            default="claude-code/sonnet",
            overrides={"child": "opus"},
        )
        == "claude-sonnet-5-5"
    )
    assert (
        resolve_model_for_agent(
            is_root=True,
            skills=[],
            default="claude-code/sonnet",
            overrides={"root": "  "},
        )
        == "claude-sonnet-5-5"
    )


def test_resolve_model_env_json(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_model_env(monkeypatch)
    monkeypatch.setenv("STRIX_CLAUDE_MODELS", '{"root": "claude-code/opus"}')
    assert (
        resolve_model_for_agent(is_root=True, skills=[], default="claude-code/sonnet")
        == "claude-opus-5-5"
    )
    # Bad JSON and non-object JSON are ignored, never fatal.
    monkeypatch.setenv("STRIX_CLAUDE_MODELS", "{not json")
    assert (
        resolve_model_for_agent(is_root=True, skills=[], default="claude-code/sonnet")
        == "claude-sonnet-5-5"
    )
    monkeypatch.setenv("STRIX_CLAUDE_MODELS", '["opus"]')
    assert (
        resolve_model_for_agent(is_root=True, skills=[], default="claude-code/sonnet")
        == "claude-sonnet-5-5"
    )


def test_resolve_model_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_model_env(monkeypatch)
    monkeypatch.setenv("STRIX_CLAUDE_MODEL_CHILD", "haiku")
    assert (
        resolve_model_for_agent(is_root=False, skills=[], default="claude-code/sonnet")
        == "claude-haiku-4-5"
    )
    monkeypatch.setenv("STRIX_CLAUDE_MODEL_SKILL_XSS", "opus")
    assert (
        resolve_model_for_agent(is_root=False, skills=["xss"], default="claude-code/sonnet")
        == "claude-opus-5-5"
    )
    # An empty env var is ignored.
    monkeypatch.setenv("STRIX_CLAUDE_MODEL_ROOT", "")
    assert (
        resolve_model_for_agent(is_root=True, skills=[], default="claude-code/sonnet")
        == "claude-sonnet-5-5"
    )


def test_resolve_model_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_model_env(monkeypatch)
    monkeypatch.setenv("STRIX_CLAUDE_MODELS", '{"root": "claude-code/haiku"}')
    monkeypatch.setenv("STRIX_CLAUDE_MODEL_ROOT", "claude-code/sonnet")
    # Explicit overrides beat env JSON, which beats single env vars.
    assert (
        resolve_model_for_agent(
            is_root=True, skills=[], default="claude-code/sonnet", overrides={"root": "opus"}
        )
        == "claude-opus-5-5"
    )
    assert (
        resolve_model_for_agent(is_root=True, skills=[], default="claude-code/sonnet")
        == "claude-haiku-4-5"
    )


# --- resume: store round-trip ------------------------------------------------


def test_resume_record_round_trip() -> None:
    rec = ResumeRecord(
        agent_id="a1",
        name="Root",
        task="scan",
        skills=["xss"],
        is_root=True,
        session_id="s1",
        spawns=3,
        total_cost_usd=1.25,
        findings_filed=["f1"],
    )
    assert ResumeRecord.from_dict("a1", rec.to_dict()) == rec


def test_resume_record_from_dict_tolerates_junk() -> None:
    rec = ResumeRecord.from_dict("x", {"skills": [1, "xss"], "spawns": "3"})
    assert rec.skills == ["xss"]
    assert rec.spawns == 3
    assert rec.phase == "recon"
    assert rec.session_id is None


def test_resume_store_round_trip(tmp_path: Path) -> None:
    store = load_resume_store(tmp_path)
    assert store.get("root") is None
    assert store.load() == {}
    store.record(
        ResumeRecord(
            agent_id="root",
            name="Root Agent",
            task="t",
            is_root=True,
            session_id="sess-1",
            spawns=2,
            total_cost_usd=0.5,
        )
    )
    assert (tmp_path / "claude_resume.json").exists()
    reopened = load_resume_store(tmp_path)
    rec = reopened.get("root")
    assert rec is not None
    assert rec.session_id == "sess-1"
    assert rec.spawns == 2
    assert rec.total_cost_usd == 0.5
    assert rec.is_root


def test_resume_store_corrupt_file_loads_empty(tmp_path: Path) -> None:
    (tmp_path / "claude_resume.json").write_text("{not json")
    store = load_resume_store(tmp_path)
    assert store.get("anything") is None


def test_resume_store_is_a_claude_resume_store(tmp_path: Path) -> None:
    assert isinstance(load_resume_store(tmp_path), ClaudeResumeStore)


# --- usage: run.json cost sink ------------------------------------------------


class _FakeReportState:
    def __init__(self) -> None:
        self.costs: list[float] = []
        self.usages: list[dict] = []
        self.saved = 0

    def record_observed_llm_cost(self, cost: float) -> None:
        self.costs.append(cost)

    def record_sdk_usage(self, **kwargs: object) -> None:
        self.usages.append(dict(kwargs))

    def save_run_data(self) -> None:
        self.saved += 1


def test_build_claude_usage() -> None:
    usage = build_claude_usage({"input_tokens": 10, "output_tokens": 2})
    assert usage is not None
    assert usage.requests == 1
    assert usage.input_tokens == 10
    assert usage.output_tokens == 2
    assert usage.total_tokens == 12
    # Missing output tokens default to zero.
    usage = build_claude_usage({"input_tokens": 5})
    assert usage is not None and usage.total_tokens == 5
    assert build_claude_usage({}) is None
    assert build_claude_usage(None) is None
    assert build_claude_usage("x") is None
    assert build_claude_usage({"input_tokens": "10"}) is None


def test_record_claude_usage_cost_and_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    state = _FakeReportState()
    monkeypatch.setattr("strix.report.state.get_global_report_state", lambda: state)
    record_claude_usage(
        agent_id="a1",
        agent_name="Root",
        cost_usd=0.5,
        usage={"input_tokens": 10, "output_tokens": 2},
        model="claude-sonnet-5-5",
    )
    assert state.costs == [0.5]
    assert len(state.usages) == 1
    assert state.usages[0]["agent_id"] == "a1"
    assert state.usages[0]["model"] == "claude-sonnet-5-5"


def test_record_claude_usage_cost_only_saves(monkeypatch: pytest.MonkeyPatch) -> None:
    state = _FakeReportState()
    monkeypatch.setattr("strix.report.state.get_global_report_state", lambda: state)
    record_claude_usage(agent_id="a1", cost_usd=0.25, usage=None)
    assert state.costs == [0.25]
    assert state.usages == []
    assert state.saved == 1  # cost still persisted without token usage


def test_record_claude_usage_no_state_is_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.report.state.get_global_report_state", lambda: None)
    # No report state (e.g. a loop run outside run_strix_scan): no raise.
    record_claude_usage(agent_id="a1", cost_usd=1.0, usage={"input_tokens": 1})


def test_record_claude_usage_zero_cost_not_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _FakeReportState()
    monkeypatch.setattr("strix.report.state.get_global_report_state", lambda: state)
    record_claude_usage(agent_id="a1", cost_usd=0.0, usage=None)
    assert state.costs == []
