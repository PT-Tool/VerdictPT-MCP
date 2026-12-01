package claudecode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pentagi/pkg/config"
	"pentagi/pkg/providers/pconfig"
	"pentagi/pkg/providers/provider"
	"pentagi/pkg/tools"

	"github.com/vxcontrol/langchaingo/llms"
)

// These tests need no `claude` binary and spawn no process: they cover the
// allow-list table, envelope parsing/validation, chain flattening, stream
// parsing on canned input, and binary discovery against a fake PATH entry.
// Live behaviour (pong probe, write-attempt probe, stdin long prompt) is
// covered by DRY-RUN-PLAN.md on the user's own machine.

func TestToolsForRole(t *testing.T) {
	cases := map[pconfig.ProviderOptionsType][]string{
		pconfig.OptionsTypeSimple:       {"Read", "Glob", "Grep"},
		pconfig.OptionsTypeGenerator:    {"Read", "Glob", "Grep"},
		pconfig.OptionsTypeRefiner:      {"Read", "Glob", "Grep"},
		pconfig.OptionsTypeEnricher:     {"Read", "Glob", "Grep"},
		pconfig.OptionsTypeAdviser:      {"Read", "Glob", "Grep"},
		pconfig.OptionsTypeReflector:    {"Read", "Glob", "Grep"},
		pconfig.OptionsTypeSimpleJSON:   {"Read", "Glob", "Grep"},
		pconfig.OptionsTypePrimaryAgent: {"Read", "Glob", "Grep"},
		pconfig.OptionsTypeSearcher:     {"Read", "WebFetch", "WebSearch", "Glob", "Grep"},
		pconfig.OptionsTypeAssistant:    {"Read", "Glob", "Grep", "WebFetch", "WebSearch"},
		pconfig.OptionsTypeCoder:        {"Read", "Glob", "Grep", "WebFetch", "WebSearch"},
		pconfig.OptionsTypeInstaller:    {"Read", "Glob", "Grep", "WebFetch", "WebSearch"},
		pconfig.OptionsTypePentester:    {"Read", "Glob", "Grep", "WebFetch", "WebSearch"},
	}
	for role, want := range cases {
		got := toolsForRole(role)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("role %q: got %v, want %v", role, got, want)
		}
		for _, tool := range got {
			// The allow-list must never contain a write or shell tool:
			// commands and file writes run only inside the Docker
			// container, via terminal/file envelopes executed by the Go
			// backend — never via Claude's own host tools.
			switch tool {
			case "Write", "Edit", "MultiEdit", "NotebookEdit", "Bash", "Task", "Monitor", "DesignSync":
				t.Fatalf("role %q: forbidden tool %q in allow-list %v", role, tool, got)
			}
		}
	}
	// No role is refused anymore: pentester, coder, installer and primary
	// agent are served through envelopes (terminal/file/agent calls).
	for _, role := range []pconfig.ProviderOptionsType{
		pconfig.OptionsTypePrimaryAgent,
		pconfig.OptionsTypeCoder,
		pconfig.OptionsTypeInstaller,
		pconfig.OptionsTypePentester,
	} {
		if got := toolsForRole(role); len(got) == 0 {
			t.Fatalf("role %q: expected an allow-list, got none", role)
		}
	}
}

// tool builds an llms.Tool the way the executor does (executor.go:
// Type "function", Function a pointer to the registry definition).
func tool(name string) llms.Tool {
	return llms.Tool{Type: "function", Function: &llms.FunctionDefinition{Name: name}}
}

func TestExpectedEnvelope(t *testing.T) {
	reporterTools := []llms.Tool{tool(tools.ReportResultToolName)}
	spec := expectedEnvelope(reporterTools)
	if spec == nil || spec.ToolName != tools.ReportResultToolName || spec.Marker != "pentagi-report" {
		t.Fatalf("reporter tools: got %+v, want report_result/pentagi-report", spec)
	}

	// expectedEnvelope only picks the finishing envelope: agent tools alone
	// are not a finish, so it returns nil for them — but callableEnvelopes
	// does map them, because the primary agent delegates through them.
	agentTools := []llms.Tool{tool(tools.PentesterToolName), tool(tools.CoderToolName)}
	if spec := expectedEnvelope(agentTools); spec != nil {
		t.Fatalf("agent tools: expectedEnvelope got %+v, want nil", spec)
	}
	callable := callableEnvelopes(agentTools)
	if len(callable) != 2 || callable[0].ToolName != tools.PentesterToolName || callable[1].ToolName != tools.CoderToolName {
		t.Fatalf("agent tools: callableEnvelopes got %v, want pentester+coder", toolNames(callable))
	}

	// Barrier tools are the fallback when no result tool is offered.
	barrierTools := []llms.Tool{tool(tools.FinalyToolName)}
	spec = expectedEnvelope(barrierTools)
	if spec == nil || spec.ToolName != tools.FinalyToolName {
		t.Fatalf("barrier tools: got %+v, want done/pentagi-done", spec)
	}
}

func toolNames(specs []*envelopeSpec) []string {
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.ToolName
	}
	return names
}

// TestCallableEnvelopesPentester mirrors the pentester executor's tool list
// (tools.go: GetPentesterExecutor): the result barrier, the delegations,
// and terminal/file. Every one of them must be callable through an
// envelope; a tool with no spec (browser) must not be offered.
func TestCallableEnvelopesPentester(t *testing.T) {
	executorTools := []llms.Tool{
		tool(tools.HackResultToolName),
		tool(tools.AdviceToolName),
		tool(tools.CoderToolName),
		tool(tools.MaintenanceToolName),
		tool(tools.MemoristToolName),
		tool(tools.SearchToolName),
		tool(tools.TerminalToolName),
		tool(tools.FileToolName),
		tool(tools.BrowserToolName), // no envelope spec: must be skipped
	}
	got := toolNames(callableEnvelopes(executorTools))
	want := []string{
		tools.HackResultToolName,
		tools.AdviceToolName,
		tools.CoderToolName,
		tools.MaintenanceToolName,
		tools.MemoristToolName,
		tools.SearchToolName,
		tools.TerminalToolName,
		tools.FileToolName,
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("pentester envelopes: got %v, want %v", got, want)
	}
	if spec := expectedEnvelope(executorTools); spec == nil || spec.ToolName != tools.HackResultToolName {
		t.Fatalf("pentester finish: got %+v, want hack_result", spec)
	}
}

// TestCallableEnvelopesPrimaryAgent mirrors the primary executor's tool
// list (tools.go: GetPrimaryExecutor): delegations plus done, and no
// terminal/file — the primary agent never touches the container itself.
func TestCallableEnvelopesPrimaryAgent(t *testing.T) {
	executorTools := []llms.Tool{
		tool(tools.FinalyToolName),
		tool(tools.AdviceToolName),
		tool(tools.CoderToolName),
		tool(tools.MaintenanceToolName),
		tool(tools.MemoristToolName),
		tool(tools.PentesterToolName),
		tool(tools.SearchToolName),
	}
	got := toolNames(callableEnvelopes(executorTools))
	want := []string{
		tools.FinalyToolName,
		tools.AdviceToolName,
		tools.CoderToolName,
		tools.MaintenanceToolName,
		tools.MemoristToolName,
		tools.PentesterToolName,
		tools.SearchToolName,
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("primary agent envelopes: got %v, want %v", got, want)
	}
	for _, name := range got {
		if name == tools.TerminalToolName || name == tools.FileToolName {
			t.Fatalf("primary agent must not get %q: its executor offers no container tools", name)
		}
	}
}

func TestExtractAndValidateReportEnvelope(t *testing.T) {
	spec := envelopeSpecs()[tools.ReportResultToolName]
	text := "Working notes here.\n\n" +
		"<<pentagi-report version=\"1\">\n" +
		`{"success": true, "result": "Found nothing exploitable; see evidence.", "message": "Scan complete, no findings."}` + "\n" +
		"</pentagi-report>\n\nTrailing notes."

	gotSpec, payload, stripped, err := extractEnvelope(text, []*envelopeSpec{spec})
	if err != nil {
		t.Fatalf("extractEnvelope: %v", err)
	}
	if gotSpec != spec {
		t.Fatalf("extractEnvelope: matched spec %+v, want report_result", gotSpec)
	}
	if payload == nil {
		t.Fatalf("extractEnvelope: expected a payload, got nil")
	}
	if err := spec.validate(payload); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if strings.Contains(stripped, "pentagi-report") || strings.Contains(stripped, "Found nothing") {
		t.Fatalf("stripped text still contains the envelope: %q", stripped)
	}
	if !strings.Contains(stripped, "parsed by backend") {
		t.Fatalf("stripped text lost the envelope marker: %q", stripped)
	}

	// The payload must unmarshal into the same struct the executor handler
	// uses, so the handler accepts what the envelope validated.
	var r tools.TaskResult
	if err := json.Unmarshal(payload, &r); err != nil {
		t.Fatalf("unmarshal into tools.TaskResult: %v", err)
	}
	if r.Success == nil || !r.Success.Bool() {
		t.Fatalf("expected success=true, got %+v", r)
	}
}

func TestExtractEnvelopeRejects(t *testing.T) {
	specs := []*envelopeSpec{envelopeSpecs()[tools.ReportResultToolName]}
	cases := map[string]string{
		"two envelopes": "<<pentagi-report version=\"1\">{\"success\": true, \"result\": \"a\", \"message\": \"m\"}</pentagi-report>\n" +
			"<<pentagi-report version=\"1\">{\"success\": true, \"result\": \"b\", \"message\": \"m\"}</pentagi-report>",
		"unclosed":      "<<pentagi-report version=\"1\">{\"success\": true}",
		"not an object": "<<pentagi-report version=\"1\">just text</pentagi-report>",
		"invalid JSON":  "<<pentagi-report version=\"1\">{oops</pentagi-report>",
	}
	for name, text := range cases {
		if _, _, _, err := extractEnvelope(text, specs); err == nil {
			t.Fatalf("%s: expected an error, got none", name)
		}
	}
	// No envelope at all is not an error (plain-text response; Reflector asks).
	if _, payload, _, err := extractEnvelope("plain text, no envelope", specs); err != nil || payload != nil {
		t.Fatalf("no envelope: expected (nil, nil), got payload=%s err=%v", payload, err)
	}
}

// TestExtractEnvelopeMultipleKinds: one run prints exactly one envelope,
// whatever its kind. A terminal call plus a result in the same text is
// ambiguous and must fail; a terminal call alone matches the terminal spec.
func TestExtractEnvelopeMultipleKinds(t *testing.T) {
	specs := []*envelopeSpec{
		envelopeSpecs()[tools.TerminalToolName],
		envelopeSpecs()[tools.HackResultToolName],
	}
	terminal := "<<pentagi-terminal version=\"1\">" +
		`{"input": "nmap -sV 10.0.0.5", "cwd": "/work", "detach": false, "timeout": 120, "message": "Scanning."}` +
		"</pentagi-terminal>"
	report := "<<pentagi-result version=\"1\">" +
		`{"result": "done", "message": "Done."}` +
		"</pentagi-result>"

	if _, _, _, err := extractEnvelope(terminal+"\n"+report, specs); err == nil {
		t.Fatalf("two envelopes of different kinds: expected an error, got none")
	}
	spec, payload, _, err := extractEnvelope("notes\n"+terminal+"\nmore notes", specs)
	if err != nil {
		t.Fatalf("terminal envelope: %v", err)
	}
	if spec == nil || spec.ToolName != tools.TerminalToolName {
		t.Fatalf("terminal envelope: matched %+v, want terminal", spec)
	}
	if err := spec.validate(payload); err != nil {
		t.Fatalf("terminal validate: %v", err)
	}
	// The payload must unmarshal into the same struct the terminal handler
	// uses, so the handler accepts what the envelope validated.
	var a tools.TerminalAction
	if err := json.Unmarshal(payload, &a); err != nil {
		t.Fatalf("unmarshal into tools.TerminalAction: %v", err)
	}
	if a.Input != "nmap -sV 10.0.0.5" || a.Cwd != "/work" {
		t.Fatalf("terminal action = %+v, want the nmap command in /work", a)
	}
}

func TestValidateReportEnvelopeRejects(t *testing.T) {
	spec := envelopeSpecs()[tools.ReportResultToolName]
	cases := map[string]string{
		"missing success": `{"result": "x", "message": "m"}`,
		"empty result":    `{"success": true, "result": "  ", "message": "m"}`,
		"empty message":   `{"success": true, "result": "x", "message": ""}`,
	}
	for name, payload := range cases {
		if err := spec.validate(json.RawMessage(payload)); err == nil {
			t.Fatalf("%s: expected validation to fail", name)
		}
	}
}

func TestValidateSubtaskListEnvelope(t *testing.T) {
	spec := envelopeSpecs()[tools.SubtaskListToolName]
	good := `{"subtasks": [{"title": "Probe the login form", "description": "Test for SQL injection on the login form."}], "message": "Plan ready."}`
	if err := spec.validate(json.RawMessage(good)); err != nil {
		t.Fatalf("good subtask list rejected: %v", err)
	}
	for name, payload := range map[string]string{
		"missing subtasks": `{"message": "m"}`,
		"empty subtasks":   `{"subtasks": [], "message": "m"}`,
		"missing title":    `{"subtasks": [{"title": "", "description": "d"}], "message": "m"}`,
	} {
		if err := spec.validate(json.RawMessage(payload)); err == nil {
			t.Fatalf("%s: expected validation to fail", name)
		}
	}
}

func TestParseStreamJSON(t *testing.T) {
	stream := strings.Join([]string{
		`{"type":"system","subtype":"init","session_id":"s-1"}`,
		`{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use","name":"Grep"}}}`,
		`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"hel"}}}`,
		`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"lo"}}}`,
		`not-json-but-a-line`,
		`{"type":"result","result":"hello","is_error":false,"total_cost_usd":0.012,"duration_ms":1234,"session_id":"s-1","usage":{"input_tokens":100,"output_tokens":20,"cache_read_input_tokens":50,"cache_creation_input_tokens":10}}`,
		"",
	}, "\n")

	var streamed strings.Builder
	result, toolsUsed, err := parseStreamJSON(strings.NewReader(stream), func(text string) {
		streamed.WriteString(text)
	})
	if err != nil {
		t.Fatalf("parseStreamJSON: %v", err)
	}
	if result.Result != "hello" || result.SessionID != "s-1" || result.TotalCostUSD != 0.012 ||
		result.DurationMs != 1234 || result.Usage.InputTokens != 100 || result.Usage.OutputTokens != 20 ||
		result.Usage.CacheReadInputTokens != 50 || result.Usage.CacheCreationInputTokens != 10 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if streamed.String() != "hello" {
		t.Fatalf("streamed text = %q, want %q", streamed.String(), "hello")
	}
	if len(toolsUsed) != 1 || toolsUsed[0] != "Grep" {
		t.Fatalf("toolsUsed = %v, want [Grep]", toolsUsed)
	}
}

func TestParseStreamJSONNoResult(t *testing.T) {
	stream := "{\"type\":\"system\",\"subtype\":\"init\"}\n"
	if _, _, err := parseStreamJSON(strings.NewReader(stream), nil); err == nil {
		t.Fatalf("expected ErrClaudeNoResult, got nil")
	}
}

func TestResolveCmdShim(t *testing.T) {
	dir := t.TempDir()
	// Fake npm layout: claude.cmd points at node_modules\@anthropic-ai\claude-code\bin\claude.exe
	// (on this OS the path separator in the shim is a backslash; the resolver
	// joins with the OS separator, so build the target with filepath.Join).
	exeDir := filepath.Join(dir, "node_modules", "@anthropic-ai", "claude-code", "bin")
	if err := os.MkdirAll(exeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(exeDir, "claude.exe")
	if err := os.WriteFile(exe, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	shim := "@echo off\r\n\"%dp0%\\node_modules\\@anthropic-ai\\claude-code\\bin\\claude.exe\" %*\r\n"
	target, isJS, err := resolveCmdShim(shim, dir)
	if err != nil {
		t.Fatalf("resolveCmdShim: %v", err)
	}
	if isJS {
		t.Fatalf("expected exe target, got JS")
	}
	// Compare by base name: the shim's backslashes are Windows separators.
	if filepath.Base(target) != "claude.exe" {
		t.Fatalf("target = %q, want claude.exe", target)
	}
}

func TestFindClaudeOnPath(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "claude")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if got := findClaude(""); got != fake {
		t.Fatalf("findClaude() = %q, want %q", got, fake)
	}
	if got := findClaude(filepath.Join(dir, "missing")); got != "" {
		t.Fatalf("findClaude(missing) = %q, want empty", got)
	}
}

func TestRenderChainPrompt(t *testing.T) {
	chain := []llms.MessageContent{
		llms.TextParts(llms.ChatMessageTypeSystem, "You are the reporter."),
		llms.TextParts(llms.ChatMessageTypeHuman, "Summarise the subtasks."),
		{
			Role: llms.ChatMessageTypeTool,
			Parts: []llms.ContentPart{
				llms.ToolCallResponse{ToolCallID: "toolu_x", Name: "search", Content: "found CVE-2024-1"},
			},
		},
	}
	prompt := renderChainPrompt(chain)
	for _, want := range []string{"System", "You are the reporter.", "User", "Summarise the subtasks.", "Tool result", "found CVE-2024-1"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("prompt missing %q:\n%s", want, prompt)
		}
	}
}

func TestIsLoginError(t *testing.T) {
	// The binary's own error output: a missing subscription login.
	for _, output := range []string{
		"Error: Please run /login to sign in",
		"not logged in",
		"you are not signed in",
		"authentication failed",
		"OAuth token expired",
		"invalid token",
	} {
		if !isLoginError(output) {
			t.Fatalf("isLoginError(%q) = false, want true", output)
		}
	}
	// Anything else is an ordinary failure, not a login failure.
	for _, output := range []string{
		"claude exited (signal: killed) without a result",
		"rate limit exceeded, retry later",
		"model not found",
		"",
	} {
		if isLoginError(output) {
			t.Fatalf("isLoginError(%q) = true, want false", output)
		}
	}
}

// TestRunClaudeNotLoggedIn runs runClaude against a fake `claude` that
// fails the way the real binary does with no subscription login: no
// stream-json result, a login error on stderr, non-zero exit. The run must
// fail with ErrClaudeNotLoggedIn — log in and try again — and never with
// any fallback. The fake is a shell script written by the test; no real
// binary is involved.
func TestRunClaudeNotLoggedIn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell-script binary is POSIX-only")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "claude")
	script := "#!/bin/sh\necho 'Error: Please run /login to sign in' >&2\nexit 1\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := runClaude(context.Background(), "pong", runOptions{
		Binary:  fake,
		Timeout: 30 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected a login error, got nil")
	}
	if !errors.Is(err, ErrClaudeNotLoggedIn) {
		t.Fatalf("err = %v, want it to wrap ErrClaudeNotLoggedIn", err)
	}
	if !strings.Contains(err.Error(), "sign in with your own subscription") {
		t.Fatalf("err = %v, want the log-in message", err)
	}
}

func TestDefaultProviderConfigLoads(t *testing.T) {
	pc, err := DefaultProviderConfig()
	if err != nil {
		t.Fatalf("DefaultProviderConfig: %v", err)
	}
	if pc == nil {
		t.Fatalf("DefaultProviderConfig returned nil")
	}
	// Per-role models come from config.yml, mirroring the Anthropic provider.
	if got := pc.AgentConfigForType(pconfig.OptionsTypeSearcher); got == nil || got.Model != "claude-haiku-4-5" {
		t.Fatalf("searcher model = %+v, want claude-haiku-4-5", got)
	}
	if got := pc.AgentConfigForType(pconfig.OptionsTypeGenerator); got == nil || got.Model != "claude-opus-4-8" {
		t.Fatalf("generator model = %+v, want claude-opus-4-8", got)
	}
	// The newly served roles have models too: a pentester spawn must not
	// fall back to the default model silently.
	if got := pc.AgentConfigForType(pconfig.OptionsTypePentester); got == nil || got.Model != "claude-sonnet-5" {
		t.Fatalf("pentester model = %+v, want claude-sonnet-5", got)
	}
}

func TestValidateTerminalEnvelope(t *testing.T) {
	spec := envelopeSpecs()[tools.TerminalToolName]
	good := `{"input": "nmap -sV 10.0.0.5", "cwd": "/work", "detach": false, "timeout": 120, "message": "Scanning the service."}`
	if err := spec.validate(json.RawMessage(good)); err != nil {
		t.Fatalf("good terminal envelope rejected: %v", err)
	}
	// cwd is optional: the handler defaults it to the container work folder.
	noCwd := `{"input": "ls", "detach": false, "timeout": 0, "message": "Listing."}`
	if err := spec.validate(json.RawMessage(noCwd)); err != nil {
		t.Fatalf("terminal envelope without cwd rejected: %v", err)
	}
	for name, payload := range map[string]string{
		"empty input":   `{"input": "  ", "cwd": "/work", "detach": false, "timeout": 60, "message": "m"}`,
		"empty message": `{"input": "ls", "cwd": "/work", "detach": false, "timeout": 60, "message": ""}`,
	} {
		if err := spec.validate(json.RawMessage(payload)); err == nil {
			t.Fatalf("%s: expected validation to fail", name)
		}
	}
}

func TestValidateFileEnvelope(t *testing.T) {
	spec := envelopeSpecs()[tools.FileToolName]
	good := map[string]string{
		"read":  `{"action": "read_file", "path": "/work/exploit.py", "message": "Reading the exploit."}`,
		"write": `{"action": "write_file", "path": "/work/poc.py", "content": "print(1)\n", "message": "Writing the PoC."}`,
		"edit":  `{"action": "edit_file", "path": "/work/poc.py", "diff": "@@ -1 +1 @@\n-old\n+new\n", "message": "Patching the PoC."}`,
		// The handler infers an omitted action (diff → edit, content →
		// write, else read), so the envelope accepts it too.
		"inferred read": `{"path": "/work/exploit.py", "message": "Reading the exploit."}`,
	}
	for name, payload := range good {
		if err := spec.validate(json.RawMessage(payload)); err != nil {
			t.Fatalf("%s: rejected: %v", name, err)
		}
	}
	for name, payload := range map[string]string{
		"unknown action": `{"action": "delete_file", "path": "/work/x", "message": "m"}`,
		"missing path":   `{"action": "read_file", "path": "", "message": "m"}`,
		"missing message": `{"action": "read_file", "path": "/work/x", "message": ""}`,
		"write no content": `{"action": "write_file", "path": "/work/x", "message": "m"}`,
		"edit no diff":     `{"action": "edit_file", "path": "/work/x", "message": "m"}`,
	} {
		if err := spec.validate(json.RawMessage(payload)); err == nil {
			t.Fatalf("%s: expected validation to fail", name)
		}
	}
}

func TestValidateAgentEnvelope(t *testing.T) {
	spec := envelopeSpecs()[tools.PentesterToolName]
	good := `{"question": "Probe the login form for SQL injection.", "message": "Delegating the probe."}`
	if err := spec.validate(json.RawMessage(good)); err != nil {
		t.Fatalf("good delegation envelope rejected: %v", err)
	}
	for name, payload := range map[string]string{
		"empty question": `{"question": "", "message": "m"}`,
		"empty message":  `{"question": "q", "message": ""}`,
	} {
		if err := spec.validate(json.RawMessage(payload)); err == nil {
			t.Fatalf("%s: expected validation to fail", name)
		}
	}
}

// fakeClaudeBinary writes a fake `claude` that records its argv and stdin
// to files in a temp dir, then prints one stream-json result event whose
// result text is resultText. It returns the binary path and the paths of
// the argv/stdin recordings. No real binary is involved.
func fakeClaudeBinary(t *testing.T, resultText string) (binary, argsFile, stdinFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake shell-script binary is POSIX-only")
	}
	dir := t.TempDir()
	resultFile := filepath.Join(dir, "result.json")
	ev := map[string]any{
		"type": "result", "result": resultText, "is_error": false,
		"total_cost_usd": 0.042, "duration_ms": 1234, "session_id": "s-test",
		"usage": map[string]any{"input_tokens": 100, "output_tokens": 20,
			"cache_read_input_tokens": 50, "cache_creation_input_tokens": 10},
	}
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resultFile, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	argsFile = filepath.Join(dir, "args.txt")
	stdinFile = filepath.Join(dir, "stdin.txt")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\ncat > %q\ncat %q\n",
		argsFile, stdinFile, resultFile)
	binary = filepath.Join(dir, "claude")
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binary, argsFile, stdinFile
}

func readArgs(t *testing.T, argsFile string) []string {
	t.Helper()
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

// TestPromptArg: the prompt-arg switch. Default (stdin) passes no prompt
// argument and still delivers the prompt on stdin; "-" passes "-" as the
// prompt argument; anything else is rejected before spawning.
func TestPromptArg(t *testing.T) {
	for _, tc := range []struct {
		name      string
		promptArg string
		wantDash  bool
	}{
		{"default stdin", "", false},
		{"explicit stdin", "stdin", false},
		{"dash", "-", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binary, argsFile, stdinFile := fakeClaudeBinary(t, "ok")
			_, err := runClaude(context.Background(), "hello prompt", runOptions{
				Binary: binary, Timeout: 30 * time.Second, PromptArg: tc.promptArg,
			})
			if err != nil {
				t.Fatalf("runClaude: %v", err)
			}
			args := readArgs(t, argsFile)
			hasDash := false
			for _, a := range args {
				if a == "-" {
					hasDash = true
				}
			}
			if hasDash != tc.wantDash {
				t.Fatalf("argv = %v, want dash=%v", args, tc.wantDash)
			}
			if args[0] != "-p" {
				t.Fatalf("argv[0] = %q, want -p", args[0])
			}
			stdin, err := os.ReadFile(stdinFile)
			if err != nil {
				t.Fatal(err)
			}
			if string(stdin) != "hello prompt" {
				t.Fatalf("stdin = %q, want the prompt", stdin)
			}
		})
	}

	// An unknown value fails before any spawn: silently falling back to
	// argv for a long prompt would truncate it at the OS cap.
	binary, _, _ := fakeClaudeBinary(t, "ok")
	if _, err := runClaude(context.Background(), "x", runOptions{
		Binary: binary, Timeout: 30 * time.Second, PromptArg: "prompt.txt",
	}); err == nil || !strings.Contains(err.Error(), "invalid prompt arg") {
		t.Fatalf("bad prompt arg: got err=%v, want invalid prompt arg", err)
	}

	// The provider validates the config value at construction, too.
	pc, err := DefaultProviderConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(&config.Config{ClaudeCodeBinary: binary, ClaudeCodePromptArg: "bogus"},
		provider.DefaultProviderNameClaudeCode, pc); err == nil {
		t.Fatalf("New with bogus CLAUDE_CODE_PROMPT_ARG: expected an error")
	}
}

// TestGenerationInfoCostFlows: the chain's cost path. total_cost_usd from
// the result event lands in GenerationInfo as UpstreamInferenceCompletions
// Cost, GetUsage reads it into CostOutput, and UpdateCost preserves it —
// the price table never recomputes a provider-reported cost. Without a
// provider cost, UpdateCost still prices from tokens as before.
func TestGenerationInfoCostFlows(t *testing.T) {
	r := &RunResult{
		Text: "done", CostUSD: 0.042, CostEstimated: true, Duration: 1234 * time.Millisecond,
		SessionID: "s-1",
		Usage: claudeUsage{InputTokens: 100, OutputTokens: 20, CacheReadInputTokens: 50, CacheCreationInputTokens: 10},
	}
	usage := pconfig.NewCallUsage(generationInfo(r))
	if usage.CostOutput != 0.042 {
		t.Fatalf("CostOutput = %v, want 0.042", usage.CostOutput)
	}
	if usage.Input != 100 || usage.Output != 20 || usage.CacheRead != 50 || usage.CacheWrite != 10 {
		t.Fatalf("token usage = %+v, want 100/20/50/10", usage)
	}
	// A price table must not overwrite the reported estimate (20 output
	// tokens at $25/1M would be 0.0005, not 0.042).
	usage.UpdateCost(&pconfig.PriceInfo{Input: 5.0, Output: 25.0, CacheRead: 0.5, CacheWrite: 6.25})
	if usage.CostOutput != 0.042 {
		t.Fatalf("after UpdateCost: CostOutput = %v, want 0.042 (preserved)", usage.CostOutput)
	}

	// No provider cost → priced from tokens, as before.
	plain := pconfig.NewCallUsage(map[string]any{"PromptTokens": int64(1000), "CompletionTokens": int64(100)})
	plain.UpdateCost(&pconfig.PriceInfo{Input: 5.0, Output: 25.0, CacheRead: 0.0, CacheWrite: 0.0})
	if plain.CostOutput != 100*25.0/1e6 {
		t.Fatalf("no provider cost: CostOutput = %v, want %v", plain.CostOutput, 100*25.0/1e6)
	}
}

// TestCallWithToolsTerminalEnvelope is the end-to-end proof for gap 1: a
// pentester run whose agent prints a terminal envelope gets back exactly
// one ToolCall named "terminal", with the validated arguments, and the
// run's cost in GenerationInfo. The chain would then execute it through
// the existing executor (Docker container) and feed the result back.
func TestCallWithToolsTerminalEnvelope(t *testing.T) {
	binary, _, _ := fakeClaudeBinary(t,
		"Probing the service.\n\n"+
			"<<pentagi-terminal version=\"1\">\n"+
			`{"input": "nmap -sV 10.0.0.5", "cwd": "/work", "detach": false, "timeout": 120, "message": "Scanning the service."}`+"\n"+
			"</pentagi-terminal>")
	pc, err := DefaultProviderConfig()
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(&config.Config{ClaudeCodeBinary: binary},
		provider.DefaultProviderNameClaudeCode, pc)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	executorTools := []llms.Tool{
		tool(tools.HackResultToolName),
		tool(tools.AdviceToolName),
		tool(tools.CoderToolName),
		tool(tools.MaintenanceToolName),
		tool(tools.MemoristToolName),
		tool(tools.SearchToolName),
		tool(tools.TerminalToolName),
		tool(tools.FileToolName),
	}
	chain := []llms.MessageContent{
		llms.TextParts(llms.ChatMessageTypeHuman, "Probe the service at 10.0.0.5."),
	}
	resp, err := p.CallWithTools(context.Background(), pconfig.OptionsTypePentester, chain, executorTools, nil)
	if err != nil {
		t.Fatalf("CallWithTools: %v", err)
	}
	if len(resp.Choices) != 1 {
		t.Fatalf("choices = %d, want 1", len(resp.Choices))
	}
	choice := resp.Choices[0]
	if choice.StopReason != "tool_use" {
		t.Fatalf("StopReason = %q, want tool_use", choice.StopReason)
	}
	if len(choice.ToolCalls) != 1 {
		t.Fatalf("ToolCalls = %d, want 1", len(choice.ToolCalls))
	}
	call := choice.ToolCalls[0]
	if call.FunctionCall == nil || call.FunctionCall.Name != tools.TerminalToolName {
		t.Fatalf("tool call = %+v, want terminal", call.FunctionCall)
	}
	var a tools.TerminalAction
	if err := json.Unmarshal([]byte(call.FunctionCall.Arguments), &a); err != nil {
		t.Fatalf("unmarshal terminal args: %v", err)
	}
	if a.Input != "nmap -sV 10.0.0.5" {
		t.Fatalf("terminal input = %q, want the nmap command", a.Input)
	}
	// The envelope must not leak into the stored content.
	if strings.Contains(choice.Content, "pentagi-terminal") || strings.Contains(choice.Content, "nmap") {
		t.Fatalf("content still contains the envelope: %q", choice.Content)
	}
	// Cost rides in GenerationInfo for the chain's usage reporting.
	if got := pconfig.NewCallUsage(choice.GenerationInfo); got.CostOutput != 0.042 {
		t.Fatalf("GenerationInfo cost = %v, want 0.042", got.CostOutput)
	}
}

// TestCallWithToolsInvalidTerminalEnvelope: an envelope that fails
// validation is a hard error, not a tool call the executor would reject
// later — the chain retries with the error as context instead.
func TestCallWithToolsInvalidTerminalEnvelope(t *testing.T) {
	binary, _, _ := fakeClaudeBinary(t,
		"<<pentagi-terminal version=\"1\">\n"+
			`{"input": "", "cwd": "/work", "detach": false, "timeout": 60, "message": "m"}`+"\n"+
			"</pentagi-terminal>")
	pc, err := DefaultProviderConfig()
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(&config.Config{ClaudeCodeBinary: binary},
		provider.DefaultProviderNameClaudeCode, pc)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	executorTools := []llms.Tool{tool(tools.HackResultToolName), tool(tools.TerminalToolName)}
	chain := []llms.MessageContent{
		llms.TextParts(llms.ChatMessageTypeHuman, "Probe."),
	}
	if _, err := p.CallWithTools(context.Background(), pconfig.OptionsTypePentester, chain, executorTools, nil); err == nil {
		t.Fatalf("expected a validation error, got nil")
	} else if !strings.Contains(err.Error(), "terminal envelope") {
		t.Fatalf("err = %v, want a terminal envelope validation error", err)
	}
}
