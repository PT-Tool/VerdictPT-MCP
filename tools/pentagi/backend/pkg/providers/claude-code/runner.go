// Package claudecode is the headless Claude Code provider for PentAGI.
//
// It is a Go port of career-ops' claude-run.mjs: it launches the official,
// unmodified `claude` binary with `-p` and reads its stream-json output.
// The binary signs itself in with the operator's ACTIVE Claude session —
// the saved login, never a second token. That is the only auth: this
// package asks for, reads, and stores no credential of any kind. If there
// is no subscription login, the run fails with ErrClaudeNotLoggedIn: log
// in and try again.
//
// In a container the login reaches the child only as the scoped
// Claude-only credentials file the sync script creates on the host
// (tools/pentagi/claude-session-sync.sh). The whole
// ~/.claude/.credentials.json is never mounted: it holds logins for other
// services, and the container runs as root. The child environment is an
// explicit allow-list (childEnv in auth.go), never the whole backend
// environment — so no credential variable can leak into the child.
//
// Scope: own system only. Never multi-user, never as a service to others,
// never exposed to anyone else. See README.md in this package.
package claudecode

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/vxcontrol/langchaingo/llms/streaming"
)

// ErrClaudeNotFound is returned when no `claude` binary can be located.
// Install Claude Code on the machine (or in the backend container) and log
// in with your own subscription, or set CLAUDE_CODE_BINARY to its path.
var ErrClaudeNotFound = errors.New("claude binary not found on PATH — install Claude Code and log in first")

// ErrClaudeTimeout marks a run killed after its per-role timeout. It is
// retryable: the chain (Reflector / flow) decides what happens next.
var ErrClaudeTimeout = errors.New("claude run timed out")

// ErrClaudeNoResult is returned when the child exits without emitting a
// stream-json `result` event.
var ErrClaudeNoResult = errors.New("claude exited without a result event")

// ErrClaudeNotLoggedIn marks a run that failed because the `claude` binary
// has no subscription login. There is no fallback: log in with your own
// Claude subscription (`claude`, then sign in) and try again.
var ErrClaudeNotLoggedIn = errors.New("claude is not logged in")

// loginErrorPhrases are the (lowercased) fragments of the `claude` binary's
// own stderr / error result that mean "no subscription login". They are
// matched against the binary's error output only — never against the agent's
// answer text, which may mention logging in legitimately.
var loginErrorPhrases = []string{
	"log in",
	"login",
	"/login",
	"not logged in",
	"not signed in",
	"signed in",
	"authentication",
	"unauthorized",
	"invalid token",
	"expired token",
	"oauth",
}

// isLoginError reports whether the binary's error output says the user is
// not logged in.
func isLoginError(output string) bool {
	lowered := strings.ToLower(output)
	for _, phrase := range loginErrorPhrases {
		if strings.Contains(lowered, phrase) {
			return true
		}
	}
	return false
}

// loginError wraps a run failure as a login failure with the actionable
// message: sign in with your own subscription and try again.
func loginError() error {
	return fmt.Errorf("%w: run `claude` and sign in with your own subscription, then try again (no other sign-in is used)", ErrClaudeNotLoggedIn)
}

const (
	// maxStreamLineBytes caps one stream-json line. A result event carrying a
	// long report can be large; 10 MiB is far above a normal line while still
	// bounding a runaway child.
	maxStreamLineBytes = 10 << 20
	// maxStderrBytes keeps only the tail of stderr for error context, as
	// claude-run.mjs does (last 4000 characters).
	maxStderrBytes = 4000
)

// claudeUsage mirrors the `usage` object of a stream-json `result` event.
type claudeUsage struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
}

// claudeResultEvent is the terminal event of a stream-json run.
type claudeResultEvent struct {
	Result      string      `json:"result"`
	IsError     bool        `json:"is_error"`
	TotalCostUSD float64    `json:"total_cost_usd"`
	DurationMs  int64       `json:"duration_ms"`
	SessionID   string      `json:"session_id"`
	Usage       claudeUsage `json:"usage"`
}

// RunResult is the outcome of one headless `claude` spawn.
type RunResult struct {
	// Text is the `result` event's text (the agent's full answer).
	Text string
	// IsError is the `result` event's is_error flag.
	IsError bool
	// CostUSD is Claude Code's cost estimate (total_cost_usd). On a
	// subscription this is an estimate, not per-token billing — never
	// present it as a bill.
	CostUSD float64
	// CostEstimated is always true for a subscription run: the number comes
	// from Claude Code itself, not from any billing service.
	CostEstimated bool
	// Duration is the run's duration as reported by Claude Code.
	Duration time.Duration
	// SessionID is the Claude Code session id, for logs and Langfuse.
	SessionID string
	// Usage is the token usage from the `result` event.
	Usage claudeUsage
	// ToolsUsed is the set of Claude tools the run actually invoked
	// (content_block_start tool_use names), in first-seen order. The
	// dry-run write-attempt probe asserts on this: with
	// --tools Read,Glob,Grep it must contain only Glob, Grep, Read.
	ToolsUsed []string
}

// findClaude locates the official `claude` binary: an explicit
// CLAUDE_CODE_BINARY path first, then PATH (honouring PATHEXT on Windows),
// exactly as claude-run.mjs' findClaude() does. It never executes anything.
func findClaude(explicitPath string) string {
	if explicitPath != "" {
		if info, err := os.Stat(explicitPath); err == nil && !info.IsDir() {
			return explicitPath
		}
		return ""
	}

	exts := []string{""}
	if runtime.GOOS == "windows" {
		pathext := os.Getenv("PATHEXT")
		if pathext == "" {
			pathext = ".EXE;.CMD"
		}
		exts = strings.Split(pathext, ";")
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		for _, ext := range exts {
			candidate := filepath.Join(dir, "claude"+strings.ToLower(ext))
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	return ""
}

// shimTargetRe matches the quoted "%dp0%\<path>" targets inside an npm
// .cmd launcher, as claude-run.mjs' launchTarget() does.
var shimTargetRe = regexp.MustCompile(`"%dp0%\\([^"]+)"`)

// resolveCmdShim reads a Windows npm .cmd/.bat launcher's text and returns
// the real program it points to: the .exe if present, else the .js/.cjs/.mjs
// entry point (run under the current Node binary). It is split out of
// launchTarget so it can be unit-tested without a Windows machine.
func resolveCmdShim(shimText, shimDir string) (target string, isJS bool, err error) {
	matches := shimTargetRe.FindAllStringSubmatch(shimText, -1)
	// Last match wins in the launcher; scan in reverse like the .mjs does.
	for i := len(matches) - 1; i >= 0; i-- {
		// The shim is a Windows file, so its separators are backslashes;
		// normalise them to the OS separator before joining (this also
		// lets the resolver be unit-tested on Linux).
		rel := filepath.FromSlash(strings.ReplaceAll(matches[i][1], "\\", "/"))
		candidate := filepath.Join(shimDir, rel)
		lower := strings.ToLower(candidate)
		if !strings.HasSuffix(lower, ".exe") && !strings.HasSuffix(lower, ".js") &&
			!strings.HasSuffix(lower, ".cjs") && !strings.HasSuffix(lower, ".mjs") {
			continue
		}
		if _, statErr := os.Stat(candidate); statErr != nil {
			continue
		}
		if strings.HasSuffix(lower, ".exe") {
			return candidate, false, nil
		}
		return candidate, true, nil
	}
	return "", false, fmt.Errorf("can't resolve what the npm launcher points to; run claude from a native install instead")
}

// launchTarget turns a found binary into the command to exec. On Windows,
// npm installs `claude` as a .cmd shim which exec cannot run without a shell
// — and a shell would re-interpret the prompt — so the shim is resolved to
// the real claude.exe / .js it points to, with no shell involved.
func launchTarget(bin string) (command string, args []string, err error) {
	if runtime.GOOS != "windows" || (!strings.HasSuffix(strings.ToLower(bin), ".cmd") &&
		!strings.HasSuffix(strings.ToLower(bin), ".bat")) {
		return bin, nil, nil
	}
	shim, err := os.ReadFile(bin)
	if err != nil {
		return "", nil, fmt.Errorf("failed to read claude launcher %s: %w", bin, err)
	}
	target, isJS, err := resolveCmdShim(string(shim), filepath.Dir(bin))
	if err != nil {
		return "", nil, err
	}
	if !isJS {
		return target, nil, nil
	}
	// A .js entry point runs under the current Node binary (process.execPath
	// in the .mjs; here the Node binary next to the backend is not assumed —
	// the caller must have node on PATH, same as the npm install requires).
	node, lookErr := exec.LookPath("node")
	if lookErr != nil {
		return "", nil, fmt.Errorf("claude launcher points to a .js entry point but node was not found on PATH: %w", lookErr)
	}
	return node, []string{target}, nil
}

// runOptions controls one headless spawn.
type runOptions struct {
	// Binary is the resolved `claude` binary path (findClaude result).
	Binary string
	// WorkDir is the child's working directory; "" inherits the backend's.
	WorkDir string
	// Model is the --model value: one model per spawn.
	Model string
	// Tools is the strict --tools allow-list for this role. It is the only
	// tool control: never --allowedTools/--disallowedTools (a deny-list
	// misses new tools — Monitor/DesignSync stayed visible under an
	// allow/deny list on Claude Code 2.1.173), never --permission-mode
	// acceptEdits, never --dangerously-skip-permissions.
	Tools []string
	// Timeout is the per-role kill deadline.
	Timeout time.Duration
	// PromptArg selects how the prompt argument is passed to `claude -p`:
	//   "" or "stdin" (default): no prompt argument — the prompt is
	//   delivered via stdin, so long prompts are not limited by the
	//   Windows 32,767-character command-line cap.
	//   "-": pass "-" as the prompt argument; Claude Code reads the
	//   prompt from stdin. Use this if the installed Claude Code version
	//   requires an explicit prompt argument instead of accepting a bare
	//   `claude -p` — flip CLAUDE_CODE_PROMPT_ARG, no code change.
	// Any other value is rejected: silently falling back to argv for a
	// long prompt would truncate it at the OS command-line cap.
	PromptArg string
	// Auth is the auth posture resolved at provider construction
	// (resolveAuth in auth.go). It decides which login error the run
	// reports; the child environment itself is always the allow-list
	// built by childEnv. Nil means host mode (no container checks).
	Auth *authConfig
	// OnText is called for each text_delta, in order (streaming).
	OnText func(text string)
}

// claudeStreamEvent is one JSON line of stream-json output.
type claudeStreamEvent struct {
	Type  string `json:"type"`
	Event *struct {
		Type  string `json:"type"`
		Delta *struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"delta,omitempty"`
		ContentBlock *struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"content_block,omitempty"`
	} `json:"event,omitempty"`
	claudeResultEvent
}

// parseStreamJSON consumes stream-json lines from r, calling onText for each
// text_delta and recording tool_use names, until the `result` event. It is
// factored out of runClaude so it can be unit-tested with canned input and
// no child process.
func parseStreamJSON(r io.Reader, onText func(text string)) (*claudeResultEvent, []string, error) {
	var (
		result    *claudeResultEvent
		toolsSeen []string
		seenTools = map[string]struct{}{}
	)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), maxStreamLineBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev claudeStreamEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			// A non-JSON line is not a stream event; skip it like the .mjs.
			continue
		}
		switch ev.Type {
		case "stream_event":
			if ev.Event == nil {
				continue
			}
			if ev.Event.Type == "content_block_start" && ev.Event.ContentBlock != nil &&
				ev.Event.ContentBlock.Type == "tool_use" && ev.Event.ContentBlock.Name != "" {
				if _, ok := seenTools[ev.Event.ContentBlock.Name]; !ok {
					seenTools[ev.Event.ContentBlock.Name] = struct{}{}
					toolsSeen = append(toolsSeen, ev.Event.ContentBlock.Name)
				}
			}
			if ev.Event.Type == "content_block_delta" && ev.Event.Delta != nil &&
				ev.Event.Delta.Type == "text_delta" && onText != nil {
				onText(ev.Event.Delta.Text)
			}
		case "result":
			evCopy := ev.claudeResultEvent
			result = &evCopy
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, toolsSeen, fmt.Errorf("failed to read claude stream-json output: %w", err)
	}
	if result == nil {
		return nil, toolsSeen, ErrClaudeNoResult
	}
	return result, toolsSeen, nil
}

// runClaude spawns one headless `claude` run and returns its result.
//
// The prompt is delivered via stdin, not on the command line: PentAGI prompts
// (flow goal + subtask + memory context) exceed the Windows 32,767-character
// command-line cap, and claude-run.mjs rejects prompts over 30,000 chars for
// exactly that reason. By default the spawn is `claude -p` with no prompt
// argument, so the binary reads the prompt from stdin; with
// opts.PromptArg == "-" it is `claude -p - ...`, for Claude Code versions
// that require an explicit prompt argument (see runOptions.PromptArg).
//
// DRY-RUN NOTE: stdin prompt delivery must be re-verified on the user's
// machine against the installed Claude Code version (dry-run 3 in
// DRY-RUN-PLAN.md: a >30,000-character prompt must succeed via stdin). If
// that version requires an explicit prompt argument, set
// CLAUDE_CODE_PROMPT_ARG="-" — no code change.
func runClaude(ctx context.Context, prompt string, opts runOptions) (*RunResult, error) {
	if opts.Binary == "" {
		return nil, ErrClaudeNotFound
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Minute
	}
	switch opts.PromptArg {
	case "", "stdin":
		// No prompt argument; the prompt is delivered via stdin.
	case "-":
		// Explicit stdin marker as the prompt argument.
	default:
		return nil, fmt.Errorf("invalid prompt arg %q: use \"stdin\" (default) or \"-\"", opts.PromptArg)
	}

	command, extraArgs, err := launchTarget(opts.Binary)
	if err != nil {
		return nil, err
	}

	args := []string{"-p"}
	if opts.PromptArg == "-" {
		args = append(args, "-")
	}
	args = append(args,
		"--output-format", "stream-json",
		"--verbose", "--include-partial-messages",
		"--no-session-persistence",
	)
	if opts.Model != "" {
		args = append(args, "--model", opts.Model)
	}
	if len(opts.Tools) > 0 {
		// Strict allow-list. Deliberately no --allowedTools,
		// --disallowedTools, --permission-mode, or
		// --dangerously-skip-permissions anywhere in this package.
		args = append(args, "--tools", strings.Join(opts.Tools, ","))
	}
	// A .js launcher target goes first: `node <target> -p ...`, exactly as
	// claude-run.mjs builds [target, ...args]. For a .exe target extraArgs
	// is empty and this is a no-op.
	args = append(extraArgs, args...)

	// The timeout is enforced by the context: exec.CommandContext kills the
	// child when it fires, and ctx.Done() also carries flow cancellation, so
	// a stopped flow kills its Claude child instead of orphaning it.
	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, command, args...)
	cmd.Dir = opts.WorkDir
	// The child gets an explicit allow-list environment (childEnv), never
	// the whole backend environment: that is how a credential in the
	// backend environment would leak into the child. The login itself is
	// found by the binary — the saved login on the host, the scoped
	// active-session file in a container — and is never passed as an
	// environment variable.
	cmd.Env = childEnv()
	inContainer := opts.Auth != nil && opts.Auth.inContainer
	loginErr := loginErrorFor(inContainer)
	// Prompt via stdin; the pipe is closed after the prompt is written, so
	// the child can never block waiting for input (some tools wait forever
	// on an open stdin pipe — claude-run.mjs closes it for the same reason).
	cmd.Stdin = strings.NewReader(prompt)
	hideWindow(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to pipe claude stdout: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to pipe claude stderr: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start claude: %w", err)
	}

	// Drain stderr in the background (bounded tail) so a chatty child can
	// never block on a full pipe while stdout is being parsed.
	stderrBuf := &limitedWriter{limit: maxStderrBytes}
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		_, _ = io.Copy(stderrBuf, stderr)
	}()

	result, toolsUsed, parseErr := parseStreamJSON(stdout, opts.OnText)
	<-stderrDone
	waitErr := cmd.Wait()

	if parseErr != nil {
		if errors.Is(parseErr, ErrClaudeNoResult) {
			if runCtx.Err() == context.DeadlineExceeded {
				return nil, fmt.Errorf("%w: claude run exceeded %s: %s", ErrClaudeTimeout, opts.Timeout, stderrBuf.String())
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// No result event and the binary complaining about login means
			// one thing: there is no subscription login. Fail cleanly with
			// the log-in message — never with a fallback of any kind.
			if isLoginError(stderrBuf.String()) {
				return nil, loginErr
			}
			return nil, fmt.Errorf("%w: %s", ErrClaudeNoResult, stderrBuf.String())
		}
		return nil, parseErr
	}
	if waitErr != nil {
		if runCtx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("%w: claude run exceeded %s: %s", ErrClaudeTimeout, opts.Timeout, stderrBuf.String())
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if isLoginError(stderrBuf.String()) {
			return nil, loginErr
		}
		return nil, fmt.Errorf("claude exited with error: %w: %s", waitErr, stderrBuf.String())
	}
	if result.IsError {
		// An error result's text is the binary's own error message, not
		// agent prose, so it is safe to match login phrases against it.
		if isLoginError(stderrBuf.String()) || isLoginError(result.Result) {
			return nil, loginErr
		}
		return nil, fmt.Errorf("claude reported an error result (session %s): %s", result.SessionID, strings.TrimSpace(result.Result))
	}

	return &RunResult{
		Text:          result.Result,
		IsError:       result.IsError,
		CostUSD:       result.TotalCostUSD,
		CostEstimated: true,
		Duration:      time.Duration(result.DurationMs) * time.Millisecond,
		SessionID:     result.SessionID,
		Usage:         result.Usage,
		ToolsUsed:     toolsUsed,
	}, nil
}

// limitedWriter keeps only the last `limit` bytes written, for error
// context. It is written to only by the stderr-drain goroutine.
type limitedWriter struct {
	limit int
	buf   []byte
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	if len(l.buf) > l.limit {
		l.buf = l.buf[len(l.buf)-l.limit:]
	}
	return len(p), nil
}

func (l *limitedWriter) String() string {
	return strings.TrimSpace(string(l.buf))
}

// streamingChunk forwards a text delta to the caller's streaming callback,
// if one was supplied. A nil callback means "no streaming".
func streamingChunk(streamCb func(ctx context.Context, chunk streaming.Chunk) error, ctx context.Context, text string) {
	if streamCb == nil || text == "" {
		return
	}
	_ = streamCb(ctx, streaming.Chunk{Type: streaming.ChunkTypeText, Content: text})
}

// streamingDone forwards the end-of-stream marker to the caller's streaming
// callback, mirroring how performAgentChain's stream callback ends a chunk.
func streamingDone(streamCb func(ctx context.Context, chunk streaming.Chunk) error, ctx context.Context) {
	if streamCb == nil {
		return
	}
	_ = streamCb(ctx, streaming.Chunk{Type: streaming.ChunkTypeDone})
}
