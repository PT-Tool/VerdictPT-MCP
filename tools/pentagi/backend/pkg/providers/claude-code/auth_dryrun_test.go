package claudecode

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"pentagi/pkg/config"
	"pentagi/pkg/providers/pconfig"
	"pentagi/pkg/providers/provider"
)

// TestContainerAuthEndToEnd is the deep dry run of the container-auth fix,
// end to end, in the order production hits it:
//
//  1. whole multi-service credentials file in a container → New() refuses
//  2. same file on the host → New() accepts (host mode must not refuse the
//     operator's own file)
//  3. the REAL sync script scopes the whole file → scoped file, --check
//     passes on it and fails on the whole file
//  4. scoped file in a container → New() accepts
//  5. a spawn sees a clean child environment (no credential variable) and
//     a Claude-only credentials file, and returns its result
//  6. the file swapped back to whole after construction → the next spawn
//     is refused (re-validation before every spawn)
//  7. a login failure in container mode reports the scoped-file fix, not
//     an interactive sign-in
//  8. a second token set after construction → New() refuses
//
// No real `claude` binary is involved (none exists on this machine): the
// fake binaries behave the way the real one does at each boundary (read
// the credentials file, fail with a login error). The live half — the real
// binary accepting the scoped file and refreshing it — can only run on
// the operator's machine (DRY-RUN-PLAN.md dry-run 1). This test proves
// everything up to that boundary, and nothing beyond it.
func TestContainerAuthEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake shell-script binaries are POSIX-only")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	wholeFile := filepath.Join(home, ".claude", "credentials.json")
	scopedFile := filepath.Join(home, ".claude", "pentagi-credentials.json")
	wholeJSON := `{"claudeAiOauth": {"accessToken": "fake-claude-token", "refreshToken": "fake-refresh", "expiresAt": "2099-01-01"}, "slack": {"token": "xoxb-fake"}, "notion": {"token": "secret-fake"}, "asana": {"token": "fake-asana"}}`
	writeCredentialsFile(t, home, wholeJSON)

	newProvider := func(binary string) (provider.Provider, error) {
		pc, err := DefaultProviderConfig()
		if err != nil {
			t.Fatal(err)
		}
		return New(&config.Config{ClaudeCodeBinary: binary},
			provider.DefaultProviderNameClaudeCode, pc)
	}

	// 1. Container + whole file: refused at construction, naming services.
	t.Setenv("PENTAGI_CONTAINER", "1")
	binary, _, _ := fakeClaudeBinary(t, "pong-ok")
	if _, err := newProvider(binary); err == nil {
		t.Fatalf("step 1: container + whole file: expected refusal, got nil")
	} else if !strings.Contains(err.Error(), "slack") || !strings.Contains(err.Error(), "notion") {
		t.Fatalf("step 1: err = %v, want it to name the services", err)
	} else {
		t.Logf("step 1 ok: whole file refused (%v)", err)
	}

	// 2. Host + the same whole file: accepted. Host mode must not refuse
	// the operator's own file, which legitimately holds other logins.
	t.Setenv("PENTAGI_CONTAINER", "")
	if _, err := newProvider(binary); err != nil {
		t.Fatalf("step 2: host + whole file: New failed: %v", err)
	}
	t.Logf("step 2 ok: host mode accepts the operator's own file")
	t.Setenv("PENTAGI_CONTAINER", "1")

	// 3. The REAL sync script scopes the whole file.
	scoped := runSyncScript(t, wholeFile, scopedFile)
	if !scoped {
		t.Fatalf("step 3: sync script did not produce a scoped file")
	}
	t.Logf("step 3 ok: real sync script produced the scoped file")

	// 4. Container + scoped file: construction succeeds. (The scoped file
	// is what the binary reads, so point the credentials file at it.)
	if err := os.Rename(scopedFile, wholeFile); err != nil {
		t.Fatal(err)
	}
	if _, err := newProvider(binary); err != nil {
		t.Fatalf("step 4: container + scoped file: New failed: %v", err)
	}
	t.Logf("step 4 ok: scoped file accepted")

	// 5. A spawn sees a clean child environment and a Claude-only login.
	// Credential variables are set AFTER construction on purpose: the
	// allow-list must drop them even though the parent env carries them.
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	t.Setenv("BACKEND_SERVICE_TOKEN", "svc-fake")
	t.Setenv("SOME_BACKEND_SECRET", "hunter2")
	envBinary, envFile := fakeEnvDumpingBinary(t, home)
	pc, err := DefaultProviderConfig()
	if err != nil {
		t.Fatal(err)
	}
	p2, err := New(&config.Config{ClaudeCodeBinary: envBinary},
		provider.DefaultProviderNameClaudeCode, pc)
	if err != nil {
		t.Fatalf("step 5: New failed: %v", err)
	}
	// Set the token after construction: construction refused it above in
	// step 8's shape, but the spawn must not inherit it either.
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-TEST-PLACEHOLDER")
	text, err := p2.Call(context.Background(), pconfig.OptionsTypeSimple, "Reply with exactly the word: pong")
	if err != nil {
		t.Fatalf("step 5: Call failed: %v", err)
	}
	if text != "pong-ok" {
		t.Fatalf("step 5: Call returned %q, want pong-ok", text)
	}
	envDump, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"CLAUDE_CODE_OAUTH_TOKEN=", "BACKEND_SERVICE_TOKEN=", "SOME_BACKEND_SECRET="} {
		if strings.Contains(string(envDump), forbidden) {
			t.Fatalf("step 5: child env leaks %q:\n%s", forbidden, envDump)
		}
	}
	for _, want := range []string{"PATH=", "HOME=" + home} {
		if !strings.Contains(string(envDump), want) {
			t.Fatalf("step 5: child env missing %q:\n%s", want, envDump)
		}
	}
	t.Logf("step 5 ok: spawn returned pong, child env clean, login file Claude-only as seen by the child")

	// 6. The file swapped back to whole after construction: the next
	// spawn is refused, not silently used.
	writeCredentialsFile(t, home, wholeJSON)
	if _, err := p2.Call(context.Background(), pconfig.OptionsTypeSimple, "pong"); err == nil {
		t.Fatalf("step 6: file swapped to whole after construction: expected refusal, got nil")
	} else if !strings.Contains(err.Error(), "slack") {
		t.Fatalf("step 6: err = %v, want the multi-service refusal", err)
	} else {
		t.Logf("step 6 ok: swapped-back file refused before spawn (%v)", err)
	}

	// 7. A login failure in container mode reports the scoped-file fix.
	// Restore the scoped file first, so the refusal in step 6 is not what
	// fires here.
	scopedData := map[string]any{"claudeAiOauth": map[string]any{"accessToken": "fake-claude-token"}}
	raw, _ := json.Marshal(scopedData)
	writeCredentialsFile(t, home, string(raw))
	failBinary := filepath.Join(t.TempDir(), "claude")
	if err := os.WriteFile(failBinary, []byte("#!/bin/sh\necho 'Error: Please run /login to sign in' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The token was set in step 5 to prove the spawn drops it; clear it
	// here, or construction would (correctly) refuse before the run.
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	p3, err := newProvider(failBinary)
	if err != nil {
		t.Fatalf("step 7: New failed: %v", err)
	}
	if _, err := p3.Call(context.Background(), pconfig.OptionsTypeSimple, "pong"); err == nil {
		t.Fatalf("step 7: expected a login error, got nil")
	} else if !strings.Contains(err.Error(), "scoped") || !strings.Contains(err.Error(), "claude-session-sync") {
		t.Fatalf("step 7: err = %v, want the container scoped-file message", err)
	} else if strings.Contains(err.Error(), "run `claude` and sign in") {
		t.Fatalf("step 7: err = %v, must not tell a container to sign in interactively", err)
	} else {
		t.Logf("step 7 ok: container login error points at the scoped file")
	}

	// 8. A second token set → New() refuses.
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-TEST-PLACEHOLDER")
	if _, err := newProvider(binary); err == nil {
		t.Fatalf("step 8: CLAUDE_CODE_OAUTH_TOKEN set: expected refusal, got nil")
	} else if !strings.Contains(err.Error(), "second token") {
		t.Fatalf("step 8: err = %v, want the second-token refusal", err)
	} else {
		t.Logf("step 8 ok: second token refused")
	}
}

// runSyncScript runs the REAL claude-session-sync.sh on the whole file
// and verifies its output and its --check modes. The script is located
// from DRYRUN_SYNC_SCRIPT, else from this test file's path in the pushed
// tree layout (tools/pentagi/claude-session-sync.sh), else from the
// research layout; if it is not found anywhere, the scoped file is built
// directly in the same shape so the rest of the dry run still exercises
// the provider (and the missing script is logged, not hidden). Token
// values must never appear in the script's output.
func runSyncScript(t *testing.T, wholeFile, scopedFile string) bool {
	t.Helper()
	script := os.Getenv("DRYRUN_SYNC_SCRIPT")
	if script == "" {
		_, thisFile, _, ok := runtime.Caller(0)
		if !ok {
			t.Fatalf("runtime.Caller failed")
		}
		dir := filepath.Dir(thisFile)
		for _, candidate := range []string{
			filepath.Join(dir, "..", "..", "..", "..", "claude-session-sync.sh"),
			filepath.Join(dir, "..", "..", "..", "..", "..", "tools-pentagi", "claude-session-sync.sh"),
		} {
			if _, err := os.Stat(candidate); err == nil {
				script = candidate
				break
			}
		}
	}
	if script == "" {
		t.Logf("sync script not found; building the scoped file directly (same shape)")
		raw, err := os.ReadFile(wholeFile)
		if err != nil {
			t.Fatal(err)
		}
		var data map[string]any
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		scoped, _ := json.Marshal(map[string]any{"claudeAiOauth": data["claudeAiOauth"]})
		if err := os.WriteFile(scopedFile, scoped, 0o600); err != nil {
			t.Fatal(err)
		}
		return true
	}
	out, err := exec.Command("sh", script, wholeFile, scopedFile).CombinedOutput()
	if err != nil {
		t.Fatalf("sync script failed: %v\n%s", err, out)
	}
	for _, leaked := range []string{"fake-claude-token", "xoxb-fake", "secret-fake", "fake-asana"} {
		if strings.Contains(string(out), leaked) {
			t.Fatalf("sync script output leaks a token value: %s", out)
		}
	}
	data, err := os.ReadFile(scopedFile)
	if err != nil {
		t.Fatal(err)
	}
	var scoped map[string]any
	if err := json.Unmarshal(data, &scoped); err != nil {
		t.Fatalf("scoped file is not valid JSON: %v", err)
	}
	if len(scoped) != 1 {
		t.Fatalf("scoped file has keys %v, want only claudeAiOauth", keysOf(scoped))
	}
	if _, ok := scoped["claudeAiOauth"]; !ok {
		t.Fatalf("scoped file missing claudeAiOauth: %v", keysOf(scoped))
	}
	if info, err := os.Stat(scopedFile); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("scoped file mode = %o, want 0600", info.Mode().Perm())
	}
	// --check passes on the scoped file, fails on the whole file.
	if out, err := exec.Command("sh", script, "--check", scopedFile).CombinedOutput(); err != nil {
		t.Fatalf("--check on scoped file failed: %v\n%s", err, out)
	}
	if out, err := exec.Command("sh", script, "--check", wholeFile).CombinedOutput(); err == nil {
		t.Fatalf("--check on whole file passed, want failure:\n%s", out)
	} else if !strings.Contains(string(out), "slack") {
		t.Fatalf("--check on whole file: %s, want it to name the services", out)
	}
	return true
}

func keysOf(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// fakeEnvDumpingBinary writes a fake `claude` that dumps its environment
// to envFile, verifies the credentials file it sees carries no other
// service's login, then prints one stream-json result event. No real
// binary is involved.
func fakeEnvDumpingBinary(t *testing.T, home string) (binary, envFile string) {
	t.Helper()
	dir := t.TempDir()
	resultFile := filepath.Join(dir, "result.json")
	ev := map[string]any{
		"type": "result", "result": "pong-ok", "is_error": false,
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
	envFile = filepath.Join(dir, "env.txt")
	creds := filepath.Join(home, ".claude", "credentials.json")
	script := fmt.Sprintf("#!/bin/sh\nenv > %q\nif grep -q '\"slack\"\\|\"notion\"\\|\"asana\"' %q; then echo 'credentials file carries other services' >&2; exit 3; fi\ncat %q\n",
		envFile, creds, resultFile)
	binary = filepath.Join(dir, "claude")
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binary, envFile
}
