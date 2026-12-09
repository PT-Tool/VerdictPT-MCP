package claudecode

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pentagi/pkg/config"
	"pentagi/pkg/providers/provider"
)

// Auth tests need no `claude` binary and spawn no process, except the New()
// tests, which use the fake shell-script binary from claudecode_test.go.
// They cover the container auth boundary: the active session only, never a
// second token, never a credentials file carrying other services' logins.

func TestDetectContainer(t *testing.T) {
	// /.dockerenv present.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".dockerenv"), []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	if !detectContainerAt(dir, "") {
		t.Fatalf("dockerenv present: expected container, got host")
	}

	// cgroup markers.
	for _, cgroup := range []string{
		"12:devices:/docker/abc123",
		"0::/kubepods/burstable/pod123",
		"1:name=systemd:/containerd/xyz",
		"5:cpu:/lxc/pentagi",
	} {
		if !detectContainerAt(t.TempDir(), cgroup) {
			t.Fatalf("cgroup %q: expected container, got host", cgroup)
		}
	}

	// Plain host: no marker anywhere.
	if detectContainerAt(t.TempDir(), "12:devices:/\n11:memory:/user.slice") {
		t.Fatalf("plain host cgroup: expected host, got container")
	}
}

func writeCredentialsFile(t *testing.T, homeDir, content string) {
	t.Helper()
	claudeDir := filepath.Join(homeDir, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "credentials.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestValidateScopedCredentials(t *testing.T) {
	// Missing file: nothing to leak; the run then fails as not-logged-in.
	if err := validateScopedCredentials(t.TempDir()); err != nil {
		t.Fatalf("missing file: got %v, want nil", err)
	}

	// Claude-only file: the scoped active session. Passes.
	home := t.TempDir()
	writeCredentialsFile(t, home, `{"claudeAiOauth": {"accessToken": "fake-claude", "refreshToken": "fake-refresh", "expiresAt": "2099-01-01"}}`)
	if err := validateScopedCredentials(home); err != nil {
		t.Fatalf("Claude-only file: got %v, want nil", err)
	}

	// The observed bad file: Claude plus other services' logins. Refused,
	// naming the services — and never the token values.
	home = t.TempDir()
	writeCredentialsFile(t, home, `{"claudeAiOauth": {"accessToken": "fake-claude"}, "slack": {"token": "xoxb-fake"}, "notion": {"token": "secret-fake"}, "asana": {"token": "fake"}}`)
	err := validateScopedCredentials(home)
	if err == nil {
		t.Fatalf("multi-service file: expected refusal, got nil")
	}
	for _, svc := range []string{"slack", "notion", "asana"} {
		if !strings.Contains(err.Error(), svc) {
			t.Fatalf("err = %v, want it to name %s", err, svc)
		}
	}
	if strings.Contains(err.Error(), "xoxb-fake") || strings.Contains(err.Error(), "secret-fake") {
		t.Fatalf("err = %v, must never contain a token value", err)
	}

	// Nested service keys are caught too: the file's layout does not matter.
	home = t.TempDir()
	writeCredentialsFile(t, home, `{"claudeAiOauth": {"accessToken": "fake-claude"}, "mcp": {"figma": {"token": "fake"}}}`)
	if err := validateScopedCredentials(home); err == nil {
		t.Fatalf("nested figma login: expected refusal, got nil")
	} else if !strings.Contains(err.Error(), "figma") {
		t.Fatalf("err = %v, want it to name figma", err)
	}

	// Malformed JSON is refused, not silently used.
	home = t.TempDir()
	writeCredentialsFile(t, home, `{oops`)
	if err := validateScopedCredentials(home); err == nil {
		t.Fatalf("malformed JSON: expected refusal, got nil")
	}
}

func TestChildEnv(t *testing.T) {
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("HOME", "/root")
	t.Setenv("TERM", "xterm")
	t.Setenv("HTTP_PROXY", "http://proxy:8080")
	t.Setenv("CONSOLE_BACKEND", "opencode")
	t.Setenv("CONSOLE_ALLOW_SHELL", "1")
	t.Setenv("CONSOLE_MODEL", "deepseek/deepseek-v4-flash")
	t.Setenv("CONSOLE_IN_CONTAINER", "1")
	t.Setenv("CONSOLE_SANDBOX_IMAGE", "pentagi-claude:local")
	t.Setenv("CLAUDE_CONFIG_DIR", "/opt/pentagi/claude-config")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-fake")
	t.Setenv("BACKEND_SERVICE_TOKEN", "svc-fake")
	t.Setenv("SOME_BACKEND_SECRET", "hunter2")

	env := childEnv()
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		"PATH=/usr/bin:/bin", "HOME=/root", "TERM=xterm", "HTTP_PROXY=http://proxy:8080",
		"CONSOLE_BACKEND=opencode", "CONSOLE_ALLOW_SHELL=1", "CONSOLE_MODEL=deepseek/deepseek-v4-flash",
		"CONSOLE_IN_CONTAINER=1", "CLAUDE_CONFIG_DIR=/opt/pentagi/claude-config",
	} {
		if !has(want) {
			t.Fatalf("child env missing %q: %v", want, env)
		}
	}
	for _, forbidden := range []string{"CLAUDE_CODE_OAUTH_TOKEN=", "BACKEND_SERVICE_TOKEN=", "SOME_BACKEND_SECRET=", "CONSOLE_SANDBOX_IMAGE="} {
		if has(forbidden) {
			t.Fatalf("child env leaks %q: %v", forbidden, env)
		}
	}
}

func TestNewRefusesSetupToken(t *testing.T) {
	binary, _, _ := fakeClaudeBinary(t, "ok")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-fake-second-session")
	pc, err := DefaultProviderConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(&config.Config{ClaudeCodeBinary: binary},
		provider.DefaultProviderNameClaudeCode, pc); err == nil {
		t.Fatalf("New with CLAUDE_CODE_OAUTH_TOKEN set: expected refusal, got nil")
	} else if !strings.Contains(err.Error(), "active") || !strings.Contains(err.Error(), "second token") {
		t.Fatalf("err = %v, want the active-session / second-token refusal", err)
	}
}

func TestNewRefusesWholeFileInContainer(t *testing.T) {
	binary, _, _ := fakeClaudeBinary(t, "ok")
	pc, err := DefaultProviderConfig()
	if err != nil {
		t.Fatal(err)
	}

	// Container + whole multi-service file: refused at construction.
	home := t.TempDir()
	writeCredentialsFile(t, home, `{"claudeAiOauth": {"accessToken": "fake-claude"}, "slack": {"token": "xoxb-fake"}, "linear": {"token": "fake"}}`)
	t.Setenv("PENTAGI_CONTAINER", "1")
	t.Setenv("HOME", home)
	if _, err := New(&config.Config{ClaudeCodeBinary: binary},
		provider.DefaultProviderNameClaudeCode, pc); err == nil {
		t.Fatalf("container + multi-service file: expected refusal, got nil")
	} else if !strings.Contains(err.Error(), "slack") || !strings.Contains(err.Error(), "linear") {
		t.Fatalf("err = %v, want it to name the services", err)
	}

	// Container + scoped Claude-only file: construction succeeds.
	home = t.TempDir()
	writeCredentialsFile(t, home, `{"claudeAiOauth": {"accessToken": "fake-claude", "refreshToken": "fake-refresh"}}`)
	t.Setenv("HOME", home)
	if _, err := New(&config.Config{ClaudeCodeBinary: binary},
		provider.DefaultProviderNameClaudeCode, pc); err != nil {
		t.Fatalf("container + scoped file: New failed: %v", err)
	}
}
