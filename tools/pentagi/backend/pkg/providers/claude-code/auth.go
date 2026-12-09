package claudecode

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Auth — the operator's ACTIVE Claude session, never a second one.
//
// The PentAGI backend runs in a Docker container, and the `claude` child
// it spawns runs inside that container too — so the child needs the
// operator's Claude login inside the container. There are exactly two
// ways that can go wrong, and both are refused here:
//
//   - A second token/session (CLAUDE_CODE_OAUTH_TOKEN from `claude
//     setup-token`): a separate login for the same subscription. PentAGI
//     uses the active session, never another one.
//   - The whole ~/.claude/.credentials.json mounted into the container:
//     that file also holds OAuth tokens for other services, and the
//     container runs as root. Mounting it would hand the container every
//     one of those logins.
//
// The only supported container auth is the scoped active-session file:
// on the host, tools/pentagi/claude-session-sync.sh extracts ONLY the
// Claude login ("claudeAiOauth" — the active session's own token, no new
// session, no new token) into a separate file, and the container mounts
// only that file at ~/.claude/.credentials.json. On the host itself the
// saved login is used as-is: the file is the operator's own, in their own
// home, in the same trust domain as the backend.
//
// Enforcement is in code, not just docs: resolveAuth fails provider
// construction on a second token, and in a container it validates the
// credentials file's shape (key names only — token values are never read,
// logged, or returned) and refuses a file carrying other services'
// logins. The child environment is an explicit allow-list (childEnv), so
// no credential variable can leak into the child through the backend
// environment either.

// otherServiceKeys are the non-Claude services whose OAuth tokens have
// been observed sharing ~/.claude/.credentials.json.
var otherServiceKeys = []string{
	"asana", "atlassian", "figma", "intercom", "linear", "notion", "slack",
}

// claudeCredentialsKey is the only login a scoped credentials file may
// carry: the Claude login itself.
const claudeCredentialsKey = "claudeAiOauth"

// credentialsFileName is the file the `claude` binary reads its saved
// login from, relative to HOME.
const credentialsFileName = ".claude/credentials.json"

// authConfig is the auth posture resolved once at provider construction.
type authConfig struct {
	// inContainer reports whether the backend runs inside a container.
	inContainer bool
	// homeDir is the HOME the `claude` child will see.
	homeDir string
}

// detectContainerAt reports whether the backend runs inside a container,
// from a filesystem root and cgroup data. Split out for tests.
func detectContainerAt(root, cgroup string) bool {
	if _, err := os.Stat(filepath.Join(root, ".dockerenv")); err == nil {
		return true
	}
	lowered := strings.ToLower(cgroup)
	for _, marker := range []string{"docker", "kubepods", "containerd", "lxc"} {
		if strings.Contains(lowered, marker) {
			return true
		}
	}
	return false
}

// detectContainer reports whether this process runs inside a container.
// PENTAGI_CONTAINER=1 declares it explicitly (set it in the backend
// container's environment); otherwise /.dockerenv and /proc/self/cgroup
// are checked.
func detectContainer() bool {
	if os.Getenv("PENTAGI_CONTAINER") == "1" {
		return true
	}
	cgroup, _ := os.ReadFile("/proc/self/cgroup")
	return detectContainerAt("/", string(cgroup))
}

// offendingCredentialKeys walks a parsed credentials file and returns the
// non-Claude service names it finds (key names only — token values are
// never read, logged, or returned). It scans keys at every depth, so the
// file's layout does not matter.
func offendingCredentialKeys(data any) []string {
	found := map[string]struct{}{}
	var walk func(v any)
	walk = func(v any) {
		switch node := v.(type) {
		case map[string]any:
			for key, val := range node {
				lower := strings.ToLower(key)
				for _, svc := range otherServiceKeys {
					if strings.Contains(lower, svc) {
						found[svc] = struct{}{}
					}
				}
				// Any OAuth-style key that is not the Claude login.
				if strings.Contains(lower, "oauth") && !strings.Contains(lower, "claude") {
					found[key] = struct{}{}
				}
				walk(val)
			}
		case []any:
			for _, item := range node {
				walk(item)
			}
		}
	}
	walk(data)
	out := make([]string, 0, len(found))
	for name := range found {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// validateScopedCredentials checks the credentials file the `claude`
// binary would read from homeDir. A missing file is fine (the run then
// fails as not-logged-in, which is the correct signal that the mount is
// missing). A file carrying logins for other services is refused. Only
// key names are inspected — token values are never read, logged, or
// returned.
func validateScopedCredentials(homeDir string) error {
	path := filepath.Join(homeDir, credentialsFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("cannot read %s: %w", path, err)
	}
	var data any
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("credentials file %s is not valid JSON: refusing to run", path)
	}
	offenders := offendingCredentialKeys(data)
	if len(offenders) == 0 {
		return nil
	}
	return fmt.Errorf("credentials file %s contains logins for other services (%s): mount only the Claude login — create it on the host with tools/pentagi/claude-session-sync.sh and mount that file instead. Never mount the whole ~/.claude/.credentials.json into the container", path, strings.Join(offenders, ", "))
}

// resolveAuth resolves how the `claude` child authenticates, and fails
// closed on the two bad postures (second token; multi-service file in a
// container). On the host the saved login is used as-is.
func resolveAuth() (*authConfig, error) {
	if token := os.Getenv("CLAUDE_CODE_OAUTH_TOKEN"); token != "" {
		return nil, fmt.Errorf("CLAUDE_CODE_OAUTH_TOKEN is set: PentAGI uses the operator's active Claude session, not a second token — unset it and mount the scoped active-session file instead (tools/pentagi/claude-session-sync.sh; see README)")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("cannot determine HOME for claude auth: %w", err)
	}
	auth := &authConfig{inContainer: detectContainer(), homeDir: home}
	if auth.inContainer {
		if err := validateScopedCredentials(home); err != nil {
			return nil, err
		}
	}
	return auth, nil
}

// childEnvKeys is the explicit allow-list for the `claude` child's
// environment. The child used to inherit the whole backend environment,
// which is how a backend exporting any credential would leak it to the
// child. Only these keys pass through; everything else, including every
// credential variable, is dropped. The CONSOLE_* entries and CLAUDE_CONFIG_DIR
// are the shim's selectors, model, limits and binary or config paths. None
// carries a credential, and without them the shim runs on its defaults instead
// of the operator's render. CONSOLE_SANDBOX_IMAGE is deliberately absent: the
// container must never start a sandbox of its own.
var childEnvKeys = []string{
	"PATH", "HOME", "TERM", "LANG", "LC_ALL", "LC_CTYPE",
	"USER", "LOGNAME",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "no_proxy",
	"CONSOLE_BACKEND", "CONSOLE_ALLOW_SHELL", "CONSOLE_MODEL", "CONSOLE_IN_CONTAINER",
	"CONSOLE_MAX_TURNS", "CONSOLE_TIMEOUT_MS",
	"CONSOLE_CLAUDE_BIN", "CONSOLE_CMD_BIN", "CONSOLE_OPENCODE_BIN", "CONSOLE_OPENCODE_AGENT",
	"CLAUDE_CONFIG_DIR",
}

// childEnv builds the `claude` child's environment from the backend's:
// only the allow-listed keys, in allow-list order. No credential variable
// is ever passed through, on any path.
func childEnv() []string {
	env := make([]string, 0, len(childEnvKeys))
	for _, key := range childEnvKeys {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// loginErrorFor returns the not-logged-in error for the run context. In a
// container there is no interactive login to perform: the fix is the
// scoped active-session file, not a second token and not the whole
// credentials file.
func loginErrorFor(inContainer bool) error {
	if inContainer {
		return fmt.Errorf("%w: the container has no active Claude session — mount the scoped Claude-only credentials file at ~/.claude/.credentials.json (create it on the host with tools/pentagi/claude-session-sync.sh). Never mount the whole ~/.claude/.credentials.json: it holds logins for other services", ErrClaudeNotLoggedIn)
	}
	return loginError()
}
