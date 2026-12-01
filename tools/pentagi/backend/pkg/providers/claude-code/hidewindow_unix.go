//go:build !windows

package claudecode

import "os/exec"

// hideWindow is a no-op outside Windows: there is no console window to hide.
func hideWindow(cmd *exec.Cmd) {}
