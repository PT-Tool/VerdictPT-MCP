//go:build windows

package claudecode

import (
	"os/exec"
	"syscall"
)

// hideWindow hides the child's console window on Windows, as
// claude-run.mjs does with windowsHide: true. A long-running server whose
// console goes stale can otherwise get its child processes killed on
// startup (0xC0000142).
func hideWindow(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
}
