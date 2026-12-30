//go:build darwin || linux

package embedded

import (
	"os/exec"
	"syscall"
)

// Ctrl-C must reach the client first so it can unload the SA over VICI.
func isolateSignals(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
