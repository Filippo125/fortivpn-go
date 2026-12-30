//go:build !darwin

package embedded

import "os/exec"

func isolateSignals(*exec.Cmd) {}
