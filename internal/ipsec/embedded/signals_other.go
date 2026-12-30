//go:build !darwin && !linux

package embedded

import "os/exec"

func isolateSignals(*exec.Cmd) {}
