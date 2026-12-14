//go:build !linux

package engine

import "os/exec"

func configureChildProc(cmd *exec.Cmd) {}

func stopChildProc(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}
