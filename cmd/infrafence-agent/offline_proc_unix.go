//go:build linux || freebsd || darwin

package main

import (
	"os/exec"
	"syscall"
)

// setOwnProcessGroup starts cmd in a process group of its own and makes
// the context's cancel kill the whole group, so children the alert
// command started (curl, mail, sleep) do not outlive the timeout.
func setOwnProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative pid: the group (pgid == the child's pid with Setpgid).
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}
