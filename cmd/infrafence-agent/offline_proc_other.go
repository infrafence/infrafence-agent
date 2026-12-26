//go:build !linux && !freebsd && !darwin

package main

import "os/exec"

// setOwnProcessGroup: no process groups here; the context kills the
// command alone.
func setOwnProcessGroup(*exec.Cmd) {}
