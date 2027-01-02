//go:build !linux

package mcpadmin

import "os/exec"

func isolate(*exec.Cmd) {}
