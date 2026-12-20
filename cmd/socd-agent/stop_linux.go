//go:build linux

package main

import (
	"os/exec"
	"strings"
)

// stopReason reports "shutdown" when systemd is shutting the machine down
// or rebooting, and "stop" otherwise (e.g. systemctl stop).
func stopReason() string {
	out, _ := exec.Command("systemctl", "is-system-running").Output()
	if strings.TrimSpace(string(out)) == "stopping" {
		return "shutdown"
	}
	return "stop"
}
