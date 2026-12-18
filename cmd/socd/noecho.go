package main

import (
	"os"
	"os/exec"
)

// noEcho turns off terminal echo via stty, if stdin is a terminal. It
// returns a function that turns echo back on.
func noEcho() func() {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return func() {}
	}
	cmd := exec.Command("stty", "-echo")
	cmd.Stdin = os.Stdin
	if cmd.Run() != nil {
		return func() {}
	}
	return func() {
		c := exec.Command("stty", "echo")
		c.Stdin = os.Stdin
		c.Run()
	}
}
