//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func runAsService() (bool, error) { return false, nil }

func requireAdmin() error {
	if os.Geteuid() != 0 {
		return errNotRoot
	}
	return nil
}

func makePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// sh runs a command and includes its output in the error.
func sh(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
