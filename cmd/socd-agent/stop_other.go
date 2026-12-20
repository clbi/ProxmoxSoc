//go:build !linux && !windows

package main

// stopReason cannot tell a shutdown from "launchctl bootout" on macOS:
// both end the agent with SIGTERM.
func stopReason() string { return "unknown" }
