//go:build windows

package main

// stopReason is used when the agent runs in the foreground; the service
// handler knows whether Windows is shutting down.
func stopReason() string { return "stop" }
