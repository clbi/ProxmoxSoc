//go:build !linux && !darwin && !windows

package agent

func platformSources(c *Config) []Source { return nil }
