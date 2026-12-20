//go:build darwin

package agent

func platformSources(c *Config) []Source {
	return []Source{&MacOSLog{Predicate: c.MacOSPredicate}}
}
