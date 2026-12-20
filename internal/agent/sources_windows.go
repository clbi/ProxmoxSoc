//go:build windows

package agent

func platformSources(c *Config) []Source {
	var out []Source
	for _, ch := range c.Channels {
		out = append(out, &EventLog{Channel: ch})
	}
	return out
}
