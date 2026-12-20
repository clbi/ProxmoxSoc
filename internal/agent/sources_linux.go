//go:build linux

package agent

func platformSources(c *Config) []Source {
	if !c.Journald {
		return nil
	}
	return []Source{&Journald{Args: c.JournaldArgs}}
}
