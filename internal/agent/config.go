package agent

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Channel is a Windows Event Log channel to read, optionally only some
// event IDs.
type Channel struct {
	Name     string
	EventIDs []int
}

// String renders the channel as it is written in the config file.
func (c Channel) String() string {
	if len(c.EventIDs) == 0 {
		return c.Name
	}
	ids := make([]string, len(c.EventIDs))
	for i, id := range c.EventIDs {
		ids[i] = strconv.Itoa(id)
	}
	return c.Name + ": " + strings.Join(ids, ",")
}

// ParseChannel parses "Security" or "Security: 4624,4625".
func ParseChannel(s string) (Channel, error) {
	name, ids, _ := strings.Cut(s, ":")
	c := Channel{Name: strings.TrimSpace(name)}
	if c.Name == "" {
		return c, errors.New("tom kanal")
	}
	for _, f := range strings.FieldsFunc(ids, func(r rune) bool { return r == ',' || r == ' ' }) {
		id, err := strconv.Atoi(f)
		if err != nil || id < 0 || id > 65535 {
			return c, fmt.Errorf("kanal %s: ogiltigt händelse-id %q", c.Name, f)
		}
		c.EventIDs = append(c.EventIDs, id)
	}
	return c, nil
}

// Config is the agent's configuration.
type Config struct {
	Server     string // host:port of socd's TLS listener
	ServerName string // name in socd's certificate, if not the host in Server
	CA         string
	Cert       string
	Key        string
	Hostname   string // host name sent to socd
	StateFile  string
	Heartbeat  time.Duration

	Journald       bool     // Linux
	JournaldArgs   []string // extra journalctl arguments, e.g. "--unit=ssh"
	MacOSPredicate string   // macOS
	Channels       []Channel
}

// Paths used by default on this OS.
type Paths struct {
	ConfigDir string
	StateDir  string
	Binary    string
}

// DefaultPaths returns where the agent keeps its files on this OS.
func DefaultPaths() Paths {
	switch runtime.GOOS {
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		dir := filepath.Join(pd, "socd-agent")
		return Paths{ConfigDir: dir, StateDir: dir, Binary: filepath.Join(pf, "socd-agent", "socd-agent.exe")}
	case "darwin":
		return Paths{ConfigDir: "/etc/socd-agent", StateDir: "/var/db/socd-agent", Binary: "/usr/local/bin/socd-agent"}
	default:
		return Paths{ConfigDir: "/etc/socd-agent", StateDir: "/var/lib/socd-agent", Binary: "/usr/local/bin/socd-agent"}
	}
}

// DefaultConfigFile is the config file the agent reads when none is given.
func DefaultConfigFile() string {
	return filepath.Join(DefaultPaths().ConfigDir, "agent.conf")
}

// DefaultMacOSPredicate selects security-relevant entries from the unified
// log: sudo, su, SSH, screen sharing, Gatekeeper and XProtect, and
// changes to users and groups made with sysadminctl and dseditgroup.
// Everything else is far too chatty.
// opendirectoryd and loginwindow are left out: they log every user lookup
// and every app launch.
const DefaultMacOSPredicate = `process IN {"sshd", "sshd-session", "sudo", "su", "login", "screensharingd", "XProtect", "XProtectRemediator", "sysadminctl", "dseditgroup"}` +
	` OR subsystem IN {"com.apple.xprotect", "com.apple.syspolicy.exec"}` +
	` OR (process == "authd" AND messageType == error)`

// DefaultChannels are the Windows channels read when none are configured.
// Security is limited to logons, account and group changes, services,
// scheduled tasks, process creation and audit tampering.
func DefaultChannels() []Channel {
	return []Channel{
		{Name: "Security", EventIDs: []int{
			1102,                   // audit log cleared
			4624, 4625, 4648, 4740, // logons, explicit credentials, lockout
			4688,                         // process created (if auditing is on)
			4697, 4698, 4699, 4702, 4719, // service and task installed, audit policy
			4720, 4722, 4724, 4725, 4726, 4738, // user accounts
			4732, 4733, 4756, // group membership
		}},
		{Name: "System", EventIDs: []int{
			104,        // event log cleared
			7045,       // service installed
			7034, 7040, // service crashed, start type changed (e.g. disabled)
			1074, 6005, 6006, // shutdown, restart, event log started and stopped
		}},
		{Name: "Microsoft-Windows-Windows Defender/Operational", EventIDs: []int{
			1006, 1116, 1117, 1118, 1119, // malware found and acted on
			5001, 5007, 5010, 5012, // protection turned off, settings changed
		}},
		{Name: "Microsoft-Windows-PowerShell/Operational", EventIDs: []int{4104}}, // script block logging
		{Name: "Microsoft-Windows-TaskScheduler/Operational", EventIDs: []int{106, 140, 141}},
		{Name: "Microsoft-Windows-Sysmon/Operational"}, // if Sysmon is installed
	}
}

// LoadConfig reads a config file of "key = value" lines. "#" starts a
// comment; windows-channel and journald-arg may be repeated.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := &Config{Journald: true, Heartbeat: 5 * time.Minute, MacOSPredicate: DefaultMacOSPredicate}
	var channels []Channel
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: väntade nyckel = värde", path, n)
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "server":
			c.Server = val
		case "server-name":
			c.ServerName = val
		case "ca":
			c.CA = val
		case "cert":
			c.Cert = val
		case "key":
			c.Key = val
		case "hostname":
			c.Hostname = val
		case "state":
			c.StateFile = val
		case "heartbeat":
			d, err := time.ParseDuration(val)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: heartbeat: %v", path, n, err)
			}
			c.Heartbeat = d
		case "journald":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: journald: %v", path, n, err)
			}
			c.Journald = b
		case "journald-arg":
			c.JournaldArgs = append(c.JournaldArgs, val)
		case "macos-predicate":
			c.MacOSPredicate = val
		case "windows-channel":
			ch, err := ParseChannel(val)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %v", path, n, err)
			}
			channels = append(channels, ch)
		default:
			return nil, fmt.Errorf("%s:%d: okänd nyckel %q", path, n, key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	c.Channels = channels
	if len(c.Channels) == 0 {
		c.Channels = DefaultChannels()
	}
	// Relative paths are relative to the config file, so the whole
	// directory can be moved.
	dir := filepath.Dir(path)
	for _, p := range []*string{&c.CA, &c.Cert, &c.Key, &c.StateFile} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	if c.StateFile == "" {
		c.StateFile = filepath.Join(DefaultPaths().StateDir, "state.json")
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	if c.Server == "" {
		return errors.New("server saknas")
	}
	if _, _, err := net.SplitHostPort(c.Server); err != nil {
		return fmt.Errorf("server %q: %v (ange värd:port, t.ex. socd.lan:6514)", c.Server, err)
	}
	if c.CA == "" || c.Cert == "" || c.Key == "" {
		return errors.New("ca, cert och key måste anges")
	}
	if c.Heartbeat < 0 {
		return errors.New("heartbeat får inte vara negativ")
	}
	return nil
}

// HostName returns the configured host name, or the machine's short name.
func (c *Config) HostName() string {
	if c.Hostname != "" {
		return c.Hostname
	}
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	h, _, _ = strings.Cut(h, ".")
	return strings.ToLower(h)
}
