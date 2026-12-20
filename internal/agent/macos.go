package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"strconv"
	"time"
)

// MacOSLog reads the unified log through "log stream --style ndjson".
// After a restart it first catches up with "log show" from the last sent
// entry (at most a day back).
type MacOSLog struct {
	Predicate string
	Command   string // default "/usr/bin/log"
	Now       func() time.Time
}

func (m *MacOSLog) Name() string { return "macos-log" }

// macTimeLayout is the timestamp format of "log ... --style ndjson".
const macTimeLayout = "2006-01-02 15:04:05.000000-0700"

func (m *MacOSLog) Run(ctx context.Context, out chan<- Record, cursor string) error {
	cmd := m.Command
	if cmd == "" {
		cmd = "/usr/bin/log"
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	var last time.Time
	if t, err := time.Parse(time.RFC3339Nano, cursor); err == nil {
		last = t
	}
	emit := func(line []byte) error {
		r, ok := parseMacOSLog(line)
		if !ok || (!last.IsZero() && !r.Time.After(last)) {
			return nil
		}
		return send(ctx, out, r)
	}
	if !last.IsZero() && now().Sub(last) < 24*time.Hour {
		args := []string{"show", "--style", "ndjson", "--info", "--start", last.Format("2006-01-02 15:04:05-0700")}
		if m.Predicate != "" {
			args = append(args, "--predicate", m.Predicate)
		}
		err := runLines(ctx, cmd, args, emit)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// "log show" always ends; only a real failure is an error here.
		if err != nil && !errors.Is(err, errExited) {
			return err
		}
	}
	args := []string{"stream", "--style", "ndjson", "--level", "info"}
	if m.Predicate != "" {
		args = append(args, "--predicate", m.Predicate)
	}
	return runLines(ctx, cmd, args, emit)
}

type macEntry struct {
	Timestamp        string `json:"timestamp"`
	EventType        string `json:"eventType"`
	MessageType      string `json:"messageType"`
	EventMessage     string `json:"eventMessage"`
	ProcessImagePath string `json:"processImagePath"`
	ProcessID        int64  `json:"processID"`
	Subsystem        string `json:"subsystem"`
	Category         string `json:"category"`
}

// parseMacOSLog turns one ndjson line from "log stream" or "log show" into
// a Record. Lines that are not log entries (the "Filtering the log data"
// banner, activity events) are skipped.
func parseMacOSLog(line []byte) (Record, bool) {
	if len(line) == 0 || line[0] != '{' {
		return Record{}, false
	}
	var e macEntry
	if err := json.Unmarshal(line, &e); err != nil {
		return Record{}, false
	}
	if e.EventType != "" && e.EventType != "logEvent" {
		return Record{}, false
	}
	t, err := time.Parse(macTimeLayout, e.Timestamp)
	if err != nil {
		return Record{}, false
	}
	app := path.Base(e.ProcessImagePath)
	if app == "." || app == "/" {
		app = ""
	}
	r := Record{
		Time:     t,
		App:      app,
		MsgID:    e.Subsystem,
		Message:  e.EventMessage,
		Facility: FacilityUser,
		Severity: macSeverity(e.MessageType),
		Source:   "macos-log",
		Cursor:   t.Format(time.RFC3339Nano),
	}
	if e.ProcessID > 0 {
		r.ProcID = strconv.FormatInt(e.ProcessID, 10)
	}
	switch app {
	case "sshd", "sshd-session", "sudo", "su", "login", "authd", "loginwindow", "screensharingd", "sysadminctl", "dseditgroup":
		r.Facility = FacilityAuthPriv
	}
	return r, true
}

func macSeverity(t string) int {
	switch t {
	case "Fault":
		return SevCritical
	case "Error":
		return SevError
	case "Default":
		return SevNotice
	case "Debug":
		return SevDebug
	default:
		return SevInfo
	}
}
