package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Journald reads the systemd journal through "journalctl -f -o json".
type Journald struct {
	Args    []string // extra journalctl arguments
	Command string   // default "journalctl"
}

func (j *Journald) Name() string { return "journald" }

func (j *Journald) Run(ctx context.Context, out chan<- Record, cursor string) error {
	cmd := j.Command
	if cmd == "" {
		cmd = "journalctl"
	}
	args := []string{"--follow", "--output=json", "--no-pager", "--quiet"}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	} else {
		args = append(args, "--lines=0") // start with new entries
	}
	args = append(args, j.Args...)
	read := 0
	err := runLines(ctx, cmd, args, func(line []byte) error {
		read++
		r, ok := parseJournal(line)
		if !ok {
			return nil
		}
		return send(ctx, out, r)
	})
	// The saved entry may have been rotated away; start over from now
	// rather than fail forever.
	if cursor != "" && read == 0 && ctx.Err() == nil && err != nil && strings.Contains(strings.ToLower(err.Error()), "cursor") {
		return j.Run(ctx, out, "")
	}
	return err
}

// parseJournal turns one line of "journalctl -o json" into a Record.
func parseJournal(line []byte) (Record, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(line, &m); err != nil {
		return Record{}, false
	}
	str := func(k string) string { return journalValue(m[k]) }
	r := Record{
		Source:   "journald",
		Cursor:   str("__CURSOR"),
		Message:  str("MESSAGE"),
		App:      str("SYSLOG_IDENTIFIER"),
		ProcID:   str("_PID"),
		Facility: FacilityUser,
		Severity: SevInfo,
	}
	if r.App == "" {
		r.App = str("_COMM")
	}
	if r.ProcID == "" {
		r.ProcID = str("SYSLOG_PID")
	}
	if us, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64); err == nil {
		r.Time = time.UnixMicro(us)
	}
	if p, err := strconv.Atoi(str("PRIORITY")); err == nil {
		r.Severity = p
	}
	if f, err := strconv.Atoi(str("SYSLOG_FACILITY")); err == nil {
		r.Facility = f
	}
	if r.Message == "" && r.App == "" {
		return Record{}, false
	}
	return r, true
}

// journalValue decodes a journal JSON field: a string, an array of bytes
// for binary data, or an array of those when a field repeats (the first
// is used).
func journalValue(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []byte
	var nums []int
	if json.Unmarshal(raw, &nums) == nil {
		b = make([]byte, len(nums))
		for i, n := range nums {
			b[i] = byte(n)
		}
		return strings.ToValidUTF8(string(b), string(utf8.RuneError))
	}
	var many []json.RawMessage
	if json.Unmarshal(raw, &many) == nil && len(many) > 0 {
		return journalValue(many[0])
	}
	return ""
}
