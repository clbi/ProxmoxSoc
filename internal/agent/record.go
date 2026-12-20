// Package agent ships a machine's own logs (journald on Linux, the unified
// log on macOS, the Event Log on Windows) to socd as RFC 5424 syslog over
// TLS with a client certificate.
package agent

import (
	"strconv"
	"strings"
	"time"
)

// Syslog facilities used by the sources.
const (
	FacilityUser     = 1
	FacilityDaemon   = 3
	FacilityAuth     = 4
	FacilityAuthPriv = 10
)

// Syslog severities.
const (
	SevCritical = 2
	SevError    = 3
	SevWarning  = 4
	SevNotice   = 5
	SevInfo     = 6
	SevDebug    = 7
)

// Record is one log entry read from the local machine.
type Record struct {
	Time     time.Time
	App      string
	ProcID   string
	MsgID    string
	Facility int
	Severity int
	Message  string

	// Source names the reader that produced the record, and Cursor is the
	// position to resume from once the record has been sent. An empty
	// Cursor leaves the saved position as it is.
	Source string
	Cursor string
}

// Format renders r as an RFC 5424 message for host. Fields that do not fit
// the protocol (spaces, control characters, overlong values) are cleaned
// rather than rejected, so a message is never lost.
func Format(r Record, host string) string {
	pri := clamp(r.Facility, 0, 23, FacilityUser)*8 + clamp(r.Severity, 0, 7, SevInfo)
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	var b strings.Builder
	b.Grow(len(r.Message) + 96)
	b.WriteByte('<')
	b.WriteString(strconv.Itoa(pri))
	b.WriteString(">1 ")
	b.WriteString(t.Format("2006-01-02T15:04:05.000000Z07:00"))
	b.WriteByte(' ')
	b.WriteString(header(host, 255))
	b.WriteByte(' ')
	b.WriteString(header(r.App, 48))
	b.WriteByte(' ')
	b.WriteString(header(r.ProcID, 128))
	b.WriteByte(' ')
	b.WriteString(header(r.MsgID, 32))
	b.WriteString(" - ")
	b.WriteString(strings.TrimRight(r.Message, "\r\n"))
	return b.String()
}

func clamp(v, lo, hi, def int) int {
	if v < lo || v > hi {
		return def
	}
	return v
}

// header returns s as an RFC 5424 header field: printable ASCII without
// spaces, at most max bytes, "-" when empty.
func header(s string, max int) string {
	if s == "" {
		return "-"
	}
	b := []byte(s)
	for i, c := range b {
		if c <= ' ' || c > '~' {
			b[i] = '_'
		}
	}
	if len(b) > max {
		b = b[:max]
	}
	return string(b)
}
