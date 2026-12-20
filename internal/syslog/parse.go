// Package syslog parses RFC 5424 and RFC 3164 syslog messages and reads
// RFC 6587 framed streams.
package syslog

import (
	"strconv"
	"strings"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
)

// Parse turns one syslog message into an Event. It never fails: a message
// it cannot understand is kept as-is in Message and Raw, with the receive
// time as timestamp.
func Parse(raw string, received time.Time) event.Event {
	raw = strings.TrimRight(raw, "\r\n\x00")
	ev := event.Event{
		Received:  received,
		Timestamp: received,
		Facility:  -1,
		Severity:  -1,
		Message:   raw,
		Raw:       raw,
	}

	rest, pri, ok := parsePRI(raw)
	if !ok {
		// Some senders (e.g. UniFi gateways) leave out <PRI> but otherwise
		// send RFC 3164. Parse those; keep anything else as-is.
		if _, _, isTime := parse3164Time(raw, received); isTime {
			parse3164(raw, &ev)
			parseCEF(&ev)
		}
		return ev
	}
	ev.Facility, ev.Severity = pri/8, pri%8
	ev.Message = rest

	if strings.HasPrefix(rest, "1 ") {
		parse5424(rest[2:], &ev)
	} else {
		parse3164(rest, &ev)
	}
	parseCEF(&ev)
	return ev
}

// parseCEF fills in fields from an ArcSight CEF message
// ("CEF:Version|Vendor|Product|DeviceVersion|SignatureID|Name|Severity|Extension"),
// which UniFi and many firewalls send. App becomes the product in lower
// case with dashes (UniFi: "unifi-network") unless the syslog header named
// one, MsgID the signature ID, and Severity is mapped from the CEF severity
// when the header had none. Message keeps the whole CEF text so rules can
// match on extension fields.
func parseCEF(ev *event.Event) {
	if !strings.HasPrefix(ev.Message, "CEF:") {
		return
	}
	h := splitCEFHeader(ev.Message[len("CEF:"):])
	if len(h) < 7 {
		return
	}
	if ev.App == "" {
		ev.App = strings.ToLower(strings.Join(strings.Fields(h[2]), "-"))
	}
	if ev.MsgID == "" {
		ev.MsgID = h[4]
	}
	if ev.Severity < 0 {
		ev.Severity = cefSeverity(h[6])
	}
}

// splitCEFHeader splits the seven header fields on unescaped '|'. The last
// element, if any, is the extension.
func splitCEFHeader(s string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if len(out) == 7 {
			out = append(out, s[i:])
			return out
		}
		switch {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '|' || s[i+1] == '\\'):
			b.WriteByte(s[i+1])
			i++
		case c == '|':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	if len(out) < 7 {
		out = append(out, b.String())
	}
	return out
}

// cefSeverity maps CEF severity (0-10, or Low/Medium/High/Very-High) to a
// syslog severity.
func cefSeverity(s string) int {
	switch strings.ToLower(s) {
	case "low":
		return 6
	case "medium":
		return 4
	case "high":
		return 3
	case "very-high":
		return 2
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	switch {
	case n <= 3:
		return 6 // informational
	case n <= 6:
		return 4 // warning
	case n <= 8:
		return 3 // error
	default:
		return 2 // critical
	}
}

func parsePRI(s string) (rest string, pri int, ok bool) {
	if len(s) < 3 || s[0] != '<' {
		return s, 0, false
	}
	end := strings.IndexByte(s, '>')
	if end < 2 || end > 4 {
		return s, 0, false
	}
	n, err := strconv.Atoi(s[1:end])
	if err != nil || n < 0 || n > 191 {
		return s, 0, false
	}
	return s[end+1:], n, true
}

// parse5424 handles: TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD [MSG]
func parse5424(s string, ev *event.Event) {
	fields := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		f, r, found := strings.Cut(s, " ")
		fields = append(fields, f)
		s = r
		if !found {
			s = ""
			break
		}
	}
	if len(fields) < 5 {
		return
	}
	if t, err := time.Parse(time.RFC3339Nano, fields[0]); err == nil {
		ev.Timestamp = t
	}
	ev.Host = nilvalue(fields[1])
	ev.App = nilvalue(fields[2])
	ev.ProcID = nilvalue(fields[3])
	ev.MsgID = nilvalue(fields[4])

	msg := skipStructuredData(s)
	msg = strings.TrimPrefix(msg, "\ufeff") // BOM
	// rsyslog keeps the space that followed the tag in RFC 3164 input.
	ev.Message = strings.TrimLeft(msg, " ")
}

func nilvalue(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// skipStructuredData returns what follows the STRUCTURED-DATA field.
func skipStructuredData(s string) string {
	if strings.HasPrefix(s, "-") {
		return strings.TrimPrefix(s[1:], " ")
	}
	i := 0
	for i < len(s) && s[i] == '[' {
		inQuote := false
		for i < len(s) {
			c := s[i]
			if inQuote {
				if c == '\\' {
					i += 2
					continue
				}
				if c == '"' {
					inQuote = false
				}
			} else if c == '"' {
				inQuote = true
			} else if c == ']' {
				i++
				break
			}
			i++
		}
	}
	if i > len(s) {
		return ""
	}
	return strings.TrimPrefix(s[i:], " ")
}

// parse3164 handles "Mmm dd hh:mm:ss host tag[pid]: msg" and the variant
// with an RFC 3339 timestamp that rsyslog and many devices emit.
func parse3164(s string, ev *event.Event) {
	rest, ts, ok := parse3164Time(s, ev.Received)
	if !ok {
		parseTag(s, ev)
		return
	}
	ev.Timestamp = ts

	host, r, found := strings.Cut(rest, " ")
	if !found {
		ev.Message = rest
		return
	}
	// Some senders (e.g. UniFi) leave out the hostname; a tag ends with ':'.
	if strings.HasSuffix(host, ":") || strings.Contains(host, "[") {
		parseTag(rest, ev)
		return
	}
	ev.Host = host
	parseTag(r, ev)
}

func parse3164Time(s string, received time.Time) (string, time.Time, bool) {
	// RFC 3339 variant.
	if len(s) > 19 && s[4] == '-' && s[10] == 'T' {
		f, r, _ := strings.Cut(s, " ")
		if t, err := time.Parse(time.RFC3339Nano, f); err == nil {
			return r, t, true
		}
	}
	// "Jan  2 15:04:05" is 15 bytes.
	if len(s) < 16 || s[15] != ' ' {
		return s, time.Time{}, false
	}
	t, err := time.ParseInLocation(time.Stamp, s[:15], time.Local)
	if err != nil {
		return s, time.Time{}, false
	}
	// No year in RFC 3164: assume the one that puts the time closest to now.
	year := received.In(time.Local).Year()
	t = t.AddDate(year, 0, 0)
	if t.After(received.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return s[16:], t, true
}

// parseTag splits "tag[pid]: msg" or "tag: msg".
func parseTag(s string, ev *event.Event) {
	ev.Message = s
	colon := strings.Index(s, ": ")
	if colon <= 0 || colon > 64 || strings.ContainsAny(s[:colon], " ") {
		return
	}
	tag := s[:colon]
	ev.Message = s[colon+2:]
	if open := strings.IndexByte(tag, '['); open > 0 && strings.HasSuffix(tag, "]") {
		ev.App = tag[:open]
		ev.ProcID = tag[open+1 : len(tag)-1]
		return
	}
	ev.App = tag
}
