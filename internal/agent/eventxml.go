package agent

import (
	"encoding/xml"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Windows events are rendered by the Event Log as XML. This file turns
// that XML into a Record whose message is "key=value" pairs, so socd's
// rules can match fields with a regex, e.g.
//
//	EventID=4625 Channel=Security TargetUserName=bob LogonType=3 IpAddress=203.0.113.9

type winEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       string `xml:"Level"`
		Keywords    string `xml:"Keywords"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID string `xml:"EventRecordID"`
		Execution     struct {
			ProcessID string `xml:"ProcessID,attr"`
		} `xml:"Execution"`
		Channel  string `xml:"Channel"`
		Security struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner struct {
			Fields []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	} `xml:"UserData"`
}

// Limits keep a message below socd's 64 KiB maximum.
const (
	maxWinValue   = 8 * 1024
	maxWinMessage = 60 * 1024
)

// Keyword bits on Security events.
const (
	auditFailure = 0x10000000000000
	auditSuccess = 0x20000000000000
)

// parseEventXML turns one rendered event into a Record. source is the
// state key of the channel the event was read from.
func parseEventXML(data []byte, source string) (Record, uint64, bool) {
	var e winEvent
	if err := xml.Unmarshal(data, &e); err != nil {
		return Record{}, 0, false
	}
	sys := e.System
	id, err := strconv.ParseUint(strings.TrimSpace(sys.EventRecordID), 10, 64)
	if err != nil {
		return Record{}, 0, false
	}
	r := Record{
		App:      sys.Provider.Name,
		ProcID:   sys.Execution.ProcessID,
		MsgID:    strings.TrimSpace(sys.EventID),
		Facility: FacilityUser,
		Severity: winSeverity(sys.Level, sys.Keywords),
		Source:   source,
		Cursor:   strconv.FormatUint(id, 10),
	}
	if r.ProcID == "0" {
		r.ProcID = ""
	}
	if t, err := time.Parse(time.RFC3339Nano, sys.TimeCreated.SystemTime); err == nil {
		r.Time = t
	}
	switch sys.Channel {
	case "Security":
		r.Facility = FacilityAuthPriv
	case "System":
		r.Facility = FacilityDaemon
	}

	var b strings.Builder
	kv := func(k, v string) {
		v = strings.TrimSpace(v)
		if v == "" || v == "-" {
			return
		}
		if b.Len() > maxWinMessage {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(quoteValue(v))
	}
	kv("EventID", r.MsgID)
	kv("Channel", sys.Channel)
	if sys.Keywords != "" {
		if k, err := strconv.ParseUint(strings.TrimPrefix(sys.Keywords, "0x"), 16, 64); err == nil {
			switch {
			case k&auditFailure != 0:
				kv("Audit", "failure")
			case k&auditSuccess != 0:
				kv("Audit", "success")
			}
		}
	}
	kv("UserSID", sys.Security.UserID)
	for i, d := range e.EventData.Data {
		name := d.Name
		if name == "" {
			name = "Data" + strconv.Itoa(i+1)
		}
		kv(name, d.Value)
	}
	for _, f := range e.UserData.Inner.Fields {
		kv(f.XMLName.Local, f.Value)
	}
	r.Message = b.String()
	return r, id, true
}

// quoteValue returns v as is when it is a single word, otherwise quoted
// with \" and \\ escaped and line breaks written as \n.
func quoteValue(v string) string {
	if len(v) > maxWinValue {
		v = v[:maxWinValue] + "…"
	}
	if !strings.ContainsAny(v, " \t\r\n\"\\=") {
		return v
	}
	var b strings.Builder
	b.Grow(len(v) + 2)
	b.WriteByte('"')
	for _, c := range v {
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
		case '\t':
			b.WriteByte(' ')
		default:
			b.WriteRune(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func winSeverity(level, keywords string) int {
	if k, err := strconv.ParseUint(strings.TrimPrefix(keywords, "0x"), 16, 64); err == nil && k&auditFailure != 0 {
		return SevWarning
	}
	switch strings.TrimSpace(level) {
	case "1":
		return SevCritical
	case "2":
		return SevError
	case "3":
		return SevWarning
	case "5":
		return SevDebug
	default:
		return SevInfo
	}
}

// maxQueryTerms keeps each XPath query well below the Event Log's limit
// on the number of expressions in one query.
const maxQueryTerms = 15

// eventQueries returns XPath queries that together select the events in ch
// with record ids in (after, upto]. Event ids are merged into ranges and
// split over several queries when there are many.
func eventQueries(ch Channel, after, upto uint64) []string {
	bounds := "EventRecordID>" + strconv.FormatUint(after, 10) + " and EventRecordID<=" + strconv.FormatUint(upto, 10)
	terms := idTerms(ch.EventIDs)
	if len(terms) == 0 {
		return []string{"*[System[" + bounds + "]]"}
	}
	var out []string
	for len(terms) > 0 {
		n := min(len(terms), maxQueryTerms)
		out = append(out, "*[System[("+strings.Join(terms[:n], " or ")+") and "+bounds+"]]")
		terms = terms[n:]
	}
	return out
}

// idTerms turns event ids into XPath terms, merging runs into ranges.
func idTerms(ids []int) []string {
	s := slices.Clone(ids)
	slices.Sort(s)
	s = slices.Compact(s)
	var terms []string
	for i := 0; i < len(s); {
		j := i
		for j+1 < len(s) && s[j+1] == s[j]+1 {
			j++
		}
		if j == i {
			terms = append(terms, "EventID="+strconv.Itoa(s[i]))
		} else {
			terms = append(terms, "(EventID>="+strconv.Itoa(s[i])+" and EventID<="+strconv.Itoa(s[j])+")")
		}
		i = j + 1
	}
	return terms
}
