package syslog

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	received := time.Date(2026, 12, 18, 13, 10, 0, 0, time.UTC)
	tests := []struct {
		name               string
		raw                string
		host, app, procid  string
		msgid              string
		facility, severity int
		message            string
		ts                 time.Time // zero: don't check
	}{
		{
			name: "rfc3164 sshd",
			raw:  "<38>Dec 18 14:02:11 pve sshd[12345]: Failed password for root from 203.0.113.7 port 51234 ssh2",
			host: "pve", app: "sshd", procid: "12345",
			facility: 4, severity: 6,
			message: "Failed password for root from 203.0.113.7 port 51234 ssh2",
		},
		{
			name: "rfc5424 pvedaemon",
			raw:  "<86>1 2026-12-18T14:02:11.123456+01:00 pve pvedaemon 1234 - - authentication failure; rhost=::ffff:192.168.1.50 user=root@pam msg=Authentication failure",
			host: "pve", app: "pvedaemon", procid: "1234",
			facility: 10, severity: 6,
			message: "authentication failure; rhost=::ffff:192.168.1.50 user=root@pam msg=Authentication failure",
			ts:      time.Date(2026, 12, 18, 13, 2, 11, 123456000, time.UTC),
		},
		{
			name: "rfc5424 structured data",
			raw:  `<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] An application event log entry`,
			host: "mymachine.example.com", app: "evntslog", msgid: "ID47",
			facility: 20, severity: 5,
			message: "An application event log entry",
		},
		{
			name: "rfc5424 escaped bracket in sd",
			raw:  `<14>1 2026-12-18T14:00:00Z h a - - [x@1 k="a\]b"][y@1 z="1"] msg here`,
			host: "h", app: "a", facility: 1, severity: 6,
			message: "msg here",
		},
		{
			name: "rfc5424 no message",
			raw:  "<14>1 2026-12-18T14:00:00Z h a - - -",
			host: "h", app: "a", facility: 1, severity: 6,
			message: "",
		},
		{
			name: "rfc3339 timestamp in 3164 layout",
			raw:  "<86>2026-12-18T14:05:00.000000+01:00 web01 sudo: claes : TTY=pts/0 ; COMMAND=/usr/bin/apt update",
			host: "web01", app: "sudo",
			facility: 10, severity: 6,
			message: "claes : TTY=pts/0 ; COMMAND=/usr/bin/apt update",
			ts:      time.Date(2026, 12, 18, 13, 5, 0, 0, time.UTC),
		},
		{
			name: "no hostname",
			raw:  "<14>Dec 18 14:04:00 kernel: something happened",
			app:  "kernel", facility: 1, severity: 6,
			message: "something happened",
		},
		{
			name: "unifi cef without PRI",
			raw:  "Dec 20 11:03:45 Firewall-UDR CEF:0|Ubiquiti|UniFi Network|11.1.61|402|WiFi Client Roamed|1|UNIFIcategory=Client Devices UNIFIhost=Firewall UDR",
			host: "Firewall-UDR", app: "unifi-network", msgid: "402",
			facility: -1, severity: 6,
			message: "CEF:0|Ubiquiti|UniFi Network|11.1.61|402|WiFi Client Roamed|1|UNIFIcategory=Client Devices UNIFIhost=Firewall UDR",
		},
		{
			name: "cef with PRI, escaped pipe, high severity",
			raw:  `<134>Dec 20 11:05:00 gw CEF:0|Ubiquiti|UniFi Network|11.1.61|2001|Threat a\|b detected|9|src=203.0.113.9 dst=192.168.200.14`,
			host: "gw", app: "unifi-network", msgid: "2001",
			facility: 16, severity: 6,
			message: `CEF:0|Ubiquiti|UniFi Network|11.1.61|2001|Threat a\|b detected|9|src=203.0.113.9 dst=192.168.200.14`,
		},
		{
			name: "cef severity used when header has none",
			raw:  "Dec 20 11:05:00 gw CEF:0|Ubiquiti|UniFi Network|11.1.61|2001|Threat|9|src=203.0.113.9",
			host: "gw", app: "unifi-network", msgid: "2001",
			facility: -1, severity: 2,
			message: "CEF:0|Ubiquiti|UniFi Network|11.1.61|2001|Threat|9|src=203.0.113.9",
		},
		{
			name: "3164 without PRI",
			raw:  "Dec 18 14:04:00 host1 app[7]: hello",
			host: "host1", app: "app", procid: "7",
			facility: -1, severity: -1,
			message: "hello",
		},
		{
			name:     "no PRI",
			raw:      "just some text",
			facility: -1, severity: -1,
			message: "just some text",
		},
		{
			name:     "bad PRI",
			raw:      "<999>hello",
			facility: -1, severity: -1,
			message: "<999>hello",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := Parse(tt.raw, received)
			if ev.Host != tt.host || ev.App != tt.app || ev.ProcID != tt.procid || ev.MsgID != tt.msgid {
				t.Errorf("host/app/procid/msgid = %q/%q/%q/%q, want %q/%q/%q/%q",
					ev.Host, ev.App, ev.ProcID, ev.MsgID, tt.host, tt.app, tt.procid, tt.msgid)
			}
			if ev.Facility != tt.facility || ev.Severity != tt.severity {
				t.Errorf("facility/severity = %d/%d, want %d/%d", ev.Facility, ev.Severity, tt.facility, tt.severity)
			}
			if ev.Message != tt.message {
				t.Errorf("message = %q, want %q", ev.Message, tt.message)
			}
			if !tt.ts.IsZero() && !ev.Timestamp.Equal(tt.ts) {
				t.Errorf("timestamp = %v, want %v", ev.Timestamp, tt.ts)
			}
			if ev.Raw != tt.raw {
				t.Errorf("raw not kept")
			}
		})
	}
}

func TestParse3164Year(t *testing.T) {
	// A December message received on 1 January belongs to the previous year.
	received := time.Date(2027, 1, 1, 0, 0, 5, 0, time.Local)
	ev := Parse("<13>Dec 31 23:59:58 h app: x", received)
	if ev.Timestamp.Year() != 2026 {
		t.Errorf("year = %d, want 2026", ev.Timestamp.Year())
	}
}

func TestParseSamplesFile(t *testing.T) {
	f, err := os.Open("../../testdata/syslog/samples.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n++
		ev := Parse(line, time.Now())
		if ev.Host == "" || ev.App == "" || ev.Facility < 0 {
			t.Errorf("sample %d not fully parsed: %+v", n, ev)
		}
	}
	if n == 0 {
		t.Fatal("no samples")
	}
}
