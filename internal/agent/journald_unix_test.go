//go:build !windows

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestJournaldCommand runs the source against a fake journalctl that
// records its arguments and prints two entries.
func TestJournaldCommand(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := filepath.Join(dir, "journalctl")
	os.WriteFile(script, []byte(`#!/bin/sh
echo "$@" > `+argsFile+`
echo '{"__CURSOR":"c1","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"one"}'
echo 'not json'
echo '{"__CURSOR":"c2","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"two"}'
sleep 30
`), 0o755)

	j := &Journald{Command: script, Args: []string{"--unit=ssh"}}
	out := make(chan Record, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- j.Run(ctx, out, "c0") }()
	var got []string
	for len(got) < 2 {
		select {
		case r := <-out:
			got = append(got, r.App+":"+r.Message+":"+r.Cursor)
		case <-time.After(5 * time.Second):
			t.Fatalf("got %v", got)
		}
	}
	cancel()
	<-done
	if strings.Join(got, " ") != "sudo:one:c1 sshd:two:c2" {
		t.Errorf("records = %v", got)
	}
	args, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(args), "--after-cursor=c0") || !strings.Contains(string(args), "--unit=ssh") || !strings.Contains(string(args), "--output=json") {
		t.Errorf("args = %s", args)
	}
}

// TestJournaldLostCursor starts over when journalctl rejects the cursor.
func TestJournaldLostCursor(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "journalctl")
	os.WriteFile(script, []byte(`#!/bin/sh
case "$*" in
*after-cursor*) echo "Failed to seek to cursor: Invalid argument" >&2; exit 1;;
esac
echo '{"__CURSOR":"new","SYSLOG_IDENTIFIER":"x","MESSAGE":"fresh"}'
sleep 30
`), 0o755)
	out := make(chan Record, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&Journald{Command: script}).Run(ctx, out, "gone")
	select {
	case r := <-out:
		if r.Cursor != "new" {
			t.Errorf("record = %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not start over")
	}
}

// TestMacOSCatchUp runs "log show" from the saved time, then "log stream".
func TestMacOSCatchUp(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	script := filepath.Join(dir, "log")
	os.WriteFile(script, []byte(`#!/bin/sh
echo "$1 $6" >> `+calls+`
if [ "$1" = show ]; then
  echo '{"eventType":"logEvent","timestamp":"2026-12-20 10:00:00.000000+0000","processImagePath":"/usr/bin/sudo","eventMessage":"old","messageType":"Default"}'
  echo '{"eventType":"logEvent","timestamp":"2026-12-20 10:00:05.000000+0000","processImagePath":"/usr/bin/sudo","eventMessage":"missed","messageType":"Default"}'
  exit 0
fi
echo 'Filtering the log data using "x"'
echo '{"eventType":"logEvent","timestamp":"2026-12-20 10:00:09.000000+0000","processImagePath":"/usr/sbin/sshd","eventMessage":"live","messageType":"Error"}'
sleep 30
`), 0o755)
	m := &MacOSLog{Command: script, Predicate: "p", Now: func() time.Time { return time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC) }}
	out := make(chan Record, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx, out, "2026-12-20T10:00:00Z")
	var got []string
	for len(got) < 2 {
		select {
		case r := <-out:
			got = append(got, r.Message)
		case <-time.After(5 * time.Second):
			t.Fatalf("got %v", got)
		}
	}
	if strings.Join(got, ",") != "missed,live" {
		t.Errorf("messages = %v", got)
	}
	c, _ := os.ReadFile(calls)
	if !strings.HasPrefix(string(c), "show 2026-12-20 10:00:00+0000\nstream") {
		t.Errorf("calls = %q", c)
	}
}
