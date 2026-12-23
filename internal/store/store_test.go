package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
)

func ev(host, app, msg string, ts time.Time) event.Event {
	return event.Event{Received: ts, Timestamp: ts, Host: host, App: app, Message: msg, Raw: msg, Facility: 4, Severity: 6}
}

func TestInsertAndSearch(t *testing.T) {
	ctx := context.Background()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	yesterday := now.Add(-24 * time.Hour)
	err = st.Insert(ctx, []event.Event{
		ev("pve", "sshd", "Failed password for root from 203.0.113.7", yesterday),
		ev("pve", "sshd", "Accepted publickey for root from 192.168.1.10", now.Add(-time.Hour)),
		ev("caddy", "caddy", `GET /.env status 404`, now.Add(-30*time.Minute)),
		ev("pve", "pvedaemon", "authentication failure; user=root@pam", now),
	})
	if err != nil {
		t.Fatal(err)
	}

	days, _ := st.Days()
	if len(days) != 2 || days[0] != "2026-12-18" || days[1] != "2026-12-17" {
		t.Fatalf("days = %v", days)
	}

	tests := []struct {
		name string
		q    Query
		want []string // messages, newest first
	}{
		{"all", Query{}, []string{
			"authentication failure; user=root@pam", "GET /.env status 404",
			"Accepted publickey for root from 192.168.1.10", "Failed password for root from 203.0.113.7"}},
		{"text", Query{Text: "root"}, []string{
			"authentication failure; user=root@pam",
			"Accepted publickey for root from 192.168.1.10", "Failed password for root from 203.0.113.7"}},
		{"text and", Query{Text: "Failed AND password"}, []string{"Failed password for root from 203.0.113.7"}},
		{"host", Query{Host: "caddy"}, []string{"GET /.env status 404"}},
		{"app", Query{App: "sshd", Limit: 1}, []string{"Accepted publickey for root from 192.168.1.10"}},
		{"since", Query{Since: now.Add(-2 * time.Hour)}, []string{
			"authentication failure; user=root@pam", "GET /.env status 404",
			"Accepted publickey for root from 192.168.1.10"}},
		{"until", Query{Until: now.Add(-45 * time.Minute)}, []string{
			"Accepted publickey for root from 192.168.1.10", "Failed password for root from 203.0.113.7"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := st.Search(ctx, tt.q)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d events, want %d: %+v", len(got), len(tt.want), got)
			}
			for i := range got {
				if got[i].Message != tt.want[i] {
					t.Errorf("event %d = %q, want %q", i, got[i].Message, tt.want[i])
				}
			}
		})
	}
}

func TestSearchFromSecondHandle(t *testing.T) {
	// The CLI opens the store while the server holds it open.
	dir := t.TempDir()
	ctx := context.Background()
	w, _ := Open(dir)
	defer w.Close()
	if err := w.Insert(ctx, []event.Event{ev("h", "a", "hello world", time.Now())}); err != nil {
		t.Fatal(err)
	}
	r, _ := Open(dir)
	defer r.Close()
	got, err := r.Search(ctx, Query{Text: "hello"})
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	st, _ := Open(dir)
	defer st.Close()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, age := range []int{0, 1, 89, 90, 91, 120} {
		ts := now.AddDate(0, 0, -age)
		if err := st.Insert(ctx, []event.Event{ev("h", "a", "x", ts)}); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := st.Prune(now, 90)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 2 {
		t.Errorf("removed %v, want the 91 and 120 day old files", removed)
	}
	days, _ := st.Days()
	if len(days) != 4 {
		t.Errorf("days left = %v", days)
	}
	for _, day := range []string{"2026-09-18", "2026-08-20"} {
		left, _ := filepath.Glob(filepath.Join(dir, "events-"+day+".db*"))
		if len(left) > 0 {
			t.Errorf("files not removed: %v", left)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "events-2026-09-19.db")); err != nil {
		t.Errorf("90 day old file should be kept: %v", err)
	}
}

func TestSummarize(t *testing.T) {
	ctx := context.Background()
	st, _ := Open(t.TempDir())
	defer st.Close()
	now := time.Now()
	st.Insert(ctx, []event.Event{
		ev("pve", "sshd", "a", now.Add(-90*time.Minute)),
		ev("pve", "sshd", "b", now.Add(-30*time.Minute)),
		ev("caddy", "caddy", "c", now.Add(-10*time.Minute)),
		ev("old", "x", "d", now.Add(-48*time.Hour)),
	})
	sum, err := st.Summarize(ctx, now.Add(-24*time.Hour), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 3 || len(sum.Sources) != 2 {
		t.Fatalf("sum = %+v", sum)
	}
	if s := sum.Sources[0]; s.Host != "pve" || s.Count != 2 || !s.Last.Equal(time.Unix(0, now.Add(-30*time.Minute).UnixNano())) {
		t.Errorf("top source = %+v", s)
	}
	var n int64
	for _, b := range sum.Buckets {
		n += b.Count
	}
	if n != 3 || len(sum.Buckets) < 24 || len(sum.Buckets) > 26 {
		t.Errorf("buckets: %d buckets, %d events", len(sum.Buckets), n)
	}
}

// Summaries and message scans pick up only what was added since the last
// call, so repeated calls must neither miss nor double count.
func TestIncremental(t *testing.T) {
	ctx := context.Background()
	st, _ := Open(t.TempDir())
	defer st.Close()
	now := time.Now()
	since := now.Add(-24 * time.Hour)
	day := now.UTC().Format(dayLayout)
	var upTo, total int64
	seen := 0
	// More than one chunk first, then small additions, then none.
	for _, n := range []int{scanChunk + 5, 3, 0} {
		evs := make([]event.Event, n)
		for i := range evs {
			evs[i] = ev("pve", "sshd", "x", now)
		}
		if err := st.Insert(ctx, evs); err != nil {
			t.Fatal(err)
		}
		total += int64(n)

		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := st.Summarize(cancelled, since, time.Hour); err == nil {
			t.Error("no error from a cancelled summary")
		}
		for range 2 {
			sum, err := st.Summarize(ctx, since, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if sum.Total != total || sum.Sources[0].Count != total {
				t.Errorf("total = %d, want %d", sum.Total, total)
			}
		}
		var err error
		if upTo, err = st.NewMessages(ctx, day, upTo, func(time.Time, string) { seen++ }); err != nil {
			t.Fatal(err)
		}
		if int64(seen) != total || upTo != total {
			t.Errorf("saw %d messages up to %d, want %d", seen, upTo, total)
		}
	}
	// Events that have left the window are no longer counted.
	sum, err := st.Summarize(ctx, now.Add(10*time.Minute), time.Hour)
	if err != nil || sum.Total != 0 {
		t.Errorf("total = %d, %v, want 0", sum.Total, err)
	}
}
