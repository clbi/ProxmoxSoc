package alert

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/rules"
	"github.com/clbi/proxmoxsoc/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestStore(t *testing.T) {
	ctx := context.Background()
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	seen, err := s.CheckAndMark("r", "k", time.Now())
	if err != nil || seen {
		t.Fatalf("first: seen=%v err=%v", seen, err)
	}
	if seen, _ := s.CheckAndMark("r", "k", time.Now()); !seen {
		t.Error("second: not seen")
	}

	now := time.Now()
	id1, _ := s.Add(ctx, rules.Alert{RuleID: "a", Title: "low", Severity: rules.Low, Time: now.Add(-time.Hour)})
	id2, err := s.Add(ctx, rules.Alert{RuleID: "b", Title: "high", Severity: rules.High, Time: now,
		Fields: map[string]string{"host": "pve"}, Samples: []string{"x"}, Count: 5})
	if err != nil {
		t.Fatal(err)
	}
	all, _ := s.List(ctx, Query{})
	if len(all) != 2 || all[0].ID != id2 || all[0].Fields["host"] != "pve" || all[0].Count != 5 {
		t.Fatalf("list = %+v", all)
	}
	high, _ := s.List(ctx, Query{MinSeverity: rules.High})
	if len(high) != 1 {
		t.Errorf("min severity: %d", len(high))
	}
	if err := s.SetStatus(ctx, id1, StatusAcked); err != nil {
		t.Fatal(err)
	}
	open, _ := s.List(ctx, Query{Status: StatusOpen})
	if len(open) != 1 || open[0].ID != id2 {
		t.Errorf("open = %+v", open)
	}
	if err := s.SetStatus(ctx, id1, "bogus"); err == nil {
		t.Error("bad status accepted")
	}
	if err := s.SetStatus(ctx, 999, StatusAcked); err == nil {
		t.Error("missing id accepted")
	}
}

func TestDetectorEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var got []Payload
	ha := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p Payload
		json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
	}))
	defer ha.Close()

	dir := t.TempDir()
	events, _ := store.Open(dir)
	defer events.Close()
	alerts, _ := OpenStore(dir)
	defer alerts.Close()
	notify := &HomeAssistant{URL: ha.URL, MinSeverity: rules.High, Log: quiet}
	notify.Start(ctx)

	rs, err := rules.LoadDir("../../testdata/rules")
	if err != nil {
		t.Fatal(err)
	}
	d := &Detector{Events: events, Alerts: alerts, Notify: notify, Log: quiet}
	d.SetRules(rs)

	now := time.Now()
	var batch []event.Event
	for i := 0; i < 5; i++ {
		batch = append(batch, event.Event{Host: "pve", App: "sshd", Received: now, Timestamp: now,
			Message: "Failed password for root from 203.0.113.7 port 22 ssh2"})
	}
	// A medium alert is stored but not pushed.
	batch = append(batch, event.Event{Host: "pve", App: "sshd", Received: now, Timestamp: now,
		Message: "Accepted publickey for root from 192.168.1.10 port 5000 ssh2"})
	if err := d.Insert(ctx, batch); err != nil {
		t.Fatal(err)
	}

	stored, _ := alerts.List(ctx, Query{})
	if len(stored) != 2 {
		t.Fatalf("stored %d alerts, want 2", len(stored))
	}
	storedEvents, _ := events.Search(ctx, store.Query{})
	if len(storedEvents) != 6 {
		t.Errorf("stored %d events, want 6", len(storedEvents))
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Rule != "ssh-bruteforce" || got[0].Severity != "high" || got[0].Host != "pve" {
		t.Fatalf("home assistant got %+v", got)
	}
}
