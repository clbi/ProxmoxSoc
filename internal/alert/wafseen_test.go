package alert

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/store"
)

func TestWAFRequests(t *testing.T) {
	dir, ctx := t.TempDir(), context.Background()
	events, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	alerts, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { alerts.Close() }()
	d := &Detector{Events: events, Alerts: alerts, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	t0 := time.Now().Add(-time.Hour)
	ev := func(min int, app, msg string) event.Event {
		at := t0.Add(time.Duration(min) * time.Minute)
		return event.Event{App: app, Message: msg, Received: at, Timestamp: at}
	}
	insert := func(evs ...event.Event) {
		t.Helper()
		if err := d.Insert(ctx, evs); err != nil {
			t.Fatal(err)
		}
	}
	insert(
		ev(1, "waf", `{"id":"1","event":"request","app":"shop","uri":"/","status":200}`),
		ev(5, "waf", `{"id":"2","event":"request","app":"shop","uri":"/\",\"app\":\"evil","status":200}`),
		ev(3, "waf", `{"id":"3","event":"request_blocked","app":"blog","status":403}`),
		ev(9, "waf", `{"id":"4","event":"config_changed","app":"blog"}`),
		ev(9, "waf", `{"id":"5","event":"request","vhost":"unknown.example.com","status":421}`),
		ev(9, "waf", `not json`),
		ev(9, "caddy", `{"event":"request","app":"shop"}`),
	)
	insert(ev(2, "waf", `{"event":"request","app":"shop"}`)) // late: does not move the time back
	insert(ev(7, "waf", `{"event":"request","app":"blog"}`))

	// The times are still there after a restart.
	alerts.Close()
	if alerts, err = OpenStore(dir); err != nil {
		t.Fatal(err)
	}
	got, err := alerts.WAFRequests(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got["shop"].Equal(t0.Add(5*time.Minute)) || !got["blog"].Equal(t0.Add(7*time.Minute)) {
		t.Errorf("got %v", got)
	}
}
