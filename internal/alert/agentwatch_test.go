package alert

import (
	"context"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/rules"
)

func agentEvent(host, msg string, t time.Time) event.Event {
	return event.Event{Host: host, App: "socd-agent", Message: msg, Received: t, Source: "10.0.0.5:4000 cn=" + host}
}

func TestAgentWatchSilent(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	w := &AgentWatch{SilentAfter: 15 * time.Minute}
	w.Observe(agentEvent("mac", "started version=1 os=darwin/arm64 sources=macos-log", t0))
	w.Observe(agentEvent("pc", "heartbeat version=1", t0))
	// Other apps and test messages do not count.
	w.Observe(event.Event{Host: "pve", App: "sshd", Message: "started", Received: t0})
	w.Observe(agentEvent("laptop", "test from socd-agent 1", t0))

	if a := w.Check(t0.Add(14 * time.Minute)); len(a) != 0 {
		t.Fatalf("early alerts: %+v", a)
	}
	w.Observe(agentEvent("pc", "heartbeat version=1", t0.Add(10*time.Minute)))
	a := w.Check(t0.Add(16 * time.Minute))
	if len(a) != 1 || a[0].RuleID != RuleAgentSilent || a[0].Fields["host"] != "mac" || a[0].Severity != rules.High {
		t.Fatalf("alerts = %+v", a)
	}
	// Once per silence.
	if a := w.Check(t0.Add(20 * time.Minute)); len(a) != 0 {
		t.Errorf("repeated: %+v", a)
	}
	// Back, then silent again: a new alert.
	w.Observe(agentEvent("mac", "heartbeat", t0.Add(30*time.Minute)))
	if a := w.Check(t0.Add(46 * time.Minute)); len(a) != 2 {
		t.Errorf("after return: %+v", a)
	}
	if (&AgentWatch{}).Check(t0) != nil {
		t.Error("SilentAfter 0 should be off")
	}
}

func TestAgentWatchStopped(t *testing.T) {
	t0 := time.Now()
	w := &AgentWatch{SilentAfter: time.Minute}
	w.Observe(agentEvent("pc", "started", t0))
	a := w.Observe(agentEvent("pc", "stopped reason=stop version=1", t0.Add(time.Second)))
	if a == nil || a.RuleID != RuleAgentStopped || a.Severity != rules.High || a.Fields["reason"] != "stop" {
		t.Fatalf("stop alert = %+v", a)
	}
	// A stopped agent is not also reported as silent.
	if a := w.Check(t0.Add(time.Hour)); len(a) != 0 {
		t.Errorf("silent after stop: %+v", a)
	}
	if a := w.Observe(agentEvent("srv", "stopped reason=shutdown", t0)); a != nil {
		t.Errorf("shutdown alerted: %+v", a)
	}
	if a := w.Observe(agentEvent("mac", "stopped reason=unknown", t0)); a == nil || a.Severity != rules.Medium {
		t.Errorf("unknown reason = %+v", a)
	}
}

func TestAgentWatchSeed(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	t0 := time.Now().Add(-2 * time.Hour)
	past := []event.Event{
		agentEvent("old", "heartbeat", t0),
		agentEvent("gone", "heartbeat", t0),
		agentEvent("off", "started", t0),
		agentEvent("off", "stopped reason=shutdown", t0.Add(time.Minute)),
	}
	// socd already alerted about "old" before it restarted.
	st.Add(ctx, rules.Alert{RuleID: RuleAgentSilent, Title: "x", Time: t0.Add(20 * time.Minute), Fields: map[string]string{"host": "old"}})

	w := &AgentWatch{SilentAfter: 15 * time.Minute}
	if err := w.Seed(ctx, past, st); err != nil {
		t.Fatal(err)
	}
	a := w.Check(time.Now())
	if len(a) != 1 || a[0].Fields["host"] != "gone" {
		t.Errorf("alerts after seed = %+v", a)
	}
}

func TestDetectorAgentAlerts(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	d := &Detector{Events: nopSink{}, Alerts: st, Agents: &AgentWatch{SilentAfter: time.Minute}, Log: quiet}
	ctx := context.Background()
	now := time.Now()
	d.Insert(ctx, []event.Event{agentEvent("a", "started", now), agentEvent("b", "started", now), agentEvent("b", "stopped reason=stop", now)})
	d.CheckAgents(ctx, now.Add(2*time.Minute))
	got, _ := st.List(ctx, Query{})
	ids := map[string]string{}
	for _, a := range got {
		ids[a.Fields["host"]] = a.RuleID
	}
	if len(got) != 2 || ids["a"] != RuleAgentSilent || ids["b"] != RuleAgentStopped {
		t.Errorf("alerts = %+v", got)
	}
}

type nopSink struct{}

func (nopSink) Insert(context.Context, []event.Event) error { return nil }
