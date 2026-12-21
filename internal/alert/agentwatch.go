package alert

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/rules"
)

// Built-in rule ids for alerts about socd-agent itself.
const (
	RuleAgentSilent  = "socd-agent-silent"
	RuleAgentStopped = "socd-agent-stopped"
)

// agentApp is the app name socd-agent uses for its own status lines:
// "started …", "heartbeat …" (every 5 minutes) and "stopped reason=… …".
const agentApp = "socd-agent"

// AgentWatch raises an alert when a socd-agent is stopped, other than
// for a shutdown of its machine, and when one has not been heard from for
// SilentAfter. Someone who wants to work unseen on a machine would start
// by stopping its agent, so either is worth a push.
type AgentWatch struct {
	SilentAfter time.Duration // 0 turns the silence alert off

	mu    sync.Mutex
	hosts map[string]*agentState
}

type agentState struct {
	last    time.Time // last status line
	source  string
	stopped bool // the last status line was "stopped"
	alerted bool // a silence alert has been raised since last
}

// Observe records an event and returns an alert if it says the agent was
// stopped by something other than a shutdown.
func (w *AgentWatch) Observe(ev event.Event) *rules.Alert {
	kind, _, _ := strings.Cut(ev.Message, " ")
	if ev.App != agentApp || ev.Host == "" || (kind != "started" && kind != "heartbeat" && kind != "stopped") {
		return nil
	}
	t := ev.Received
	if t.IsZero() {
		t = ev.Timestamp
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.hosts == nil {
		w.hosts = map[string]*agentState{}
	}
	st := w.hosts[ev.Host]
	if st == nil {
		st = &agentState{}
		w.hosts[ev.Host] = st
	}
	if t.Before(st.last) {
		return nil
	}
	*st = agentState{last: t, source: ev.Source, stopped: kind == "stopped"}
	if kind != "stopped" {
		return nil
	}
	reason := field(ev.Message, "reason")
	if reason == "shutdown" {
		return nil
	}
	// On macOS the agent cannot tell a shutdown from being stopped, so
	// "unknown" is kept as an alert without a push (medium).
	sev := rules.High
	if reason == "" || reason == "unknown" {
		reason, sev = "unknown", rules.Medium
	}
	return &rules.Alert{
		RuleID:   RuleAgentStopped,
		Title:    "socd-agent stopped on " + ev.Host,
		Severity: sev,
		Time:     t,
		Group:    "host=" + ev.Host,
		Fields:   map[string]string{"host": ev.Host, "source": ev.Source, "reason": reason, "app": agentApp},
		Count:    1,
		Samples:  []string{ev.Message},
	}
}

// Check returns an alert for each agent that has been silent for
// SilentAfter without saying it stopped, once per silence.
func (w *AgentWatch) Check(now time.Time) []rules.Alert {
	if w.SilentAfter <= 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []rules.Alert
	hosts := make([]string, 0, len(w.hosts))
	for h := range w.hosts {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		st := w.hosts[h]
		if st.stopped || st.alerted || now.Sub(st.last) < w.SilentAfter {
			continue
		}
		st.alerted = true
		out = append(out, rules.Alert{
			RuleID:   RuleAgentSilent,
			Title:    "socd-agent on " + h + " has gone silent",
			Severity: rules.High,
			Time:     now,
			Group:    "host=" + h,
			Fields: map[string]string{
				"host": h, "source": st.source, "app": agentApp,
				"last_seen":  st.last.UTC().Format(time.RFC3339),
				"silent_for": now.Sub(st.last).Round(time.Minute).String(),
			},
			Count:   1,
			Samples: []string{"last heard " + st.last.Local().Format("2006-01-02 15:04:05")},
		})
	}
	return out
}

// MarkAlerted records that a silence alert for host was already raised
// (e.g. before socd restarted), so it is not raised again.
func (w *AgentWatch) MarkAlerted(host string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if st := w.hosts[host]; st != nil {
		st.alerted = true
	}
}

// Last returns when each host's agent was last heard from.
func (w *AgentWatch) Last() map[string]time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]time.Time, len(w.hosts))
	for h, st := range w.hosts {
		out[h] = st.last
	}
	return out
}

// field returns the value of key=value in s.
func field(s, key string) string {
	for _, f := range strings.Fields(s) {
		if k, v, ok := strings.Cut(f, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// Seed feeds past status lines (oldest first) into the watch without
// raising alerts, and marks hosts whose silence was already alerted.
func (w *AgentWatch) Seed(ctx context.Context, past []event.Event, alerts *Store) error {
	for _, ev := range past {
		w.Observe(ev)
	}
	if alerts == nil {
		return nil
	}
	last := w.Last()
	var oldest time.Time
	for _, t := range last {
		if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	if oldest.IsZero() {
		return nil
	}
	prev, err := alerts.List(ctx, Query{Since: oldest, Limit: 10000})
	if err != nil {
		return err
	}
	for _, a := range prev {
		if a.RuleID != RuleAgentSilent {
			continue
		}
		h := a.Fields["host"]
		if t, ok := last[h]; ok && !a.Time.Before(t) {
			w.MarkAlerted(h)
		}
	}
	return nil
}
