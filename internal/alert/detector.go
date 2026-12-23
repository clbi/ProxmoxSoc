package alert

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/rules"
)

// Sink is where events are stored before detection runs.
type Sink interface {
	Insert(ctx context.Context, events []event.Event) error
}

// Detector stores events, runs them through the rule engine, stores the
// resulting alerts and notifies Home Assistant. It implements the ingest
// server's Sink.
type Detector struct {
	Events Sink
	Alerts *Store
	Notify *HomeAssistant // may be nil
	Agents *AgentWatch    // may be nil
	Blocks *Blocker       // may be nil
	Log    *slog.Logger

	mu     sync.Mutex
	engine *rules.Engine
	rules  []*rules.Rule
}

// Rules returns the loaded rules, including disabled ones.
func (d *Detector) Rules() []*rules.Rule {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rules
}

// SetRules replaces the rule set. State for thresholds starts over;
// first_seen keys are kept in the store.
func (d *Detector) SetRules(rs []*rules.Rule) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.engine = rules.NewEngine(rs, d.Alerts)
	d.rules = rs
}

// Insert implements the ingest Sink.
func (d *Detector) Insert(ctx context.Context, events []event.Event) error {
	if err := d.Events.Insert(ctx, events); err != nil {
		return err
	}
	if err := d.Alerts.markWAFRequests(ctx, wafRequests(events)); err != nil {
		d.Log.Error("store latest waf requests", "err", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var muted map[string]time.Time
	raise := func(a rules.Alert) { d.raise(ctx, a, &muted) }
	for _, ev := range events {
		if d.Agents != nil {
			if a := d.Agents.Observe(ev); a != nil {
				raise(*a)
			}
		}
		if d.engine == nil {
			continue
		}
		alerts, err := d.engine.Evaluate(ev)
		if err != nil {
			d.Log.Error("evaluate rules", "err", err)
		}
		for _, a := range alerts {
			raise(a)
		}
	}
	return nil
}

// CheckAgents raises alerts for agents that have gone silent. Call it
// every minute or so.
func (d *Detector) CheckAgents(ctx context.Context, now time.Time) {
	if d.Agents == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var muted map[string]time.Time
	for _, a := range d.Agents.Check(now) {
		d.raise(ctx, a, &muted)
	}
}

// raise stores a and pushes it unless its rule is muted. muted caches the
// muted rules for one batch.
func (d *Detector) raise(ctx context.Context, a rules.Alert, muted *map[string]time.Time) {
	id, err := d.Alerts.Add(ctx, a)
	if err != nil {
		d.Log.Error("store alert", "rule", a.RuleID, "err", err)
		return
	}
	d.Log.Info("alert", "id", id, "rule", a.RuleID, "severity", a.Severity, "title", a.Title)
	if a.Block != nil && d.Blocks != nil {
		d.Blocks.queueBlock(ctx, Stored{ID: id, Status: StatusOpen, Alert: a})
	}
	if *muted == nil {
		if *muted, err = d.Alerts.Muted(ctx, time.Now()); err != nil {
			d.Log.Error("read muted rules", "err", err)
		}
	}
	if _, ok := (*muted)[a.RuleID]; ok {
		return
	}
	d.Notify.Notify(Stored{ID: id, Status: StatusOpen, Alert: a})
}
