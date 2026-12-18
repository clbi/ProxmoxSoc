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
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.engine == nil {
		return nil
	}
	var muted map[string]time.Time
	for _, ev := range events {
		alerts, err := d.engine.Evaluate(ev)
		if err != nil {
			d.Log.Error("evaluate rules", "err", err)
		}
		for _, a := range alerts {
			id, err := d.Alerts.Add(ctx, a)
			if err != nil {
				d.Log.Error("store alert", "rule", a.RuleID, "err", err)
				continue
			}
			d.Log.Info("alert", "id", id, "rule", a.RuleID, "severity", a.Severity, "title", a.Title)
			if muted == nil {
				if muted, err = d.Alerts.Muted(ctx, time.Now()); err != nil {
					d.Log.Error("read muted rules", "err", err)
				}
			}
			if _, ok := muted[a.RuleID]; ok {
				continue
			}
			d.Notify.Notify(Stored{ID: id, Status: StatusOpen, Alert: a})
		}
	}
	return nil
}
