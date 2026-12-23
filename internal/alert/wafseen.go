package alert

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
)

// wafApp is the syslog app name of SelfImprovingWAF. Its messages are JSON
// objects that name the protected app in "app".
const wafApp = "waf"

// wafRequests returns when the latest request to each protected app was
// received. Only the access log ("request") and what the WAF made of a
// request ("request_blocked", "request_suspected") count: other events, such
// as a new configuration, do not show that traffic gets through.
func wafRequests(events []event.Event) map[string]time.Time {
	var last map[string]time.Time
	for _, ev := range events {
		if ev.App != wafApp {
			continue
		}
		var m struct{ Event, App string }
		if json.Unmarshal([]byte(ev.Message), &m) != nil || m.App == "" ||
			m.Event != "request" && !strings.HasPrefix(m.Event, "request_") {
			continue
		}
		if last == nil {
			last = map[string]time.Time{}
		}
		if ev.Received.After(last[m.App]) {
			last[m.App] = ev.Received
		}
	}
	return last
}

// markWAFRequests remembers the latest request per app, so that the WAF page
// does not have to search the events for it.
func (s *Store) markWAFRequests(ctx context.Context, last map[string]time.Time) error {
	if len(last) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for app, t := range last {
		if _, err := tx.ExecContext(ctx, `INSERT INTO waf_seen(app, last) VALUES (?, ?)
			ON CONFLICT(app) DO UPDATE SET last = max(last, excluded.last)`, app, t.UnixNano()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// WAFRequests returns when the latest request to each app behind the WAF was
// received. Apps that nothing has been received for are left out.
func (s *Store) WAFRequests(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT app, last FROM waf_seen`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var app string
		var last int64
		if err := rows.Scan(&app, &last); err != nil {
			return nil, err
		}
		out[app] = time.Unix(0, last)
	}
	return out, rows.Err()
}
