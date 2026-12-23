// Package alert stores alerts and the first_seen state in SQLite, and sends
// alerts to Home Assistant.
package alert

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/clbi/proxmoxsoc/internal/rules"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS alerts (
	id        INTEGER PRIMARY KEY,
	rule_id   TEXT NOT NULL,
	title     TEXT NOT NULL,
	severity  INTEGER NOT NULL,
	ts        INTEGER NOT NULL,
	grp       TEXT NOT NULL DEFAULT '',
	fields    TEXT NOT NULL DEFAULT '{}',
	count     INTEGER NOT NULL DEFAULT 1,
	samples   TEXT NOT NULL DEFAULT '[]',
	status    TEXT NOT NULL DEFAULT 'open',
	updated   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS alerts_status_ts ON alerts(status, ts);
CREATE TABLE IF NOT EXISTS seen (
	rule_id TEXT NOT NULL,
	key     TEXT NOT NULL,
	first   INTEGER NOT NULL,
	PRIMARY KEY (rule_id, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cloudflare_rules (
	id         INTEGER PRIMARY KEY,
	alert_id   INTEGER NOT NULL,
	key        TEXT NOT NULL,
	kind       TEXT NOT NULL,
	title      TEXT NOT NULL,
	scope_id   TEXT NOT NULL,
	ruleset_id TEXT NOT NULL DEFAULT '',
	rule_id    TEXT NOT NULL,
	created    INTEGER NOT NULL,
	removed    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS cloudflare_rules_alert ON cloudflare_rules(alert_id);
CREATE TABLE IF NOT EXISTS auto_blocks (
	alert_id INTEGER PRIMARY KEY,
	target   TEXT NOT NULL,
	status   TEXT NOT NULL,
	detail   TEXT NOT NULL DEFAULT '',
	at       INTEGER NOT NULL,
	until    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS operators (
	network TEXT PRIMARY KEY,
	seen    INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS muted (
	rule_id TEXT PRIMARY KEY,
	until   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS waf_seen (
	app  TEXT PRIMARY KEY,
	last INTEGER NOT NULL
);
`

// Status of an alert.
const (
	StatusOpen   = "open"
	StatusAcked  = "acked"
	StatusClosed = "closed"
)

// Stored is an alert as kept in the database.
type Stored struct {
	ID     int64
	Status string
	rules.Alert
}

// Store keeps alerts and first_seen keys in state.db.
type Store struct {
	db *sql.DB
}

// OpenStore opens dir/state.db.
func OpenStore(dir string) (*Store, error) {
	p := filepath.Join(dir, "state.db")
	db, err := sql.Open("sqlite", "file:"+p+
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("alert: init %s: %w", p, err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// CheckAndMark implements rules.SeenStore.
func (s *Store) CheckAndMark(ruleID, key string, t time.Time) (bool, error) {
	res, err := s.db.Exec(`INSERT OR IGNORE INTO seen(rule_id, key, first) VALUES (?, ?, ?)`,
		ruleID, key, t.UnixNano())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 0, nil
}

// Add stores an alert and returns its id.
func (s *Store) Add(ctx context.Context, a rules.Alert) (int64, error) {
	fields, _ := json.Marshal(a.Fields)
	samples, _ := json.Marshal(a.Samples)
	res, err := s.db.ExecContext(ctx, `INSERT INTO alerts
		(rule_id, title, severity, ts, grp, fields, count, samples, status, updated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)`,
		a.RuleID, a.Title, int(a.Severity), a.Time.UnixNano(), a.Group,
		string(fields), a.Count, string(samples), time.Now().UnixNano())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetStatus changes an alert's status.
func (s *Store) SetStatus(ctx context.Context, id int64, status string) error {
	switch status {
	case StatusOpen, StatusAcked, StatusClosed:
	default:
		return fmt.Errorf("alert: unknown status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, updated = ? WHERE id = ?`,
		status, time.Now().UnixNano(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("alert: no alert %d", id)
	}
	return nil
}

// AckOpen acknowledges every open alert with an id up to upTo, so alerts
// that arrive after the list was shown stay open. It returns how many
// alerts changed.
func (s *Store) AckOpen(ctx context.Context, upTo int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, updated = ? WHERE status = ? AND id <= ?`,
		StatusAcked, time.Now().UnixNano(), StatusOpen, upTo)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Query selects alerts.
type Query struct {
	Status      string // empty: any
	MinSeverity rules.Severity
	Since       time.Time
	Limit       int // default 100
}

// List returns alerts, newest first.
func (s *Store) List(ctx context.Context, q Query) ([]Stored, error) {
	if q.Limit <= 0 {
		q.Limit = 100
	}
	sqlText := `SELECT id, rule_id, title, severity, ts, grp, fields, count, samples, status
		FROM alerts WHERE severity >= ? AND ts >= ?`
	args := []any{int(q.MinSeverity), q.Since.UnixNano()}
	if q.Status != "" {
		sqlText += ` AND status = ?`
		args = append(args, q.Status)
	}
	sqlText += ` ORDER BY ts DESC LIMIT ?`
	args = append(args, q.Limit)
	rows, err := s.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Stored
	for rows.Next() {
		var a Stored
		var sev int
		var ts int64
		var fields, samples string
		if err := rows.Scan(&a.ID, &a.RuleID, &a.Title, &sev, &ts, &a.Group, &fields, &a.Count, &samples, &a.Status); err != nil {
			return nil, err
		}
		a.Severity = rules.Severity(sev)
		a.Time = time.Unix(0, ts)
		json.Unmarshal([]byte(fields), &a.Fields)
		json.Unmarshal([]byte(samples), &a.Samples)
		out = append(out, a)
	}
	return out, rows.Err()
}

// Get returns one alert.
func (s *Store) Get(ctx context.Context, id int64) (Stored, error) {
	var a Stored
	var sev int
	var ts int64
	var fields, samples string
	err := s.db.QueryRowContext(ctx, `SELECT id, rule_id, title, severity, ts, grp, fields, count, samples, status
		FROM alerts WHERE id = ?`, id).Scan(&a.ID, &a.RuleID, &a.Title, &sev, &ts, &a.Group, &fields, &a.Count, &samples, &a.Status)
	if err != nil {
		return a, err
	}
	a.Severity = rules.Severity(sev)
	a.Time = time.Unix(0, ts)
	json.Unmarshal([]byte(fields), &a.Fields)
	json.Unmarshal([]byte(samples), &a.Samples)
	return a, nil
}

// OpenCounts returns the number of open alerts per severity.
func (s *Store) OpenCounts(ctx context.Context) (map[rules.Severity]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT severity, COUNT(*) FROM alerts WHERE status = 'open' GROUP BY severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[rules.Severity]int{}
	for rows.Next() {
		var sev, n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		out[rules.Severity(sev)] = n
	}
	return out, rows.Err()
}

// CountByRule returns the number of alerts per rule since a time.
func (s *Store) CountByRule(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT rule_id, COUNT(*) FROM alerts WHERE ts >= ? GROUP BY rule_id`, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// Mute stops push notifications for a rule until a time. Alerts are still
// stored. A zero time unmutes.
func (s *Store) Mute(ctx context.Context, ruleID string, until time.Time) error {
	if until.IsZero() {
		_, err := s.db.ExecContext(ctx, `DELETE FROM muted WHERE rule_id = ?`, ruleID)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO muted(rule_id, until) VALUES (?, ?)
		ON CONFLICT(rule_id) DO UPDATE SET until = excluded.until`, ruleID, until.UnixNano())
	return err
}

// Muted returns rules muted at now, with the time each mute ends.
func (s *Store) Muted(ctx context.Context, now time.Time) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT rule_id, until FROM muted WHERE until > ?`, now.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var until int64
		if err := rows.Scan(&id, &until); err != nil {
			return nil, err
		}
		out[id] = time.Unix(0, until)
	}
	return out, rows.Err()
}

// CloudflareRule is a rule pushed to Cloudflare from an alert.
type CloudflareRule struct {
	ID        int64
	AlertID   int64
	Key       string // the suggestion's key
	Kind      string
	Title     string
	ScopeID   string
	RulesetID string
	RuleID    string
	Created   time.Time
	Removed   time.Time // zero while the rule is in place
}

// AddCloudflareRule records a pushed rule and returns its id.
func (s *Store) AddCloudflareRule(ctx context.Context, r CloudflareRule) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO cloudflare_rules
		(alert_id, key, kind, title, scope_id, ruleset_id, rule_id, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.AlertID, r.Key, r.Kind, r.Title, r.ScopeID, r.RulesetID, r.RuleID, r.Created.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// CloudflareRules returns the rules pushed from an alert, oldest first.
func (s *Store) CloudflareRules(ctx context.Context, alertID int64) ([]CloudflareRule, error) {
	return s.cloudflareRules(ctx, `WHERE alert_id = ? ORDER BY id`, alertID)
}

// CloudflareRule returns one pushed rule.
func (s *Store) CloudflareRule(ctx context.Context, id int64) (CloudflareRule, error) {
	rs, err := s.cloudflareRules(ctx, `WHERE id = ?`, id)
	if err != nil {
		return CloudflareRule{}, err
	}
	if len(rs) == 0 {
		return CloudflareRule{}, sql.ErrNoRows
	}
	return rs[0], nil
}

// RemoveCloudflareRule marks a pushed rule as removed.
func (s *Store) RemoveCloudflareRule(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE cloudflare_rules SET removed = ? WHERE id = ?`, at.UnixNano(), id)
	return err
}

func (s *Store) cloudflareRules(ctx context.Context, where string, args ...any) ([]CloudflareRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, alert_id, key, kind, title, scope_id, ruleset_id, rule_id, created, removed
		FROM cloudflare_rules `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CloudflareRule
	for rows.Next() {
		var r CloudflareRule
		var created, removed int64
		if err := rows.Scan(&r.ID, &r.AlertID, &r.Key, &r.Kind, &r.Title, &r.ScopeID, &r.RulesetID, &r.RuleID, &created, &removed); err != nil {
			return nil, err
		}
		r.Created = time.Unix(0, created)
		if removed != 0 {
			r.Removed = time.Unix(0, removed)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
