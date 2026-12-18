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
