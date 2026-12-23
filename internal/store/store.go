// Package store keeps events in SQLite, one database file per UTC day.
//
// A file per day keeps writes local, makes retention a matter of deleting
// old files, and keeps each file's indexes small.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"

	_ "modernc.org/sqlite"
)

const dayLayout = "2006-01-02"

const schema = `
CREATE TABLE IF NOT EXISTS events (
	id        INTEGER PRIMARY KEY,
	ts        INTEGER NOT NULL,
	received  INTEGER NOT NULL,
	host      TEXT NOT NULL DEFAULT '',
	app       TEXT NOT NULL DEFAULT '',
	procid    TEXT NOT NULL DEFAULT '',
	msgid     TEXT NOT NULL DEFAULT '',
	facility  INTEGER NOT NULL DEFAULT -1,
	severity  INTEGER NOT NULL DEFAULT -1,
	source    TEXT NOT NULL DEFAULT '',
	transport TEXT NOT NULL DEFAULT '',
	message   TEXT NOT NULL DEFAULT '',
	raw       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_host_ts ON events(host, ts);
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
	message, content='events', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
	INSERT INTO events_fts(rowid, message) VALUES (new.id, new.message);
END;
`

// Store writes and searches events.
type Store struct {
	dir string

	mu  sync.Mutex
	dbs map[string]*sql.DB // by day

	counts counts // for Summarize
}

// Open opens (and creates) a store in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Store{dir: dir, dbs: map[string]*sql.DB{},
		counts: counts{days: map[string]*dayCounts{}}}, nil
}

// Close closes all open databases.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var first error
	for day, db := range s.dbs {
		if err := db.Close(); err != nil && first == nil {
			first = err
		}
		delete(s.dbs, day)
	}
	return first
}

func (s *Store) path(day string) string {
	return filepath.Join(s.dir, "events-"+day+".db")
}

// db returns the database for a day. With create false it returns nil if
// the file does not exist.
func (s *Store) db(day string, create bool) (*sql.DB, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if db, ok := s.dbs[day]; ok {
		return db, nil
	}
	p := s.path(day)
	if !create {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			return nil, nil
		}
	}
	dsn := "file:" + p +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=cache_size(-4000)" // ~4 MB per open day
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection serializes writes and keeps memory predictable.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: init %s: %w", p, err)
	}
	s.dbs[day] = db
	return db, nil
}

// Insert stores events, grouped by the UTC day they were received.
func (s *Store) Insert(ctx context.Context, events []event.Event) error {
	byDay := map[string][]event.Event{}
	for _, ev := range events {
		day := ev.Received.UTC().Format(dayLayout)
		byDay[day] = append(byDay[day], ev)
	}
	for day, evs := range byDay {
		if err := s.insertDay(ctx, day, evs); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) insertDay(ctx context.Context, day string, events []event.Event) error {
	db, err := s.db(day, true)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO events
		(ts, received, host, app, procid, msgid, facility, severity, source, transport, message, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, ev := range events {
		if _, err := stmt.ExecContext(ctx,
			ev.Timestamp.UnixNano(), ev.Received.UnixNano(),
			ev.Host, ev.App, ev.ProcID, ev.MsgID,
			ev.Facility, ev.Severity, ev.Source, ev.Transport,
			ev.Message, ev.Raw,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Query selects events. Zero values mean "no filter".
type Query struct {
	Text  string    // FTS5 query against the message
	Host  string    // exact host
	App   string    // exact app name
	Since time.Time // event time >= Since
	Until time.Time // event time < Until
	Limit int       // default 100
}

// Search returns matching events, newest first.
func (s *Store) Search(ctx context.Context, q Query) ([]event.Event, error) {
	if q.Limit <= 0 {
		q.Limit = 100
	}
	days, err := s.Days()
	if err != nil {
		return nil, err
	}

	where := []string{"1=1"}
	var args []any
	from := "events e"
	if q.Text != "" {
		from = "events_fts f JOIN events e ON e.id = f.rowid"
		where = append(where, "events_fts MATCH ?")
		args = append(args, q.Text)
	}
	if q.Host != "" {
		where = append(where, "e.host = ?")
		args = append(args, q.Host)
	}
	if q.App != "" {
		where = append(where, "e.app = ?")
		args = append(args, q.App)
	}
	if !q.Since.IsZero() {
		where = append(where, "e.ts >= ?")
		args = append(args, q.Since.UnixNano())
	}
	if !q.Until.IsZero() {
		where = append(where, "e.ts < ?")
		args = append(args, q.Until.UnixNano())
	}
	sqlText := `SELECT e.id, e.ts, e.received, e.host, e.app, e.procid, e.msgid,
		e.facility, e.severity, e.source, e.transport, e.message, e.raw
		FROM ` + from + ` WHERE ` + strings.Join(where, " AND ") +
		` ORDER BY e.ts DESC LIMIT ?`
	args = append(args, q.Limit)

	var out []event.Event
	for _, day := range days {
		// Events are filed by receive day, which is never before the event
		// time, so a day before Since cannot hold a match.
		if !q.Since.IsZero() && day < q.Since.UTC().Format(dayLayout) {
			continue
		}
		db, err := s.db(day, false)
		if err != nil {
			return nil, err
		}
		if db == nil {
			continue
		}
		rows, err := db.QueryContext(ctx, sqlText, args...)
		if err != nil {
			return nil, fmt.Errorf("store: search %s: %w", day, err)
		}
		for rows.Next() {
			var ev event.Event
			var ts, rcv int64
			if err := rows.Scan(&ev.ID, &ts, &rcv, &ev.Host, &ev.App, &ev.ProcID, &ev.MsgID,
				&ev.Facility, &ev.Severity, &ev.Source, &ev.Transport, &ev.Message, &ev.Raw); err != nil {
				rows.Close()
				return nil, err
			}
			ev.Timestamp = time.Unix(0, ts)
			ev.Received = time.Unix(0, rcv)
			out = append(out, ev)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Timestamp.After(out[j].Timestamp) })
	if len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

// Days lists the days that have a database file, newest first.
func (s *Store) Days() ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(s.dir, "events-*.db"))
	if err != nil {
		return nil, err
	}
	days := make([]string, 0, len(matches))
	for _, m := range matches {
		day := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(m), "events-"), ".db")
		if _, err := time.Parse(dayLayout, day); err == nil {
			days = append(days, day)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(days)))
	return days, nil
}

// Prune deletes day files older than keep days before now. It returns the
// days it removed.
func (s *Store) Prune(now time.Time, keep int) ([]string, error) {
	cutoff := now.UTC().AddDate(0, 0, -keep).Format(dayLayout)
	days, err := s.Days()
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, day := range days {
		if day >= cutoff {
			continue
		}
		s.mu.Lock()
		if db, ok := s.dbs[day]; ok {
			db.Close()
			delete(s.dbs, day)
		}
		s.mu.Unlock()
		p := s.path(day)
		for _, f := range []string{p, p + "-wal", p + "-shm"} {
			if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
				return removed, err
			}
		}
		removed = append(removed, day)
	}
	return removed, nil
}

// CloseIdle closes the handles of days other than today and yesterday, so
// a long-running server does not keep every day's cache in memory.
func (s *Store) CloseIdle(now time.Time) {
	today := now.UTC().Format(dayLayout)
	yesterday := now.UTC().AddDate(0, 0, -1).Format(dayLayout)
	s.mu.Lock()
	defer s.mu.Unlock()
	for day, db := range s.dbs {
		if day != today && day != yesterday {
			db.Close()
			delete(s.dbs, day)
		}
	}
}
