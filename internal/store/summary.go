package store

import (
	"context"
	"database/sql"
	"sort"
	"sync"
	"time"
)

// SourceStat counts events from one host and app.
type SourceStat struct {
	Host  string
	App   string
	Count int64
	Last  time.Time // latest receive time
}

// Bucket is the number of events received in one interval.
type Bucket struct {
	Start time.Time
	Count int64
}

// Summary aggregates events received since a time.
type Summary struct {
	Total   int64
	Sources []SourceStat // most events first
	Buckets []Bucket     // oldest first, one per interval, gaps filled with zero
}

// slot is the resolution of the running counts. Summarize rounds since down
// to it.
const slot = 5 * time.Minute

// scanChunk is how many rows one query reads when counting. The day's only
// connection is free between chunks, so a first count of a large day does not
// hold up writes.
const scanChunk = 20000

// counts holds running counts per day file. Events are only ever added, with
// rising ids, so each call has to read just the rows added since the last.
type counts struct {
	mu   sync.Mutex
	days map[string]*dayCounts
}

type dayCounts struct {
	upTo int64 // highest id counted
	by   map[countKey]slotCount
}

type countKey struct {
	slot      int64 // receive time / slot
	host, app string
}

type slotCount struct{ n, last int64 }

// count brings a day's running counts up to date.
func (d *dayCounts) count(ctx context.Context, db *sql.DB) error {
	return eachChunk(ctx, db, &d.upTo, `SELECT received / ?, host, app, COUNT(*), MAX(received)
		FROM events WHERE id > ? AND id <= ? GROUP BY 1, 2, 3`, []any{slot.Nanoseconds()},
		func(rows *sql.Rows) (func(), error) {
			var k countKey
			var c slotCount
			if err := rows.Scan(&k.slot, &k.host, &k.app, &c.n, &c.last); err != nil {
				return nil, err
			}
			return func() {
				old := d.by[k]
				d.by[k] = slotCount{old.n + c.n, max(old.last, c.last)}
			}, nil
		})
}

// eachChunk runs query over the rows after *upTo, a range of ids at a time,
// and advances *upTo. The query takes args and then the two id bounds. What
// read returns is run only once its whole chunk has been read, so a failed
// or cancelled call never counts a row twice.
func eachChunk(ctx context.Context, db *sql.DB, upTo *int64, query string, args []any, read func(*sql.Rows) (func(), error)) error {
	var newest int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM events`).Scan(&newest); err != nil {
		return err
	}
	for *upTo < newest {
		end := min(*upTo+scanChunk, newest)
		rows, err := db.QueryContext(ctx, query, append(args[:len(args):len(args)], *upTo, end)...)
		if err != nil {
			return err
		}
		var apply []func()
		for rows.Next() {
			fn, err := read(rows)
			if err != nil {
				rows.Close()
				return err
			}
			if fn != nil {
				apply = append(apply, fn)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, fn := range apply {
			fn()
		}
		*upTo = end
	}
	return nil
}

// Summarize counts events received at or after since, per host/app and per
// interval, which must be a multiple of five minutes. since is rounded down
// to five minutes.
func (s *Store) Summarize(ctx context.Context, since time.Time, interval time.Duration) (Summary, error) {
	var sum Summary
	days, err := s.Days()
	if err != nil {
		return sum, err
	}
	sinceDay := since.UTC().Format(dayLayout)
	firstSlot := since.UnixNano() / slot.Nanoseconds()
	sources := map[[2]string]*SourceStat{}
	buckets := map[int64]int64{}
	step := interval.Nanoseconds()

	s.counts.mu.Lock()
	defer s.counts.mu.Unlock()
	for day := range s.counts.days {
		if day < sinceDay {
			delete(s.counts.days, day)
		}
	}
	for _, day := range days {
		if day < sinceDay {
			continue
		}
		db, err := s.db(day, false)
		if err != nil {
			return sum, err
		}
		if db == nil {
			continue
		}
		d := s.counts.days[day]
		if d == nil {
			d = &dayCounts{by: map[countKey]slotCount{}}
			s.counts.days[day] = d
		}
		if err := d.count(ctx, db); err != nil {
			return sum, err
		}
		for k, c := range d.by {
			if k.slot < firstSlot {
				continue
			}
			sk := [2]string{k.host, k.app}
			st := sources[sk]
			if st == nil {
				st = &SourceStat{Host: k.host, App: k.app}
				sources[sk] = st
			}
			st.Count += c.n
			if t := time.Unix(0, c.last); t.After(st.Last) {
				st.Last = t
			}
			sum.Total += c.n
			buckets[k.slot*slot.Nanoseconds()/step] += c.n
		}
	}

	for _, st := range sources {
		sum.Sources = append(sum.Sources, *st)
	}
	sort.Slice(sum.Sources, func(i, j int) bool {
		if sum.Sources[i].Count != sum.Sources[j].Count {
			return sum.Sources[i].Count > sum.Sources[j].Count
		}
		return sum.Sources[i].Host+sum.Sources[i].App < sum.Sources[j].Host+sum.Sources[j].App
	})

	first := since.UnixNano() / step
	last := time.Now().UnixNano() / step
	for b := first; b <= last; b++ {
		sum.Buckets = append(sum.Buckets, Bucket{Start: time.Unix(0, b*step), Count: buckets[b]})
	}
	return sum, nil
}

// NewMessages calls fn with the receive time and message of every event in
// a day's file with an id above after, and returns the highest id it read.
// After an error, continue from the returned id: fn has seen every event up
// to it and none beyond.
func (s *Store) NewMessages(ctx context.Context, day string, after int64, fn func(received time.Time, msg string)) (int64, error) {
	return s.newMessages(ctx, day, after, "", nil, fn)
}

// NewAppMessages is NewMessages for the events of one app.
func (s *Store) NewAppMessages(ctx context.Context, day, app string, after int64, fn func(received time.Time, msg string)) (int64, error) {
	return s.newMessages(ctx, day, after, "app = ? AND", []any{app}, fn)
}

func (s *Store) newMessages(ctx context.Context, day string, after int64, where string, args []any, fn func(received time.Time, msg string)) (int64, error) {
	db, err := s.db(day, false)
	if err != nil || db == nil {
		return after, err
	}
	err = eachChunk(ctx, db, &after, `SELECT received, message FROM events WHERE `+where+` id > ? AND id <= ?`, args,
		func(rows *sql.Rows) (func(), error) {
			var received int64
			var msg string
			if err := rows.Scan(&received, &msg); err != nil {
				return nil, err
			}
			return func() { fn(time.Unix(0, received), msg) }, nil
		})
	return after, err
}
