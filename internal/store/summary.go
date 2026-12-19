package store

import (
	"context"
	"sort"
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

// Summarize counts events received at or after since, per host/app and per
// interval.
func (s *Store) Summarize(ctx context.Context, since time.Time, interval time.Duration) (Summary, error) {
	var sum Summary
	days, err := s.Days()
	if err != nil {
		return sum, err
	}
	sinceDay := since.UTC().Format(dayLayout)
	sources := map[[2]string]*SourceStat{}
	buckets := map[int64]int64{}
	step := interval.Nanoseconds()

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
		rows, err := db.QueryContext(ctx, `SELECT host, app, COUNT(*), MAX(received)
			FROM events WHERE received >= ? GROUP BY host, app`, since.UnixNano())
		if err != nil {
			return sum, err
		}
		for rows.Next() {
			var host, app string
			var n, last int64
			if err := rows.Scan(&host, &app, &n, &last); err != nil {
				rows.Close()
				return sum, err
			}
			k := [2]string{host, app}
			st := sources[k]
			if st == nil {
				st = &SourceStat{Host: host, App: app}
				sources[k] = st
			}
			st.Count += n
			if t := time.Unix(0, last); t.After(st.Last) {
				st.Last = t
			}
			sum.Total += n
		}
		rows.Close()

		rows, err = db.QueryContext(ctx, `SELECT received / ?, COUNT(*)
			FROM events WHERE received >= ? GROUP BY 1`, step, since.UnixNano())
		if err != nil {
			return sum, err
		}
		for rows.Next() {
			var b, n int64
			if err := rows.Scan(&b, &n); err != nil {
				rows.Close()
				return sum, err
			}
			buckets[b] += n
		}
		rows.Close()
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

// EachMessage calls fn with the message of every event received at or
// after since, oldest day first.
func (s *Store) EachMessage(ctx context.Context, since time.Time, fn func(msg string)) error {
	days, err := s.Days()
	if err != nil {
		return err
	}
	sinceDay := since.UTC().Format(dayLayout)
	for _, day := range days {
		if day < sinceDay {
			continue
		}
		db, err := s.db(day, false)
		if err != nil {
			return err
		}
		if db == nil {
			continue
		}
		rows, err := db.QueryContext(ctx, `SELECT message FROM events WHERE received >= ?`, since.UnixNano())
		if err != nil {
			return err
		}
		for rows.Next() {
			var msg string
			if err := rows.Scan(&msg); err != nil {
				rows.Close()
				return err
			}
			fn(msg)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
