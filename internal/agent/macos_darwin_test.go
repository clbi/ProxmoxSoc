//go:build darwin

package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestMacOSRealLog checks that the parser understands what this
// machine's "log" command prints (CI).
func TestMacOSRealLog(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	stop := errors.New("stop")
	n := 0
	err := runLines(ctx, "/usr/bin/log", []string{"show", "--style", "ndjson", "--info", "--last", "2m"}, func(line []byte) error {
		if r, ok := parseMacOSLog(line); ok {
			if r.Time.IsZero() || r.Cursor == "" {
				t.Errorf("record = %+v", r)
			}
			n++
			if n >= 20 {
				return stop
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, stop) && !errors.Is(err, errExited) {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no entries parsed from log show")
	}
}

// TestMacOSPredicateValid makes sure "log" accepts the default predicate.
func TestMacOSPredicateValid(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := runLines(ctx, "/usr/bin/log", []string{"show", "--style", "ndjson", "--last", "1m", "--predicate", DefaultMacOSPredicate}, func([]byte) error { return nil })
	if err != nil && !errors.Is(err, errExited) {
		t.Fatal(err)
	}
}
