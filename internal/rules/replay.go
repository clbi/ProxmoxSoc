package rules

import (
	"sort"

	"github.com/clbi/proxmoxsoc/internal/event"
)

// Replay runs events through a fresh engine, oldest first, and returns the
// alerts the rules would have produced. first_seen state is kept in memory
// only, so a replay never affects the live server.
func Replay(rs []*Rule, events []event.Event) []Alert {
	evs := append([]event.Event(nil), events...)
	sort.SliceStable(evs, func(i, j int) bool { return eventTime(evs[i]).Before(eventTime(evs[j])) })
	eng := NewEngine(rs, &MemorySeen{})
	var out []Alert
	for _, ev := range evs {
		a, _ := eng.Evaluate(ev)
		out = append(out, a...)
	}
	return out
}
