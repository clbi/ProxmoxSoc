package rules

import (
	"hash/maphash"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
)

// maxGroups caps the state kept per rule so a flood of distinct values
// (e.g. a scan from many addresses) cannot exhaust memory.
const maxGroups = 5000

// maxSamples is how many matching messages an alert carries.
const maxSamples = 5

// Alert is what a rule produces.
type Alert struct {
	RuleID   string
	Title    string
	Severity Severity
	Time     time.Time
	Group    string            // the group or first-seen key, empty for simple rules
	Fields   map[string]string // fields of the event that completed the alert
	Count    int               // matching events behind the alert
	Samples  []string          // the latest matching messages, at most maxSamples
	Block    *Block            // the rule's automatic block, if it has one
}

// SeenStore remembers first_seen keys across restarts.
type SeenStore interface {
	// CheckAndMark reports whether key was already seen for rule, and
	// records it if not.
	CheckAndMark(ruleID, key string, t time.Time) (seen bool, err error)
}

// MemorySeen is a SeenStore that forgets on restart. Use it for tests and
// for replaying history.
type MemorySeen struct {
	mu   sync.Mutex
	keys map[string]bool
}

// CheckAndMark implements SeenStore.
func (m *MemorySeen) CheckAndMark(ruleID, key string, _ time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys == nil {
		m.keys = map[string]bool{}
	}
	k := ruleID + "\x00" + key
	if m.keys[k] {
		return true, nil
	}
	m.keys[k] = true
	return false, nil
}

type groupState struct {
	times   []time.Time
	values  []uint64 // hashes of the distinct field, one for each of times
	samples []string
	until   time.Time // suppressed until
}

type ruleState struct {
	groups map[string]*groupState
}

// Engine evaluates events against a set of rules. It is not safe for
// concurrent use; call Evaluate from one goroutine.
type Engine struct {
	rules []*Rule
	state map[string]*ruleState
	seen  SeenStore
	seed  maphash.Seed
}

// NewEngine returns an engine for the enabled rules.
func NewEngine(rules []*Rule, seen SeenStore) *Engine {
	if seen == nil {
		seen = &MemorySeen{}
	}
	e := &Engine{state: map[string]*ruleState{}, seen: seen, seed: maphash.MakeSeed()}
	for _, r := range rules {
		if r.Disabled {
			continue
		}
		e.rules = append(e.rules, r)
		e.state[r.ID] = &ruleState{groups: map[string]*groupState{}}
	}
	return e
}

// Rules returns the enabled rules.
func (e *Engine) Rules() []*Rule { return e.rules }

// Evaluate runs ev through every rule and returns the alerts it completes.
// An error from the SeenStore is returned along with any alerts produced.
func (e *Engine) Evaluate(ev event.Event) ([]Alert, error) {
	var out []Alert
	var firstErr error
	for _, r := range e.rules {
		fields, ok := r.Match(ev)
		if !ok {
			continue
		}
		a, err := e.apply(r, ev, fields)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if a != nil {
			out = append(out, *a)
		}
	}
	return out, firstErr
}

// Fields returns the standard fields of an event.
func Fields(ev event.Event) map[string]string {
	return map[string]string{
		"host":      ev.Host,
		"app":       ev.App,
		"procid":    ev.ProcID,
		"msgid":     ev.MsgID,
		"source":    ev.Source,
		"transport": ev.Transport,
		"message":   ev.Message,
		"severity":  strconv.Itoa(ev.Severity),
		"facility":  strconv.Itoa(ev.Facility),
	}
}

// Match reports whether ev matches the rule's conditions, and returns the
// event's fields including named regex groups.
func (r *Rule) Match(ev event.Event) (map[string]string, bool) {
	f := Fields(ev)
	for field, set := range r.where {
		if !set[f[field]] {
			return nil, false
		}
	}
	for field, re := range r.exclude {
		if re.MatchString(f[field]) {
			return nil, false
		}
	}
	if r.sigma != nil && !r.sigma.match(f) {
		return nil, false
	}
	// Run regexes in a stable order so later ones can use groups from
	// earlier ones deterministically.
	names := make([]string, 0, len(r.regex))
	for field := range r.regex {
		names = append(names, field)
	}
	sort.Strings(names)
	for _, field := range names {
		re := r.regex[field]
		m := re.FindStringSubmatch(f[field])
		if m == nil {
			return nil, false
		}
		for i, name := range re.SubexpNames() {
			if name != "" && i < len(m) {
				f[name] = m[i]
			}
		}
	}
	return f, true
}

func eventTime(ev event.Event) time.Time {
	if !ev.Received.IsZero() {
		return ev.Received
	}
	return ev.Timestamp
}

func (e *Engine) apply(r *Rule, ev event.Event, fields map[string]string) (*Alert, error) {
	now := eventTime(ev)
	st := e.state[r.ID]

	switch {
	case r.FirstSeen != nil:
		key, ok := groupKey(fields, r.FirstSeen.Fields)
		if !ok {
			return nil, nil
		}
		seen, err := e.seen.CheckAndMark(r.ID, key, now)
		if err != nil || seen {
			return nil, err
		}
		return newAlert(r, now, key, fields, 1, []string{ev.Message}), nil

	case r.Threshold != nil:
		t := r.Threshold
		key, ok := groupKey(fields, t.GroupBy)
		if !ok {
			return nil, nil
		}
		value := fields[t.Distinct]
		if t.Distinct != "" && value == "" {
			return nil, nil
		}
		g := st.group(key, now, time.Duration(t.Window))
		cutoff := now.Add(-time.Duration(t.Window))
		g.times = trimBefore(g.times, cutoff)
		if t.Distinct != "" {
			g.values = g.values[len(g.values)-len(g.times):]
			g.addDistinct(maphash.String(e.seed, value), t.Count)
		}
		g.times = append(g.times, now)
		g.samples = append(g.samples, ev.Message)
		if len(g.samples) > maxSamples {
			g.samples = g.samples[len(g.samples)-maxSamples:]
		}
		if len(g.times) < t.Count || now.Before(g.until) {
			return nil, nil
		}
		a := newAlert(r, now, key, fields, len(g.times), g.samples)
		suppress := time.Duration(r.Suppress)
		if suppress == 0 {
			suppress = time.Duration(t.Window)
		}
		g.until = now.Add(suppress)
		g.times, g.values, g.samples = nil, nil, nil
		return a, nil

	default:
		key := ""
		if r.Suppress > 0 {
			key = fields["host"]
			g := st.group(key, now, time.Duration(r.Suppress))
			if now.Before(g.until) {
				return nil, nil
			}
			g.until = now.Add(time.Duration(r.Suppress))
		}
		return newAlert(r, now, key, fields, 1, []string{ev.Message}), nil
	}
}

// addDistinct makes room for a value that is about to be added to times: the
// same value from before is forgotten, and so is the oldest one if there are
// already count of them, which keeps the search short in a flood.
func (g *groupState) addDistinct(value uint64, count int) {
	i := slices.Index(g.values, value)
	if i < 0 && len(g.values) >= count {
		i = 0
	}
	if i >= 0 {
		g.values = slices.Delete(g.values, i, i+1)
		g.times = slices.Delete(g.times, i, i+1)
	}
	g.values = append(g.values, value)
}

// group returns the state for key, creating it and evicting stale groups
// when the rule is at its cap.
func (s *ruleState) group(key string, now time.Time, ttl time.Duration) *groupState {
	if g, ok := s.groups[key]; ok {
		return g
	}
	if len(s.groups) >= maxGroups {
		for k, g := range s.groups {
			last := g.until
			if n := len(g.times); n > 0 && g.times[n-1].After(last) {
				last = g.times[n-1]
			}
			if now.Sub(last) > ttl {
				delete(s.groups, k)
			}
		}
		// Still full: drop arbitrary groups rather than grow without bound.
		for k := range s.groups {
			if len(s.groups) < maxGroups {
				break
			}
			delete(s.groups, k)
		}
	}
	g := &groupState{}
	s.groups[key] = g
	return g
}

func trimBefore(times []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(times) && times[i].Before(cutoff) {
		i++
	}
	return times[i:]
}

func groupKey(fields map[string]string, names []string) (string, bool) {
	if len(names) == 0 {
		return "", true
	}
	parts := make([]string, len(names))
	for i, n := range names {
		v := fields[n]
		if v == "" {
			return "", false
		}
		parts[i] = n + "=" + v
	}
	return strings.Join(parts, " "), true
}

func newAlert(r *Rule, t time.Time, key string, fields map[string]string, count int, samples []string) *Alert {
	f := make(map[string]string, len(fields))
	for k, v := range fields {
		if k != "message" {
			f[k] = v
		}
	}
	return &Alert{
		RuleID:   r.ID,
		Title:    Expand(r.Title, fields),
		Severity: r.Severity,
		Time:     t,
		Group:    key,
		Fields:   f,
		Count:    count,
		Samples:  append([]string(nil), samples...),
		Block:    r.Block,
	}
}

// Expand replaces {{name}} in s with fields[name].
func Expand(s string, fields map[string]string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := strings.Index(s[i:], "}}")
		if j < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		name := strings.TrimSpace(s[i+2 : i+j])
		if v, ok := fields[name]; ok {
			b.WriteString(v)
		} else {
			b.WriteString(s[i : i+j+2])
		}
		s = s[i+j+2:]
	}
}
