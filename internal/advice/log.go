// Package advice weighs proposed rules and blocks against what the WAF's log
// says about the visitors: who attacks, who uses the apps as they are meant to
// be used, and what a rule would have stopped.
package advice

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
	"unique"
)

// Days is how many days of log the advice is based on.
const Days = 7

// maxPerDay bounds the memory for one day. Ordinary traffic repeats itself and
// stays far below; only a scan with unique paths gets here.
const maxPerDay = 20000

// Log is a summary of the WAF's log, per day. It is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	days map[string]*day
}

type day struct {
	first time.Time
	seen  map[entry]int
	full  bool // something was left out
}

type event uint8

const (
	request event = iota // the access log
	attack               // the core rules stopped it, or would have
	refused              // a learned rule or an access rule stopped it
)

type entry struct {
	event  event
	status int16
	client netip.Addr
	app    unique.Handle[string]
	method unique.Handle[string]
	path   unique.Handle[string] // the rule's ID for refused
}

// Add reads one message from the WAF. name is the day, such as 2026-01-31.
// Messages about anything but requests are ignored.
func (l *Log) Add(name string, received time.Time, message string) {
	var m struct {
		Event, App, Source, Method, URI string
		Client                          string `json:"client_ip"`
		Rule                            string `json:"rule_id"`
		Status                          int
		WouldBlock                      bool `json:"would_block"`
	}
	if json.Unmarshal([]byte(message), &m) != nil || m.App == "" {
		return
	}
	client, err := netip.ParseAddr(m.Client)
	if err != nil {
		return
	}
	path, _, _ := strings.Cut(m.URI, "?")
	e := entry{client: client.Unmap(), status: int16(m.Status), app: unique.Make(m.App), method: unique.Make(m.Method)}
	switch {
	case m.Event == "request":
	case m.Source == "core_rules" && (m.Event == "request_blocked" || m.Event == "request_suspected" && m.WouldBlock):
		e.event = attack
	case m.Event == "request_blocked" && m.Rule != "":
		e.event, path = refused, m.Rule
	default:
		return
	}
	e.path = unique.Make(path)

	l.mu.Lock()
	defer l.mu.Unlock()
	d := l.days[name]
	if d == nil {
		if l.days == nil {
			l.days = map[string]*day{}
		}
		d = &day{first: received, seen: map[entry]int{}}
		l.days[name] = d
	}
	if received.Before(d.first) {
		d.first = received
	}
	if _, ok := d.seen[e]; !ok && len(d.seen) >= maxPerDay {
		d.full = true
		return
	}
	d.seen[e]++
}

// Forget drops the days before oldest.
func (l *Log) Forget(oldest string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for name := range l.days {
		if name < oldest {
			delete(l.days, name)
		}
	}
}

// View is the log at one moment, with each visitor summed up.
type View struct {
	since    time.Time
	full     bool
	requests []requests
	refused  map[ruleKey]map[netip.Addr]int
	visitors map[netip.Addr]*visitor
}

type ruleKey struct{ app, rule string }

// requests are alike: same visitor, method, path and answer.
type requests struct {
	app, method, path string
	client            netip.Addr
	n                 int
	answered          bool // the app gave the visitor what they asked for
}

// visitor is what one address has done in all apps.
type visitor struct {
	answered int             // requests that got an ordinary answer
	attacks  int             // requests that the core rules react to
	missing  map[string]bool // paths that do not exist
	probes   map[string]bool // paths that only scanners ask for
	badDays  map[string]bool
}

// bad is how many things the visitor has done that a person seldom does.
func (v *visitor) bad() int { return v.attacks + len(v.missing) + len(v.probes) }

// hostile visitors attack or scan, and do little else. An app that answers 200
// to everything makes a scanner look busy, so probes count whatever the answer.
func (v *visitor) hostile() bool {
	return len(v.probes) >= 3 || v.bad() >= 3 && v.answered <= v.bad()
}

// scanMissing is how many different missing pages it takes to look like a scan,
// as in the alert rule on 404s.
const scanMissing = 10

// regular visitors use the apps so much that a few odd requests are more
// likely to be mistakes than attacks.
func (v *visitor) regular() bool {
	return !v.hostile() && len(v.missing) < scanMissing && v.answered >= 20 && v.answered >= 4*v.bad()
}

// ordinary visitors have been answered and give no reason for suspicion.
func (v *visitor) ordinary() bool {
	return v.regular() || v.answered > 0 && v.bad() == 0
}

// probePath are pages that no app here has. The apps are assumed not to be
// WordPress or PHP, as in the alert rules.
var probePath = regexp.MustCompile(`(?i)/(?:\.(?:env|git|aws|ssh|svn|hg|vscode|ds_store)|wp-(?:admin|login|includes|content|config)|(?:xmlrpc|phpinfo|wlwmanifest)\.|(?:phpmyadmin|pma|server-status|actuator|cgi-bin|boaform|hnap1)(?:/|$)|vendor/phpunit)`)

// askedAnyway are pages that browsers and well-behaved robots ask for without
// anyone linking to them.
var askedAnyway = regexp.MustCompile(`^/(?:favicon\.ico|apple-touch-icon[a-z0-9-]*\.png|robots\.txt|sitemap\.xml|(?:app-)?ads\.txt|\.well-known/.*|.*\.(?:js|css)\.map)$`)

// answered reports whether a status means that the app served the visitor. 301
// and 308 do not: they are also how http becomes https for any path at all.
func answered(status int16) bool {
	return status == 101 || status >= 200 && status < 400 && status != 301 && status != 308
}

// View sums up the log.
func (l *Log) View() *View {
	l.mu.Lock()
	defer l.mu.Unlock()
	v := &View{refused: map[ruleKey]map[netip.Addr]int{}, visitors: map[netip.Addr]*visitor{}}
	for name, d := range l.days {
		if v.since.IsZero() || d.first.Before(v.since) {
			v.since = d.first
		}
		v.full = v.full || d.full
		for e, n := range d.seen {
			who := v.visitors[e.client]
			if who == nil {
				who = &visitor{missing: map[string]bool{}, probes: map[string]bool{}, badDays: map[string]bool{}}
				v.visitors[e.client] = who
			}
			app, path := e.app.Value(), e.path.Value()
			switch e.event {
			case attack:
				who.attacks += n
				who.badDays[name] = true
			case refused:
				k := ruleKey{app, path}
				if v.refused[k] == nil {
					v.refused[k] = map[netip.Addr]int{}
				}
				v.refused[k][e.client] += n
			case request:
				ok := answered(e.status)
				switch {
				case probePath.MatchString(path):
					who.probes[app+path] = true
					who.badDays[name] = true
				case ok:
					who.answered += n
				case (e.status == 404 || e.status == 410) && !askedAnyway.MatchString(path):
					who.missing[app+path] = true
					who.badDays[name] = true
				}
				v.requests = append(v.requests, requests{app: app, method: e.method.Value(), path: path, client: e.client, n: n, answered: ok})
			}
		}
	}
	return v
}
