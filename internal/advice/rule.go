package advice

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/clbi/proxmoxsoc/internal/waf"
)

// condition is the part of a rule's condition that the log can be held
// against. The WAF describes it in docs/admin-api.md.
type condition struct {
	Except   []string       `json:"except"`
	Methods  []string       `json:"methods"`
	Paths    []string       `json:"paths"`
	Networks []netip.Prefix `json:"networks"`
	Fields   []struct {
		In   string `json:"in"`
		Name string `json:"name"`
	} `json:"fields"`
}

// Rule advises on a rule, or on the change to it that waits for a decision. It
// returns nil when the log has nothing to say.
func (v *View) Rule(app string, r waf.Rule, now time.Time) *Advice {
	text := r.Condition
	if r.Pending != nil {
		if r.Pending.Loosens || r.Pending.Remove {
			return v.loosening(app, r)
		}
		text = r.Pending.Condition
	} else if r.State != waf.StateProposed {
		return v.inForce(app, r)
	}
	var c condition
	if json.Unmarshal([]byte(text), &c) != nil {
		return nil
	}
	method, template := "", r.Endpoint
	if m, p, ok := strings.Cut(r.Endpoint, " "); ok && !strings.HasPrefix(r.Endpoint, "/") {
		method, template = m, p
	}
	switch r.Kind {
	case "method":
		if len(c.Methods) == 0 || template == "" {
			return nil
		}
		return v.proposal(app, r, now, func(q requests) (inScope, stopped bool) {
			if !matches(template, q.path) || slices.ContainsFunc(c.Except, func(e string) bool { return matches(e, q.path) }) {
				return false, false
			}
			return true, !slices.Contains(c.Methods, q.method)
		}, func(q requests) string { return q.method + " " + q.path })
	case "unknown_path":
		if len(c.Paths) == 0 {
			return nil
		}
		return v.proposal(app, r, now, func(q requests) (inScope, stopped bool) {
			return true, !slices.ContainsFunc(c.Paths, func(p string) bool { return matches(p, q.path) })
		}, func(q requests) string { return q.path })
	case "access":
		if len(c.Networks) == 0 || len(segments(template)) == 0 {
			return nil
		}
		return v.proposal(app, r, now, func(q requests) (inScope, stopped bool) {
			return true, below(template, q.path) &&
				!slices.ContainsFunc(c.Networks, func(p netip.Prefix) bool { return p.Contains(q.client) })
		}, func(q requests) string { return q.path })
	case "unknown_field":
		return sharedLinks(method, template, c)
	}
	return nil // the log has no values
}

// proposal holds a rule that is not in force against the requests in the log.
// test says whether a request is one of those that the rule is about, and
// whether it would be stopped.
func (v *View) proposal(app string, r waf.Rule, now time.Time, test func(requests) (inScope, stopped bool), name func(requests) string) *Advice {
	inScope, stopped, lost := 0, 0, 0
	visitors, losers := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	examples := map[string]int{}
	for _, q := range v.requests {
		if q.app != app {
			continue
		}
		in, stop := test(q)
		if !in {
			continue
		}
		useful := q.answered && v.visitors[q.client].ordinary()
		inScope += q.n
		if stop {
			stopped += q.n
		}
		if useful {
			visitors[q.client] = true
			if stop {
				lost += q.n
				losers[q.client] = true
				examples[name(q)] += q.n
			}
		}
	}
	if inScope == 0 {
		return nil
	}
	if lost > 0 {
		return &Advice{Level: Careful, Text: fmt.Sprintf("Would have stopped %s that the app answered %s, from %s: %s.",
			count(lost, "request", "requests"), v.sinceText(),
			count(len(losers), "address that looks like an ordinary visitor", "addresses that look like ordinary visitors"), most(examples))}
	}
	text := fmt.Sprintf("Would not have stopped any ordinary visitor among %s in the log %s.", count(inScope, "request", "requests"), v.sinceText())
	if stopped > 0 {
		text = fmt.Sprintf("Would have stopped %s %s, none of them ordinary use.", count(stopped, "request", "requests"), v.sinceText())
	}
	// The trial sees more than the log. What it stopped has to be explained.
	explained := r.Trial == nil || r.Trial.Undetermined == 0 && r.Trial.WouldBlock <= int64(stopped)
	if inScope >= 20 && len(visitors) >= 3 && explained && v.longEnough(now) {
		return v.recommend(text, 0)
	}
	return &Advice{Text: text}
}

// most names the three most common examples.
func most(examples map[string]int) string {
	names := make([]string, 0, len(examples))
	for n := range examples {
		names = append(names, n)
	}
	slices.SortFunc(names, func(a, b string) int {
		if d := examples[b] - examples[a]; d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	if len(names) > 3 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:3], ", "), len(names)-3)
	}
	return join(names)
}

// stoppedBy returns what a rule in force has refused: all requests, and those
// from addresses that have done nothing suspicious.
func (v *View) stoppedBy(app, rule string) (all, harmless, addresses int) {
	for a, n := range v.refused[ruleKey{app, rule}] {
		all += n
		// Someone who is refused at the first page may never get an answer.
		if who := v.visitors[a]; who.bad() == 0 || who.regular() {
			harmless += n
			addresses++
		}
	}
	return all, harmless, addresses
}

func (v *View) inForce(app string, r waf.Rule) *Advice {
	all, harmless, addresses := v.stoppedBy(app, r.ID)
	if all == 0 {
		return nil
	}
	a := &Advice{Text: fmt.Sprintf("Has refused %s %s", count(all, "request", "requests"), v.sinceText())}
	if harmless == 0 {
		a.Text += ", all from addresses that also attack or scan."
		return a
	}
	a.Text += fmt.Sprintf(", %d of them from %s.", harmless,
		count(addresses, "address that has done nothing else suspicious", "addresses that have done nothing else suspicious"))
	if addresses >= 2 {
		a.Level = Careful
		a.Text += " The rule may be too strict."
	}
	return a
}

// loosening advises on a change that lets more through. If the rule refuses
// ordinary visitors today, that speaks for the change.
func (v *View) loosening(app string, r waf.Rule) *Advice {
	a := v.inForce(app, r)
	if a.Doubtful() {
		return v.recommend(a.Text, 0)
	}
	return a
}

// sharedLinks warns about rules that stop links with a tracking parameter. The
// log has no query strings, so this cannot be counted.
func sharedLinks(method, template string, c condition) *Advice {
	if method != "GET" || asset(template) || slices.Contains(segments(strings.ToLower(template)), "api") {
		return nil
	}
	for _, f := range c.Fields {
		if f.In == "query" && strings.HasPrefix(f.Name, "utm_") {
			return nil
		}
	}
	return &Advice{Level: Careful, Text: "Links to a page often get additions such as ?utm_source= or ?fbclid= when they are shared, and this rule answers those with 403. The WAF's log has no query strings, so socd cannot see how common it is here."}
}

func asset(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".json", ".txt", ".xml":
		return true
	}
	return false
}

// matches reports whether a path from the log fits a template such as
// /orders/{id}. Parts that the WAF has masked in the log, such as {token},
// fit anything, so that socd never warns about what it cannot see.
func matches(template, p string) bool {
	for {
		t, tRest, tMore := strings.Cut(template, "/")
		s, pRest, pMore := strings.Cut(p, "/")
		if end := strings.IndexByte(t, '}'); end > 0 && t[0] == '{' {
			if !masked(s) && !strings.HasSuffix(s, t[end+1:]) {
				return false
			}
		} else if t != s && !masked(s) {
			return false
		}
		if !tMore || !pMore {
			return tMore == pMore
		}
		template, p = tRest, pRest
	}
}

func masked(segment string) bool {
	return strings.Contains(segment, "{") && strings.Contains(segment, "}")
}

// segments splits a path the way access rules do, where //admin is /admin.
func segments(p string) []string {
	return slices.DeleteFunc(strings.Split(p, "/"), func(s string) bool { return s == "" || s == "." })
}

// below reports whether p is the page that an access rule names, or below it.
func below(prefix, p string) bool {
	want, have := segments(prefix), segments(p)
	return len(have) >= len(want) && slices.EqualFunc(want, have[:len(want)], strings.EqualFold)
}
