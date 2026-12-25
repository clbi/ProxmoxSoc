package advice

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/waf"
)

var now = time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)

// logged writes requests the way the WAF does.
type logged struct {
	Log
	day string
}

func (l *logged) request(client, method, uri string, status, times int) {
	l.event(times, `{"event":"request","app":"shop","client_ip":%q,"method":%q,"uri":%q,"status":%d}`, client, method, uri, status)
}

func (l *logged) event(times int, format string, args ...any) {
	at, _ := time.Parse(time.DateOnly, l.day)
	for range times {
		l.Add(l.day, at, fmt.Sprintf(format, args...))
	}
}

func newLog() *logged {
	l := &logged{day: "2026-01-05"}
	for i := range 4 { // ordinary visitors
		client := fmt.Sprintf("192.0.2.%d", i+1)
		l.request(client, "GET", "/", 200, 10)
		l.request(client, "GET", "/orders/17", 200, 20)
		l.request(client, "GET", "/favicon.ico", 404, 3)
	}
	for i := range 3 { // scanners from one network
		client := fmt.Sprintf("203.0.113.%d", i+1)
		for _, p := range []string{"/.env", "/wp-login.php", "/.git/config"} {
			l.request(client, "GET", p, 200, 1) // the app answers 200 to everything
		}
		l.request(client, "DELETE", "/orders/17", 200, 40)
	}
	return l
}

func check(t *testing.T, name string, a *Advice, level string, text ...string) {
	t.Helper()
	if a == nil {
		t.Errorf("%s: no advice", name)
		return
	}
	if a.Level != level {
		t.Errorf("%s: level %q, want %q (%s)", name, a.Level, level, a.Text)
	}
	for _, s := range text {
		if !strings.Contains(a.Text, s) {
			t.Errorf("%s: %q lacks %q", name, a.Text, s)
		}
	}
}

func TestAddress(t *testing.T) {
	l := newLog()
	l.event(4, `{"event":"request_suspected","app":"shop","source":"core_rules","client_ip":"192.0.2.1","would_block":true}`)
	l.event(9, `{"event":"request_suspected","app":"shop","source":"core_rules","client_ip":"192.0.2.2"}`) // under the limit
	l.day = "2026-01-06"
	l.request("203.0.113.1", "GET", "/.env", 404, 1)
	l.request("198.51.100.9", "GET", "/old", 404, 5)
	v := l.View()

	a := v.Address(netip.MustParseAddr("203.0.113.1"))
	check(t, "scanner", a, Recommended, "3 pages that only scanners ask for", "back on 2 days")
	if a.Hours != week {
		t.Errorf("returning scanner: %d hours", a.Hours)
	}
	if a := v.Address(netip.MustParseAddr("203.0.113.2")); a.Hours != oneDay {
		t.Errorf("new scanner: %d hours", a.Hours)
	}
	check(t, "false alarm", v.Address(netip.MustParseAddr("::ffff:192.0.2.1")), Careful, "4 attack attempts", "30 ordinary answers", "false alarm")
	if a := v.Address(netip.MustParseAddr("192.0.2.2")); strings.Contains(a.Text, "attack") {
		t.Errorf("matches under the limit count: %s", a.Text)
	}
	check(t, "one missing page", v.Address(netip.MustParseAddr("198.51.100.9")), "", "1 page that does not exist")
	if a := v.Address(netip.MustParseAddr("198.51.100.1")); a != nil {
		t.Errorf("never seen: %+v", a)
	}
}

// Someone who is answered a lot but also looks for many pages that do not exist
// is neither cleared nor condemned.
func TestAddressManyMissing(t *testing.T) {
	l := newLog()
	for i := range 9 {
		l.request("198.51.100.9", "GET", fmt.Sprintf("/old%d", i), 404, 2)
	}
	l.request("198.51.100.9", "GET", "/", 200, 65)
	a := netip.MustParseAddr("198.51.100.9")
	check(t, "nine", l.View().Address(a), Careful, "9 pages that do not exist")
	l.request("198.51.100.9", "GET", "/old9", 404, 1)
	check(t, "ten", l.View().Address(a), "", "10 pages that do not exist", "65 ordinary answers")
}

func TestNetwork(t *testing.T) {
	l := newLog()
	n := netip.MustParsePrefix("203.0.113.0/24")
	check(t, "scanners", l.View().Network(n), Recommended, "3 addresses", "3 of them")
	check(t, "visitors", l.View().Network(netip.MustParsePrefix("192.0.2.0/24")), Careful, "0 of them", "4 look like ordinary visitors")
	l.request("203.0.113.200", "GET", "/", 200, 1)
	check(t, "mixed", l.View().Network(n), Careful, "1 looks like an ordinary visitor")
	l.request("198.51.100.9", "GET", "/.env", 404, 1)
	check(t, "alone", l.View().Network(netip.MustParsePrefix("198.51.100.0/24")), "", "blocking the address is enough")
	if a := l.View().Network(netip.MustParsePrefix("10.0.0.0/24")); a != nil {
		t.Errorf("never seen: %+v", a)
	}
}

func TestPath(t *testing.T) {
	v := newLog().View()
	check(t, "scanned", v.Path("shop", "/.env"), Recommended, "3 addresses have")
	check(t, "scanned, all apps", v.Path("", "/.env"), Recommended)
	check(t, "used", v.Path("shop", "/orders"), Careful, "4 look like ordinary visitors", "80 times")
	if a := v.Path("blog", "/.env"); a != nil {
		t.Errorf("another app: %+v", a)
	}
}

func TestRule(t *testing.T) {
	l := newLog()
	rule := func(kind, endpoint, cond string) waf.Rule {
		return waf.Rule{ID: "r_1", Kind: kind, State: waf.StateProposed, Endpoint: endpoint, Condition: cond}
	}
	advise := func(r waf.Rule) *Advice { return l.View().Rule("shop", r, now) }

	get := rule("method", "/orders/{id}", `{"methods":["GET","HEAD"]}`)
	check(t, "only scanners use DELETE", advise(get), Recommended, "120 requests", "none of them ordinary")
	get.Trial = &waf.Trial{WouldBlock: 121}
	check(t, "the trial stopped more than the log shows", advise(get), "")
	get.Trial = nil
	if a := l.View().Rule("shop", get, now.AddDate(0, 0, -4)); a.Level != "" {
		t.Errorf("recommended after a day of log: %+v", a)
	}
	check(t, "paths", advise(rule("unknown_path", "", `{"paths":["/","/orders/{id}"]}`)), Recommended, "21 requests")
	check(t, "a used path is missing", advise(rule("unknown_path", "", `{"paths":["/"]}`)), Careful, "80 requests", "4 addresses", "/orders/17")
	check(t, "access, used", advise(rule("access", "/Orders", `{"networks":["10.0.0.0/8"]}`)), Careful, "80 requests")
	check(t, "access, from inside", advise(rule("access", "/orders", `{"networks":["192.0.2.0/24"]}`)), Recommended)
	check(t, "access, unused", advise(rule("access", "/admin", `{"networks":["10.0.0.0/8"]}`)), Recommended, "Would not have stopped")

	l.request("192.0.2.1", "POST", "/orders/17", 303, 2)
	check(t, "a form in use", advise(get), Careful, "2 requests", "1 address that", "POST /orders/17")
	get.Pending = &waf.Pending{Condition: `{"methods":["GET","POST"]}`}
	check(t, "the change, not the rule", advise(get), Recommended)

	check(t, "shared links", advise(rule("unknown_field", "GET /", `{}`)), Careful, "utm_source")
	for _, r := range []waf.Rule{
		rule("unknown_field", "GET /", `{"fields":[{"in":"query","name":"utm_source"}]}`),
		rule("unknown_field", "GET /api/orders", `{}`),
		rule("unknown_field", "GET /app.js", `{}`),
		rule("unknown_field", "POST /", `{}`),
		rule("limits", "GET /", `{"max":3}`),
		rule("method", "/nobody", `{"methods":["GET"]}`),
		rule("method", "/orders/{id}", `not JSON`),
		rule("new_kind", "GET /", `{}`),
	} {
		if a := advise(r); a != nil {
			t.Errorf("%s %s %s: %+v", r.Kind, r.Endpoint, r.Condition, a)
		}
	}
}

func TestRuleInForce(t *testing.T) {
	l := newLog()
	refuse := func(client string, n int) {
		l.event(n, `{"event":"request_blocked","app":"shop","source":"learned_rule","client_ip":%q,"uri":"/","status":403,"rule_id":"r_1"}`, client)
	}
	r := waf.Rule{ID: "r_1", Kind: "unknown_field", State: waf.StateActive}
	if a := l.View().Rule("shop", r, now); a != nil {
		t.Errorf("nothing refused: %+v", a)
	}
	refuse("203.0.113.1", 5)
	check(t, "scanner refused", l.View().Rule("shop", r, now), "", "5 requests", "all from addresses that also attack")
	refuse("192.0.2.1", 2)
	refuse("198.51.100.7", 1) // never got further than this
	check(t, "visitors refused", l.View().Rule("shop", r, now), Careful, "8 requests", "3 of them from 2 addresses", "too strict")
	r.Pending = &waf.Pending{Loosens: true}
	check(t, "change that lets them in", l.View().Rule("shop", r, now), Recommended)
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		template, path string
		want           bool
	}{
		{"/", "/", true}, {"/", "/a", false}, {"/a", "/a/", false}, {"/a/{id}", "/a/1", true}, {"/a/{id}", "/a", false},
		{"/{file}.js", "/x.js", true}, {"/{file}.js", "/x.css", false}, {"/reset/new", "/reset/{masked}", true}, {"/A", "/a", false},
	} {
		if got := matches(c.template, c.path); got != c.want {
			t.Errorf("matches(%q, %q) = %v", c.template, c.path, got)
		}
	}
}

func TestLogBounds(t *testing.T) {
	l := newLog()
	for i := range maxPerDay {
		l.request("203.0.113.9", "GET", fmt.Sprintf("/x%d", i), 404, 1)
	}
	check(t, "part of the log", l.View().Path("shop", "/.env"), "", "only read part")
	l.Add("2026-01-07", now, `not JSON`)
	l.Add("2026-01-07", now, `{"event":"config_changed"}`)
	l.Forget("2026-01-06")
	if v := l.View(); len(v.visitors) != 0 || v.Address(netip.MustParseAddr("203.0.113.1")) != nil {
		t.Errorf("%d visitors left", len(v.visitors))
	}
}
