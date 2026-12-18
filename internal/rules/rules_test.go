package rules

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
)

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func mkev(host, app, msg string, at time.Duration) event.Event {
	return event.Event{Host: host, App: app, Message: msg, Received: t0.Add(at), Timestamp: t0.Add(at)}
}

func loadTest(t *testing.T) *Engine {
	t.Helper()
	rs, err := LoadDir("../../testdata/rules")
	if err != nil {
		t.Fatal(err)
	}
	return NewEngine(rs, nil)
}

func run(t *testing.T, e *Engine, evs ...event.Event) []Alert {
	t.Helper()
	var out []Alert
	for _, ev := range evs {
		a, err := e.Evaluate(ev)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, a...)
	}
	return out
}

func TestLoadDir(t *testing.T) {
	rs, err := LoadDir("../../testdata/rules")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 4 {
		t.Fatalf("loaded %d rules, want 4", len(rs))
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]string{
		"bad id":          "id: Bad ID\ntitle: x\nwhere: {app: a}\n",
		"no title":        "id: a\nwhere: {app: a}\n",
		"no condition":    "id: a\ntitle: x\n",
		"bad regex":       "id: a\ntitle: x\nregex: {message: '('}\n",
		"unknown field":   "id: a\ntitle: x\nwhere: {app: a}\nwhre: {}\n",
		"bad severity":    "id: a\ntitle: x\nseverity: huge\nwhere: {app: a}\n",
		"low threshold":   "id: a\ntitle: x\nwhere: {app: a}\nthreshold: {count: 1, window: 1m}\n",
		"no window":       "id: a\ntitle: x\nwhere: {app: a}\nthreshold: {count: 3}\n",
		"both modes":      "id: a\ntitle: x\nwhere: {app: a}\nthreshold: {count: 3, window: 1m}\nfirst_seen: {fields: [host]}\n",
		"duplicate id":    "id: a\ntitle: x\nwhere: {app: a}\n---\nid: a\ntitle: y\nwhere: {app: b}\n",
		"bad duration":    "id: a\ntitle: x\nwhere: {app: a}\nsuppress: soon\n",
		"empty firstseen": "id: a\ntitle: x\nwhere: {app: a}\nfirst_seen: {fields: []}\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			os.WriteFile(filepath.Join(dir, "r.yml"), []byte(body), 0o644)
			if _, err := LoadDir(dir); err == nil {
				t.Error("want error")
			}
		})
	}
}

func TestThreshold(t *testing.T) {
	e := loadTest(t)
	fail := func(ip string, at time.Duration) event.Event {
		return mkev("pve", "sshd", "Failed password for root from "+ip+" port 22 ssh2", at)
	}
	// Four attempts: no alert. Another address does not count.
	a := run(t, e,
		fail("203.0.113.7", 0), fail("203.0.113.7", 10*time.Second),
		fail("203.0.113.7", 20*time.Second), fail("198.51.100.1", 25*time.Second),
		fail("203.0.113.7", 30*time.Second))
	if len(a) != 0 {
		t.Fatalf("early alert: %+v", a)
	}
	// Fifth within two minutes fires.
	a = run(t, e, fail("203.0.113.7", 40*time.Second))
	if len(a) != 1 {
		t.Fatalf("got %d alerts, want 1", len(a))
	}
	got := a[0]
	if got.RuleID != "ssh-bruteforce" || got.Severity != High || got.Count != 5 {
		t.Errorf("alert = %+v", got)
	}
	if got.Title != "SSH-bruteforce mot pve från 203.0.113.7" {
		t.Errorf("title = %q", got.Title)
	}
	if got.Group != "host=pve src_ip=203.0.113.7" || len(got.Samples) != 5 {
		t.Errorf("group/samples = %q/%d", got.Group, len(got.Samples))
	}
	// Suppressed for 30 minutes even if the attack continues.
	var evs []event.Event
	for i := 0; i < 10; i++ {
		evs = append(evs, fail("203.0.113.7", time.Minute+time.Duration(i)*time.Second))
	}
	if a := run(t, e, evs...); len(a) != 0 {
		t.Errorf("not suppressed: %d alerts", len(a))
	}
	// After suppression, a new burst fires again.
	evs = nil
	for i := 0; i < 5; i++ {
		evs = append(evs, fail("203.0.113.7", 32*time.Minute+time.Duration(i)*time.Second))
	}
	if a := run(t, e, evs...); len(a) != 1 {
		t.Errorf("after suppression: %d alerts, want 1", len(a))
	}
}

func TestThresholdWindowExpires(t *testing.T) {
	e := loadTest(t)
	var evs []event.Event
	for i := 0; i < 10; i++ { // one attempt per minute never reaches 5 in 2 minutes
		evs = append(evs, mkev("pve", "sshd", "Failed password for root from 203.0.113.7 port 22", time.Duration(i)*time.Minute))
	}
	if a := run(t, e, evs...); len(a) != 0 {
		t.Errorf("slow attempts fired: %+v", a)
	}
}

func TestFirstSeen(t *testing.T) {
	e := loadTest(t)
	ok := func(user, ip string, at time.Duration) event.Event {
		return mkev("pve", "sshd", "Accepted publickey for "+user+" from "+ip+" port 50000 ssh2", at)
	}
	a := run(t, e, ok("root", "192.168.1.10", 0), ok("root", "192.168.1.10", time.Hour),
		ok("root", "192.168.1.11", 2*time.Hour), ok("claes", "192.168.1.10", 3*time.Hour))
	if len(a) != 3 {
		t.Fatalf("got %d alerts, want 3", len(a))
	}
	if a[0].Title != "Ny inloggning: root@pve från 192.168.1.10" || a[0].Fields["user"] != "root" {
		t.Errorf("alert = %+v", a[0])
	}
}

func TestSimpleWithExcludeAndSuppress(t *testing.T) {
	e := loadTest(t)
	msg := func(rhost string) string {
		return "authentication failure; rhost=" + rhost + " user=root@pam msg=Authentication failure"
	}
	a := run(t, e,
		mkev("pve", "pvedaemon", msg("::1"), 0),                           // excluded
		mkev("pve", "pvedaemon", msg("::ffff:192.168.1.50"), time.Second), // fires
		mkev("pve", "pvedaemon", msg("::ffff:192.168.1.51"), time.Minute), // suppressed
		mkev("pve", "pvedaemon", msg("::ffff:192.168.1.51"), 11*time.Minute),
	)
	if len(a) != 2 {
		t.Fatalf("got %d alerts, want 2: %+v", len(a), a)
	}
	if !strings.Contains(a[0].Title, "root@pam från ::ffff:192.168.1.50") {
		t.Errorf("title = %q", a[0].Title)
	}
}

func TestWhereList(t *testing.T) {
	e := loadTest(t)
	a := run(t, e, mkev("web", "useradd", "new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor", 0))
	if len(a) != 1 || a[0].Fields["user"] != "backdoor" {
		t.Fatalf("alerts = %+v", a)
	}
}

func TestDisabled(t *testing.T) {
	rs, _ := LoadDir("../../testdata/rules")
	for _, r := range rs {
		r.Disabled = true
	}
	e := NewEngine(rs, nil)
	if len(e.Rules()) != 0 {
		t.Error("disabled rules loaded")
	}
}

func TestGroupCap(t *testing.T) {
	e := loadTest(t)
	for i := 0; i < maxGroups*2; i++ {
		ip := "10." + itoa(i/65536%256) + "." + itoa(i/256%256) + "." + itoa(i%256)
		run(t, e, mkev("pve", "sshd", "Failed password for root from "+ip+" port 22", time.Duration(i)*time.Millisecond))
	}
	if n := len(e.state["ssh-bruteforce"].groups); n > maxGroups {
		t.Errorf("groups = %d, cap %d", n, maxGroups)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestExpand(t *testing.T) {
	got := Expand("a {{x}} b {{ y }} {{missing}} {{", map[string]string{"x": "1", "y": "2"})
	if got != "a 1 b 2 {{missing}} {{" {
		t.Errorf("got %q", got)
	}
}
