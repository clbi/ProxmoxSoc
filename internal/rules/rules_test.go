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

func TestBlockErrors(t *testing.T) {
	const base = "id: a\ntitle: x\nwhere: {app: waf}\nregex: {message: '(?P<client_ip>.+)'}\n"
	const threshold = "threshold: {count: 5, window: 5m, group_by: [client_ip]}\n"
	for name, tc := range map[string]struct{ rule, want string }{
		"ok":                  {threshold + "suppress: 1h\nblock: {field: client_ip, for: 1h}", ""},
		"default suppress ok": {threshold + "block: {field: client_ip, for: 5m}", ""},
		"no threshold":        {"block: {field: client_ip, for: 1h}", "needs a threshold"},
		"other field":         {threshold + "block: {field: src_ip, for: 1h}", "group_by"},
		"no field":            {threshold + "block: {for: 1h}", "group_by"},
		"no time":             {threshold + "block: {field: client_ip}", "block.for"},
		"too long":            {threshold + "block: {field: client_ip, for: 1000h}", "block.for"},
		"suppressed longer":   {threshold + "suppress: 6h\nblock: {field: client_ip, for: 1h}", "suppress"},
		"window longer":       {threshold + "block: {field: client_ip, for: 2m}", "suppress"},
		"misspelled":          {threshold + "block: {field: client_ip, for: 1h, forr: 1h}", "forr"},
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "r.yml"), []byte(base+tc.rule+"\n"), 0o600)
		_, err := LoadDir(dir)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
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

func TestThresholdDistinct(t *testing.T) {
	r := &Rule{ID: "scan", Title: "x", Regex: map[string]string{"message": `^(?P<ip>\S+) (?P<path>\S*)$`},
		Threshold: &Threshold{Count: 3, Window: Duration(time.Minute), GroupBy: []string{"ip"}, Distinct: "path"},
		Suppress:  Duration(10 * time.Minute)}
	if err := r.compile(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for name, tc := range map[string]struct {
		events []string // second, address and path
		want   int
	}{
		"different":          {[]string{"0 a /1", "1 a /2", "2 a /3"}, 1},
		"same over and over": {[]string{"0 a /1", "1 a /1", "2 a /1", "3 a /2", "4 a /2", "5 a /1"}, 0},
		"no value":           {[]string{"0 a ", "1 a /1", "2 a /2"}, 0},
		"per address":        {[]string{"0 a /1", "1 b /2", "2 a /3", "3 b /1"}, 0},
		"too slow":           {[]string{"0 a /1", "50 a /2", "70 a /3"}, 0},
		"repeated in time":   {[]string{"0 a /1", "50 a /1", "60 a /2", "70 a /3"}, 1},
		"suppressed":         {[]string{"0 a /1", "1 a /2", "2 a /3", "3 a /4", "4 a /5", "5 a /6", "6 a /7"}, 1},
		"again afterwards":   {[]string{"0 a /1", "1 a /2", "2 a /3", "590 a /4", "591 a /5", "592 a /6", "593 a /7", "603 a /8"}, 2},
	} {
		eng, got := NewEngine([]*Rule{r}, nil), 0
		for _, e := range tc.events {
			sec, msg, _ := strings.Cut(e, " ")
			n, _ := strconv.Atoi(sec)
			alerts, _ := eng.Evaluate(event.Event{Received: start.Add(time.Duration(n) * time.Second), Message: msg})
			for _, a := range alerts {
				got++
				if a.Count != 3 {
					t.Errorf("%s: count %d", name, a.Count)
				}
			}
		}
		if got != tc.want {
			t.Errorf("%s: %d alerts, want %d", name, got, tc.want)
		}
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
