package web

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/rules"
	"github.com/clbi/proxmoxsoc/internal/store"
)

const testPassword = "correct horse battery"

type env struct {
	srv    *Server
	ts     *httptest.Server
	alerts *alert.Store
	events *store.Store
	audit  []event.Event
	mu     sync.Mutex
	dir    string
}

func setup(t *testing.T) *env {
	t.Helper()
	return setupWith(t, nil)
}

// setupWith lets a test adjust the configuration before the server starts.
func setupWith(t *testing.T, adjust func(*Config)) *env {
	t.Helper()
	dir := t.TempDir()
	hash, err := HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	pwFile := filepath.Join(dir, "web-password")
	os.WriteFile(pwFile, []byte(hash), 0o600)

	events, _ := store.Open(dir)
	t.Cleanup(func() { events.Close() })
	alerts, _ := alert.OpenStore(dir)
	t.Cleanup(func() { alerts.Close() })
	rs, err := rules.LoadDir("../../testdata/rules")
	if err != nil {
		t.Fatal(err)
	}

	e := &env{alerts: alerts, events: events, dir: dir}
	cfg := Config{
		Events: events, Alerts: alerts, Rules: func() []*rules.Rule { return rs },
		PasswordFile: pwFile, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AuditEvent: func(ev event.Event) { e.mu.Lock(); e.audit = append(e.audit, ev); e.mu.Unlock() },
	}
	if adjust != nil {
		adjust(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	e.ts = httptest.NewTLSServer(srv)
	t.Cleanup(e.ts.Close)

	now := time.Now()
	var evs []event.Event
	for i := 0; i < 6; i++ {
		evs = append(evs, event.Event{Host: "pve", App: "sshd", Received: now.Add(-time.Hour), Timestamp: now.Add(-time.Hour),
			Message: "Failed password for root from 203.0.113.7 port 22 ssh2"})
	}
	evs = append(evs, event.Event{Host: "caddy", App: "caddy", Received: now.Add(-3 * time.Hour), Timestamp: now.Add(-3 * time.Hour), Message: "<b>hello</b>"})
	events.Insert(context.Background(), evs)
	alerts.Add(context.Background(), rules.Alert{RuleID: "ssh-bruteforce", Title: "SSH <script>x</script>", Severity: rules.High,
		Time: now.Add(-time.Hour), Count: 5, Fields: map[string]string{"host": "pve", "src_ip": "203.0.113.7"}, Samples: []string{"Failed password"}})
	return e
}

// client returns an HTTP client with its own cookie jar that does not
// follow redirects.
func (e *env) client() *http.Client {
	c := *e.ts.Client() // a copy: ts.Client returns the same client every time
	c.Jar = &cookieJar{}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

type cookieJar struct {
	mu      sync.Mutex
	cookies []*http.Cookie
}

func (j *cookieJar) SetCookies(_ *url.URL, cs []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, c := range cs {
		kept := j.cookies[:0]
		for _, old := range j.cookies {
			if old.Name != c.Name {
				kept = append(kept, old)
			}
		}
		j.cookies = kept
		if c.MaxAge >= 0 {
			j.cookies = append(j.cookies, c)
		}
	}
}

func (j *cookieJar) Cookies(*url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]*http.Cookie(nil), j.cookies...)
}

func (e *env) post(t *testing.T, c *http.Client, path string, form url.Values) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.ts.URL)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (e *env) get(t *testing.T, c *http.Client, path string) (int, string) {
	t.Helper()
	resp, err := c.Get(e.ts.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *env) login(t *testing.T) *http.Client {
	t.Helper()
	c := e.client()
	resp := e.post(t, c, "/login", url.Values{"password": {testPassword}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	return c
}

func TestRequiresLogin(t *testing.T) {
	e := setup(t)
	c := e.client()
	for _, p := range []string{"/", "/alerts", "/alerts/1", "/rules", "/rules/ssh-bruteforce", "/search", "/map"} {
		resp, err := c.Get(e.ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Errorf("%s: %d %q", p, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	if code, _ := e.get(t, c, "/static/style.css"); code != 200 {
		t.Errorf("static: %d", code)
	}
}

func TestLoginFailureAndAudit(t *testing.T) {
	e := setup(t)
	c := e.client()
	resp := e.post(t, c, "/login", url.Values{"password": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", resp.StatusCode)
	}
	if len(c.Jar.Cookies(nil)) != 0 {
		t.Error("cookie set on failed login")
	}
	e.login(t)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.audit) != 2 || !strings.Contains(e.audit[0].Message, "login failed") ||
		!strings.Contains(e.audit[1].Message, "login succeeded") || e.audit[0].App != "socd-web" {
		t.Errorf("audit = %+v", e.audit)
	}
}

func TestLockout(t *testing.T) {
	a, err := newAuth(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < maxFailures; i++ {
		a.check("x", "203.0.113.7", now)
	}
	if ok, locked := a.check("x", "203.0.113.7", now.Add(time.Second)); ok || !locked.After(now) {
		t.Errorf("not locked: %v %v", ok, locked)
	}
	// Another address is not locked out by the first one's failures, so an
	// attacker cannot lock the operator out.
	if !a.lockedUntil("192.168.200.31", now.Add(time.Second)).IsZero() {
		t.Error("lockout spilled over to another address")
	}
	if !a.lockedUntil("203.0.113.7", now.Add(lockout+time.Second)).IsZero() {
		t.Error("lockout did not end")
	}
}

func TestPasswordGuessesFromManyAddresses(t *testing.T) {
	a, err := newAuth(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < maxPasswordFailures; i++ {
		a.check("x", fmt.Sprintf("198.51.100.%d", i), now)
	}
	if _, locked := a.check("x", "192.168.200.31", now); !locked.After(now) {
		t.Error("password guesses spread over many addresses were not limited")
	}
	// Passkeys are not affected by the password limit.
	if !a.lockedUntil("192.168.200.31", now).IsZero() {
		t.Error("password limit locked out passkeys")
	}
}

func TestLockoutMemoryBounded(t *testing.T) {
	a, _ := newAuth(os.DevNull)
	now := time.Now()
	for i := 0; i < maxTracked+100; i++ {
		a.failed(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), now)
	}
	if len(a.failures) > maxTracked {
		t.Errorf("tracking %d addresses", len(a.failures))
	}
}

func TestSessionTampering(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	jar := c.Jar.(*cookieJar)
	v := []byte(jar.cookies[0].Value)
	v[2] ^= 1
	jar.cookies[0].Value = string(v)
	resp, _ := c.Get(e.ts.URL + "/")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("tampered cookie accepted: %d", resp.StatusCode)
	}
	if a := (&auth{key: []byte("k")}); a.valid(&http.Request{Header: http.Header{"Cookie": {sessionCookie + "=AAAA"}}}, time.Now()) {
		t.Error("garbage cookie accepted")
	}
}

func TestPagesRenderAndEscape(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	checks := map[string][]string{
		"/":                              {"Overview", "<rect", "pve", "caddy", "silent", `<meta http-equiv="refresh" content="10">`, `data-refresh="10"`, "/static/refresh.js"},
		"/alerts":                        {"SSH &lt;script&gt;x&lt;/script&gt;", "Acknowledge"},
		"/alerts/1":                      {"203.0.113.7", "Failed password"},
		"/rules":                         {"ssh-bruteforce", "5 within 2m0s"},
		"/rules/ssh-bruteforce?test=24h": {"1 alert<", "7 events"},
		"/search?q=hello":                {"&lt;b&gt;hello&lt;/b&gt;"},
		"/search?q=%22unbalanced":        {"class=\"error\""},
	}
	for path, wants := range checks {
		code, body := e.get(t, c, path)
		if code != 200 {
			t.Errorf("%s: status %d", path, code)
			continue
		}
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s: missing %q", path, w)
			}
		}
		if strings.Contains(body, "<script>") {
			t.Errorf("%s: unescaped script", path)
		}
	}
	if _, body := e.get(t, c, "/alerts"); strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("/alerts should not reload itself")
	}
	if code, _ := e.get(t, c, "/alerts/999"); code != 404 {
		t.Errorf("missing alert: %d", code)
	}
	if code, _ := e.get(t, c, "/rules/nope"); code != 404 {
		t.Errorf("missing rule: %d", code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := setup(t)
	resp, err := e.client().Get(e.ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self';") ||
		strings.Contains(resp.Header.Get("Content-Security-Policy"), "unsafe") ||
		resp.Header.Get("X-Frame-Options") != "DENY" ||
		resp.Header.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("headers = %v", resp.Header)
	}
}

func TestCrossOriginPostRejected(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	for _, origin := range []string{"", "null", "https://evil.example"} {
		req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/alerts/1/status", strings.NewReader("status=closed"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, _ := c.Do(req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("origin %q: %d", origin, resp.StatusCode)
		}
	}
	a, _ := e.alerts.Get(context.Background(), 1)
	if a.Status != alert.StatusOpen {
		t.Error("status changed by cross-origin post")
	}
}

func TestAlertAckAll(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	ctx := context.Background()

	_, body := e.get(t, c, "/alerts")
	if !strings.Contains(body, "Acknowledge all") {
		t.Fatal("open list has no ack-all button")
	}
	open, _ := e.alerts.List(ctx, alert.Query{Status: alert.StatusOpen})
	if len(open) == 0 {
		t.Fatal("no open alerts in setup")
	}
	var newest int64
	for _, a := range open {
		newest = max(newest, a.ID)
	}
	// An alert that arrives after the page was shown stays open.
	late, err := e.alerts.Add(ctx, rules.Alert{RuleID: "late", Title: "late", Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	resp := e.post(t, c, "/alerts/ack-all", url.Values{"upto": {strconv.FormatInt(newest, 10)}})
	resp.Body.Close()
	left, _ := e.alerts.List(ctx, alert.Query{Status: alert.StatusOpen})
	if len(left) != 1 || left[0].ID != late {
		t.Errorf("open after ack-all = %+v", left)
	}
	for _, a := range open {
		if got, _ := e.alerts.Get(ctx, a.ID); got.Status != alert.StatusAcked {
			t.Errorf("alert %d status = %s", a.ID, got.Status)
		}
	}
	resp = e.post(t, c, "/alerts/ack-all", url.Values{"upto": {"x"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad upto: %d", resp.StatusCode)
	}
	if _, body := e.get(t, c, "/alerts?status=acked"); strings.Contains(body, "Acknowledge all") {
		t.Error("ack-all button on acked tab")
	}
}

func TestAlertStatusAndMute(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	ctx := context.Background()

	resp := e.post(t, c, "/alerts/1/status", url.Values{"status": {"acked"}})
	resp.Body.Close()
	if a, _ := e.alerts.Get(ctx, 1); a.Status != alert.StatusAcked {
		t.Errorf("status = %s", a.Status)
	}
	resp = e.post(t, c, "/alerts/1/status", url.Values{"status": {"bogus"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bogus status: %d", resp.StatusCode)
	}

	resp = e.post(t, c, "/rules/ssh-bruteforce/mute", url.Values{"hours": {"24"}})
	resp.Body.Close()
	m, _ := e.alerts.Muted(ctx, time.Now())
	if _, ok := m["ssh-bruteforce"]; !ok {
		t.Error("not muted")
	}
	if _, body := e.get(t, c, "/rules"); !strings.Contains(body, "muted") {
		t.Error("rules page does not show mute")
	}
	resp = e.post(t, c, "/rules/ssh-bruteforce/mute", url.Values{"hours": {"0"}})
	resp.Body.Close()
	m, _ = e.alerts.Muted(ctx, time.Now())
	if len(m) != 0 {
		t.Error("not unmuted")
	}
	resp = e.post(t, c, "/rules/ssh-bruteforce/mute", url.Values{"hours": {"99999"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("huge mute: %d", resp.StatusCode)
	}
}

func TestLogout(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	resp := e.post(t, c, "/logout", nil)
	resp.Body.Close()
	resp, _ = c.Get(e.ts.URL + "/")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("still logged in: %d", resp.StatusCode)
	}
}

func TestNoPasswordFile(t *testing.T) {
	if _, err := New(Config{PasswordFile: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Error("started without password file")
	}
}

func TestShortPassword(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Error("short password accepted")
	}
}

func TestGroupByHost(t *testing.T) {
	now := time.Now()
	var srcs []store.SourceStat
	// pve logs from many busy apps; the desktop is quiet but must still show.
	for i := 0; i < 14; i++ {
		srcs = append(srcs, store.SourceStat{Host: "pve", App: fmt.Sprintf("app%02d", i), Count: int64(100 - i), Last: now})
	}
	srcs = append(srcs, store.SourceStat{Host: "desktop", App: "eventlog", Count: 3, Last: now.Add(-2 * time.Hour)})
	hosts := groupByHost(srcs, now, time.Hour)
	if len(hosts) != 2 || hosts[0].Host != "pve" || hosts[1].Host != "desktop" {
		t.Fatalf("hosts = %+v", hosts)
	}
	if p := hosts[0]; len(p.Apps) != maxHostApps || p.MoreApps != 14-maxHostApps || p.Silent || p.Apps[0].App != "app00" {
		t.Errorf("pve = %+v", p)
	}
	if d := hosts[1]; !d.Silent || d.Count != 3 || len(d.Apps) != 1 {
		t.Errorf("desktop = %+v", d)
	}
}

func TestDashboardNamesHostlessSource(t *testing.T) {
	e := setup(t)
	now := time.Now()
	e.events.Insert(context.Background(), []event.Event{{Received: now, Timestamp: now, Message: "no syslog header"}})
	_, body := e.get(t, e.login(t), "/")
	if !strings.Contains(body, "unknown host") {
		t.Error("source without host is not labelled")
	}
}

func TestSessionNames(t *testing.T) {
	a, now := &auth{key: []byte("k")}, time.Now()
	with := func(value string) *http.Request {
		return &http.Request{Header: http.Header{"Cookie": {sessionCookie + "=" + value}}}
	}
	rec := httptest.NewRecorder()
	a.newSession(rec, now, "Åsa")
	value := rec.Result().Cookies()[0].Value
	if who, ok := a.session(with(value), now); !ok || who != "Åsa" {
		t.Errorf("session = %q, %v", who, ok)
	}
	if a.valid(with(value), now.Add(sessionTTL+time.Second)) {
		t.Error("expired session accepted")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(value)
	raw[9] ^= 1
	if a.valid(with(base64.RawURLEncoding.EncodeToString(raw)), now) {
		t.Error("changed name accepted")
	}

	// Something else signed with the same key, such as the cookie from the
	// start of an OpenID Connect sign-in, is not a session.
	other := []byte(`{"state":"x"}`)
	if a.valid(with(base64.RawURLEncoding.EncodeToString(append(other, a.sign(other)...))), now) {
		t.Error("another signed value accepted as a session")
	}
}
