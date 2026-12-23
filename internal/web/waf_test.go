package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/rules"
	"github.com/clbi/proxmoxsoc/internal/waf"
)

const wafToken = "waf_0123456789abcdef0123456789WXYZ"

type fakeWAF struct {
	rules    []waf.Rule
	configs  []waf.Config
	down     error
	client   *waf.Caller
	refuse   error
	approve  bool
	actor    string
	decided  []waf.Choice
	outcomes map[string]string // rule id -> error code
	blocks   []waf.Block
}

func (f *fakeWAF) Blocks(context.Context) ([]waf.Block, error) { return f.blocks, f.down }

func (f *fakeWAF) Block(_ context.Context, r waf.BlockRequest) (waf.Block, error) {
	if f.refuse != nil && !r.Force {
		return waf.Block{}, f.refuse
	}
	b := waf.Block{ID: "b_1", Network: r.Network, PathPrefix: r.PathPrefix, App: r.App, Reason: r.Reason, ExpiresAt: r.ExpiresAt, CreatedBy: "socd", Refused: 4}
	f.blocks = append(f.blocks, b)
	return b, nil
}

func (f *fakeWAF) Unblock(_ context.Context, id string) (waf.Block, error) {
	for i, b := range f.blocks {
		if b.ID == id {
			f.blocks = append(f.blocks[:i:i], f.blocks[i+1:]...)
			return b, nil
		}
	}
	return waf.Block{}, &waf.APIError{Status: 404, Code: waf.CodeNotFound}
}

func (f *fakeWAF) Status(context.Context) (waf.Status, error) {
	return waf.Status{Version: "1.0", Client: f.client, Apps: []waf.App{{Name: "shop", Domains: []string{"shop.example.com"}, ApprovalMode: "approve"}, {Name: "blog"}}}, f.down
}

func (f *fakeWAF) Map(context.Context, string) (waf.Map, error) {
	low, long := 1e6, 40
	return waf.Map{Endpoints: []waf.Endpoint{
		{Method: "GET", Path: "/orders/{id}", Requests: 50, Fields: []waf.Field{{In: "query", Name: "<b>q</b>", Type: "integer", Min: &low, MaxLength: &long}}},
		{Method: "GET", Path: "/orders", Requests: 100},
		{Method: "GET", Path: "/admin", Statuses: []int{200}},
	}}, nil
}

func (f *fakeWAF) Rules(_ context.Context, app string) ([]waf.Rule, error) {
	if app != "shop" {
		return nil, nil
	}
	return f.rules, nil
}

func (f *fakeWAF) Decide(_ context.Context, _ string, approve bool, actor string, cs []waf.Choice) ([]waf.Outcome, error) {
	if f.refuse != nil {
		return nil, f.refuse
	}
	f.approve, f.actor, f.decided = approve, actor, cs
	var out []waf.Outcome
	for _, c := range cs {
		o := waf.Outcome{ID: c.ID}
		if code := f.outcomes[c.ID]; code != "" {
			o.Err = &waf.APIError{Code: code}
		} else {
			o.Rule = &waf.Rule{ID: c.ID, Explanation: "Only GET is allowed."}
		}
		out = append(out, o)
	}
	return out, nil
}

func setupWAF(t *testing.T, f *fakeWAF, connected bool) *env {
	t.Helper()
	f.rules = []waf.Rule{
		{ID: "r_new", Version: 3, Kind: "method", State: "proposed", Endpoint: "/orders", Explanation: "Only GET on /<script>\u202e.", Trial: &waf.Trial{Requests: 90, WouldBlock: 7}},
		{ID: "r_loose", Version: 5, Kind: "limits", State: "active", Endpoint: "GET /orders/{id}", Explanation: "At most 10.", Pending: &waf.Pending{Loosens: true, Explanation: "At most 9000."}},
		{ID: "r_on", Version: 1, Kind: "novel", State: "active", Explanation: "A rule in force."},
		{ID: "r_no", Version: 2, Kind: "type", State: "rejected", Explanation: "A rule turned down."},
	}
	return setupWith(t, func(c *Config) {
		c.WAFFile = filepath.Join(filepath.Dir(c.PasswordFile), "waf.json")
		if connected {
			if err := waf.SaveConfig(c.WAFFile, waf.Config{URL: "https://waf.test:9180", Token: wafToken}); err != nil {
				t.Fatal(err)
			}
		}
		c.WAFClient = func(wc waf.Config) WAFAPI { f.configs = append(f.configs, wc); return f }
	})
}

func contains(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %q", w)
		}
	}
}

func lacks(t *testing.T, body string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		if strings.Contains(body, b) {
			t.Errorf("page has %q", b)
		}
	}
}

func TestWAFPages(t *testing.T) {
	f := &fakeWAF{}
	e := setupWAF(t, f, true)
	if resp, _ := e.client().Get(e.ts.URL + "/waf"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("without a session: %d", resp.StatusCode)
	}
	c := e.login(t)

	_, body := e.get(t, c, "/waf")
	contains(t, body, `value="approve:3:r_new"`, `name="rule" value="3:r_new"`, "would have blocked 7 of 90",
		`&lt;script&gt;\u{202E}`, "lets more through", "At most 9000.", "At most 10.", `value="reject:5:r_loose"`)
	// A change that lets more through cannot be ticked, only decided alone.
	lacks(t, body, `value="5:r_loose"`, "A rule in force.", "\u202e", "/<script>", wafToken)

	lacks(t, body, " disabled", "may only read") // access is unknown

	f.client = &waf.Caller{Name: "soc", Access: "read"}
	_, body = e.get(t, c, "/waf")
	contains(t, body, "token may only read", `value="approve:3:r_new" disabled`, `value="approve" disabled`)
	f.client.Access = "operate"
	_, body = e.get(t, c, "/waf")
	lacks(t, body, " disabled", "may only read")

	_, body = e.get(t, c, "/waf?app=shop&view=active")
	contains(t, body, "A rule in force.", "At most 10.", "change to decide")
	lacks(t, body, "A rule turned down.")
	_, body = e.get(t, c, "/waf?app=shop&view=past")
	contains(t, body, "A rule turned down.")

	_, body = e.get(t, c, "/waf?app=shop&view=map")
	contains(t, body, "/orders/{id}", "&lt;b&gt;q&lt;/b&gt;", "from 1000000", "longest value: 40", "Found by the scanner", "1 to decide", "1 in force")
	_, body = e.get(t, c, "/waf?app=shop&view=map&q=ADMIN")
	contains(t, body, "/admin", "1 of 3 endpoints")
	lacks(t, body, "/orders/{id}")

	if code, _ := e.get(t, c, "/waf?app=nope"); code != http.StatusNotFound {
		t.Errorf("unknown app: %d", code)
	}
	f.down = &waf.APIError{Status: 401, Code: waf.CodeUnauthorized}
	code, body := e.get(t, c, "/waf")
	contains(t, body, "did not accept the token")
	if code != http.StatusBadGateway {
		t.Errorf("WAF down: %d", code)
	}
}

func TestWAFLastRequest(t *testing.T) {
	e := setupWAF(t, &fakeWAF{}, true)
	c := e.login(t)
	_, body := e.get(t, c, "/waf")
	contains(t, body, "blog<small>no requests yet</small>", "has not received any request to this app")

	at := time.Now().Add(-5 * time.Minute)
	d := &alert.Detector{Events: e.events, Alerts: e.alerts, Log: e.srv.cfg.Log}
	if err := d.Insert(context.Background(), []event.Event{{App: "waf", Received: at, Timestamp: at,
		Message: `{"event":"request","app":"shop","status":200}`}}); err != nil {
		t.Fatal(err)
	}
	_, body = e.get(t, c, "/waf")
	contains(t, body, "shop<small>5 min ago</small>", "blog<small>no requests yet</small>",
		"Last request received <b>"+at.Local().Format("2006-01-02 15:04:05")+"</b> (5 min ago)")
}

func TestWAFDecide(t *testing.T) {
	f := &fakeWAF{outcomes: map[string]string{"r_b": waf.CodeRuleChanged, "r_c": waf.CodeInvalidState}}
	e := setupWAF(t, f, true)
	c := e.login(t)
	decide := func(form url.Values) (int, string) {
		t.Helper()
		f.decided = nil
		form.Set("app", "shop")
		resp := e.post(t, c, "/waf/decide", form)
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location")
	}

	// A rule's own button decides on that rule only, whatever is ticked.
	_, loc := decide(url.Values{"one": {"reject:3:r_new"}, "rule": {"1:r_a"}})
	if f.approve || len(f.decided) != 1 || f.decided[0] != (waf.Choice{ID: "r_new", Version: 3}) {
		t.Fatalf("decided %+v", f.decided)
	}
	_, body := e.get(t, c, loc)
	contains(t, body, "1 rule rejected.")
	if msg := e.audit[len(e.audit)-1].Message; !strings.HasPrefix(msg, `waf rule reject: app "shop" rule "r_new" version 3 result "ok"`) {
		t.Errorf("audit = %q", msg)
	}

	_, loc = decide(url.Values{"action": {"approve"}, "rule": {"1:r_a", "2:r_b", "4:r_c"}})
	if !f.approve || len(f.decided) != 3 {
		t.Fatalf("decided %+v", f.decided)
	}
	_, body = e.get(t, c, loc)
	contains(t, body, "1 rule approved.", "1 rule changed after you opened the page", "1 rule no longer waited")

	// The WAF is told who is signed in, when socd knows.
	if f.actor != "" {
		t.Errorf("actor after a password = %q", f.actor)
	}
	rec := httptest.NewRecorder()
	e.srv.auth.newSession(rec, time.Now(), "Kim")
	named := e.client()
	named.Jar.SetCookies(nil, rec.Result().Cookies())
	e.post(t, named, "/waf/decide", url.Values{"app": {"shop"}, "one": {"approve:3:r_new"}}).Body.Close()
	if f.actor != "Kim" {
		t.Errorf("actor = %q", f.actor)
	}

	// Pressing Enter in the form decides nothing.
	if code, _ := decide(url.Values{"action": {"none"}, "rule": {"1:r_a"}}); code != http.StatusSeeOther || f.decided != nil {
		t.Errorf("Enter: %d %+v", code, f.decided)
	}

	// The rule that changed is pointed out.
	_, body = e.get(t, c, "/waf?app=shop&changed=1&again=r_new")
	contains(t, body, "changed since you looked")

	for _, bad := range []url.Values{
		{"action": {"retire"}, "rule": {"1:r_a"}},
		{"one": {"approve:r_a"}},
		{"action": {"approve"}, "rule": {"0:r_a"}},
		{"action": {"approve"}, "rule": {"1:r_a", "2:r_a"}},
	} {
		if code, _ := decide(bad); code != http.StatusBadRequest || f.decided != nil {
			t.Errorf("%v: %d", bad, code)
		}
	}

	_, loc = decide(url.Values{"action": {"approve"}})
	_, body = e.get(t, c, loc)
	contains(t, body, "No rules were selected")
	f.refuse = &waf.APIError{Status: 403, Code: waf.CodeInsufficientAccess}
	_, loc = decide(url.Values{"one": {"approve:3:r_new"}})
	_, body = e.get(t, c, loc)
	contains(t, body, "may only read")
	lacks(t, body, "approved.")
	f.refuse = errors.New("connection reset")
	_, loc = decide(url.Values{"one": {"approve:3:r_new"}})
	_, body = e.get(t, c, loc)
	contains(t, body, "may or may not have been made")
}

func TestWAFSettings(t *testing.T) {
	f := &fakeWAF{}
	e := setupWAF(t, f, false)
	c := e.login(t)
	file := filepath.Join(e.dir, "waf.json")
	save := func(form url.Values) int {
		t.Helper()
		resp := e.post(t, c, "/settings/waf", form)
		resp.Body.Close()
		return resp.StatusCode
	}

	_, body := e.get(t, c, "/waf")
	contains(t, body, "No WAF is connected")
	resp := e.post(t, c, "/waf/decide", url.Values{"app": {"shop"}, "one": {"approve:3:r_new"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("decide without a WAF: %d", resp.StatusCode)
	}

	good := url.Values{"url": {"https://waf.test:9180/"}, "token": {wafToken}}
	if code := save(url.Values{"url": {"http://waf.test:9180"}, "token": {wafToken}}); code != http.StatusBadRequest || len(f.configs) != 0 {
		t.Errorf("plain HTTP: %d", code)
	}
	f.down = &waf.APIError{Status: 401, Code: waf.CodeUnauthorized}
	if code := save(good); code != http.StatusBadRequest {
		t.Errorf("rejected token: %d", code)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("rejected token saved")
	}
	f.down = nil
	if code := save(good); code != http.StatusSeeOther {
		t.Fatalf("save: %d", code)
	}
	_, body = e.get(t, c, "/settings/waf")
	contains(t, body, `st-on">connected`, "…WXYZ")
	lacks(t, body, wafToken)

	// The saved token stays with its address.
	if code := save(url.Values{"url": {"https://waf.test:9180"}}); code != http.StatusSeeOther {
		t.Errorf("keep token: %d", code)
	}
	n := len(f.configs)
	if code := save(url.Values{"url": {"https://other.test"}}); code != http.StatusBadRequest || len(f.configs) != n {
		t.Errorf("token sent to a new address: %d", code)
	}

	if code := save(url.Values{"action": {"remove"}}); code != http.StatusSeeOther {
		t.Errorf("remove: %d", code)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("file not removed")
	}
}

func TestWAFDamagedSettingsDoNotStopSocd(t *testing.T) {
	e := setupWith(t, func(c *Config) {
		c.WAFFile = filepath.Join(filepath.Dir(c.PasswordFile), "waf.json")
		os.WriteFile(c.WAFFile, []byte("{"), 0o600)
	})
	_, body := e.get(t, e.login(t), "/waf")
	contains(t, body, "No WAF is connected")
}

func TestWAFBlocks(t *testing.T) {
	f := &fakeWAF{}
	e := setupWAF(t, f, true)
	c := e.login(t)
	send := func(path string, form url.Values) (int, string) {
		t.Helper()
		resp := e.post(t, c, path, form)
		defer resp.Body.Close()
		if loc := resp.Header.Get("Location"); loc != "" {
			return resp.StatusCode, loc
		}
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// From an alert. The address is the alert's, whatever the form says.
	_, body := e.get(t, c, "/alerts/1")
	contains(t, body, `id="waf"`, "Block in the WAF")
	before := time.Now()
	_, loc := send("/waf/blocks", url.Values{"alert": {"1"}, "address": {"198.51.100.1"}, "hours": {"24"}})
	if len(f.blocks) != 1 || f.blocks[0].Target() != "203.0.113.7" || !strings.Contains(f.blocks[0].Reason, "socd alert #1") {
		t.Fatalf("blocks = %+v", f.blocks)
	}
	if left := f.blocks[0].ExpiresAt.Sub(before); left < 23*time.Hour || left > 25*time.Hour {
		t.Errorf("expires in %v", left)
	}
	if msg := e.audit[len(e.audit)-1].Message; !strings.HasPrefix(msg, "waf address blocked: 203.0.113.7/32 for 24 hours") {
		t.Errorf("audit = %q", msg)
	}
	_, body = e.get(t, c, strings.TrimSuffix(loc, "#waf"))
	contains(t, body, "Blocked in the WAF.", "4 requests refused", "/waf/blocks/b_1/remove")
	// The network around it is still there to block.
	contains(t, body, `value="network"`)
	lacks(t, body, `value="address"`)

	_, body = e.get(t, c, "/waf/blocks")
	contains(t, body, "203.0.113.7", "through socd")
	_, loc = send("/waf/blocks/b_1/remove", url.Values{"alert": {"1"}})
	if !strings.HasPrefix(loc, "/alerts/1?waf=removed") || len(f.blocks) != 0 {
		t.Errorf("remove: %s %+v", loc, f.blocks)
	}
	if _, loc = send("/waf/blocks/b_1/remove", nil); loc != "/waf/blocks?waf=gone" {
		t.Errorf("remove twice: %s", loc)
	}

	// The network around the alert's address, which covers the address too.
	if code, _ := send("/waf/blocks", url.Values{"alert": {"1"}, "scope": {"made-up"}, "hours": {"24"}}); code != http.StatusBadRequest {
		t.Errorf("unknown scope: %d", code)
	}
	send("/waf/blocks", url.Values{"alert": {"1"}, "scope": {"network"}, "hours": {"24"}})
	if len(f.blocks) != 1 || f.blocks[0].Target() != "203.0.113.0/24" {
		t.Fatalf("blocks = %+v", f.blocks)
	}
	_, body = e.get(t, c, "/alerts/1")
	contains(t, body, "Blocked through 203.0.113.0/24")
	lacks(t, body, "Block in the WAF")
	f.blocks = nil

	// By hand: a network until it is removed.
	send("/waf/blocks", url.Values{"address": {" 198.51.100.9/24 "}, "reason": {"scans"}, "hours": {"0"}})
	if len(f.blocks) != 1 || f.blocks[0].Target() != "198.51.100.0/24" || !f.blocks[0].ExpiresAt.IsZero() {
		t.Fatalf("blocks = %+v", f.blocks)
	}
	f.blocks = nil
	for address, want := range map[string]string{
		"nonsense": "Write an IP address", "127.0.0.1": "not the address of a visitor", "0.0.0.0/0": "not the address of a visitor",
	} {
		code, body := send("/waf/blocks", url.Values{"address": {address}, "hours": {"1"}})
		if code != http.StatusBadRequest || !strings.Contains(body, want) || f.blocks != nil {
			t.Errorf("%s: %d %+v", address, code, f.blocks)
		}
	}
	if code, _ := send("/waf/blocks", url.Values{"address": {"198.51.100.1"}, "hours": {"-1"}}); code != http.StatusBadRequest {
		t.Errorf("negative period: %d", code)
	}

	f.refuse = &waf.APIError{Status: 409, Code: waf.CodeTrustedProxy}
	_, loc = send("/waf/blocks", url.Values{"address": {"198.51.100.1"}, "hours": {"1"}})
	_, body = e.get(t, c, loc)
	contains(t, body, "proxy in front of the WAF")

	// An alert shows even if the WAF is down.
	f.down = errors.New("connection refused")
	code, body := e.get(t, c, "/alerts/1")
	contains(t, body, "cannot be reached", "Failed password")
	if code != http.StatusOK {
		t.Errorf("alert with the WAF down: %d", code)
	}
	if code, _ = e.get(t, c, "/waf/blocks"); code != http.StatusBadGateway {
		t.Errorf("list with the WAF down: %d", code)
	}
}

func TestWAFNotConnectedOnAlert(t *testing.T) {
	e := setupWAF(t, &fakeWAF{}, false)
	c := e.login(t)
	_, body := e.get(t, c, "/alerts/1")
	contains(t, body, `id="waf"`, "not connected", `href="/settings/waf"`, "disabled>Block in the WAF")
}

func TestWAFAddressTargets(t *testing.T) {
	for addr, want := range map[string]string{
		"203.0.113.7":     "[203.0.113.7 203.0.113.0/24]",
		"2001:db8:1:2::3": "[2001:db8:1:2::3 2001:db8:1:2::/64]",
		"192.168.1.9":     "[192.168.1.9]", // not the whole own network
		"104.16.1.1":      "[104.16.1.1]",  // nor one of Cloudflare's
		"127.0.0.1":       "[]",
		"":                "[]",
	} {
		got := []string{}
		for _, tg := range wafAddressTargets(map[string]string{"src_ip": addr}, "10.0.0.5") {
			got = append(got, tg.Target())
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
	for _, tg := range wafAddressTargets(map[string]string{"src_ip": "203.0.113.7"}, "203.0.113.8") {
		if (tg.Unsafe != "") != (tg.Scope == "network") {
			t.Errorf("%s: unsafe = %q", tg.Scope, tg.Unsafe)
		}
	}
}

func TestWAFBlockPath(t *testing.T) {
	f := &fakeWAF{}
	e := setupWAF(t, f, true)
	c := e.login(t)
	add := func(fields map[string]string) string {
		t.Helper()
		id, err := e.alerts.Add(context.Background(), rules.Alert{RuleID: "caddy-sensitive-path", Title: "Probe", Severity: rules.Medium, Time: time.Now(), Count: 1, Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(id, 10)
	}
	id := add(map[string]string{"client_ip": "203.0.113.7", "vhost": "Shop.example.com:443", "uri": "/Admin/x?y=1"})
	send := func(id string, extra ...string) (int, string, string) {
		t.Helper()
		form := url.Values{"alert": {id}, "scope": {"path"}, "hours": {"168"}}
		for _, k := range extra {
			form.Set(k, "1")
		}
		resp := e.post(t, c, "/waf/blocks", form)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSuffix(resp.Header.Get("Location"), "#waf"), string(b)
	}

	_, body := e.get(t, c, "/alerts/"+id)
	contains(t, body, "Block /admin in shop", `value="path"`)

	// Visitors use the path: ask first, and keep the period.
	f.refuse = &waf.APIError{Status: 409, Code: waf.CodePathInUse, Message: "visitors of the app shop use GET /admin/<b>\u202e"}
	code, _, body := send(id)
	if code != http.StatusConflict || f.blocks != nil {
		t.Fatalf("path in use: %d %+v", code, f.blocks)
	}
	contains(t, body, "Block anyway", `name="force" value="1"`, `name="hours" value="168"`, `GET /admin/&lt;b&gt;\u{202E}`)
	_, loc, _ := send(id, "force")
	if len(f.blocks) != 1 || f.blocks[0].PathPrefix != "/admin" || f.blocks[0].App != "shop" || f.blocks[0].Network.IsValid() {
		t.Fatalf("blocks = %+v", f.blocks)
	}
	if msg := e.audit[len(e.audit)-1].Message; !strings.HasPrefix(msg, "waf path blocked: /admin in shop for 168 hours") {
		t.Errorf("audit = %q", msg)
	}
	_, body = e.get(t, c, loc)
	contains(t, body, "Blocked in the WAF.", "Blocked in shop until", "Block 203.0.113.7")
	_, body = e.get(t, c, "/waf/blocks")
	contains(t, body, "<code>/admin</code>", "in shop")
	lacks(t, body, "invalid Prefix")

	// A WAF from before it could block paths.
	f.blocks, f.refuse = nil, &waf.APIError{Status: 400, Code: waf.CodeInvalidBody}
	_, loc, _ = send(id)
	_, body = e.get(t, c, loc)
	contains(t, body, "too old to block paths", `value="address"`)

	// A host that is not behind the WAF, and a path that is too short.
	f.refuse = nil
	for _, fields := range []map[string]string{
		{"client_ip": "203.0.113.7", "vhost": "other.example.com", "uri": "/.env"},
		{"client_ip": "203.0.113.7", "vhost": "shop.example.com", "uri": "/ab"},
	} {
		id := add(fields)
		_, body = e.get(t, c, "/alerts/"+id)
		contains(t, body, `value="address"`)
		lacks(t, body, `value="path"`)
		if code, _, _ := send(id); code != http.StatusBadRequest || f.blocks != nil {
			t.Errorf("%v: %d %+v", fields, code, f.blocks)
		}
	}
}

func TestAppFor(t *testing.T) {
	apps := []waf.App{{Name: "any", Domains: []string{"*.example.com"}}, {Name: "shop", Domains: []string{"shop.example.com"}}}
	for host, want := range map[string]string{"shop.example.com": "shop", "a.example.com": "any", "a.b.example.com": "", "example.com": ""} {
		if got := appFor(apps, host); got != want {
			t.Errorf("%s: %q", host, got)
		}
	}
}

func TestCovering(t *testing.T) {
	blocks := []waf.Block{
		{ID: "net", Network: netip.MustParsePrefix("203.0.113.0/24")}, {ID: "ip", Network: netip.MustParsePrefix("203.0.113.7/32")},
		{ID: "all", PathPrefix: "/.env"}, {ID: "shop", PathPrefix: "/.env.local", App: "shop"},
	}
	for want, r := range map[string]waf.BlockRequest{
		"ip":   {Network: netip.MustParsePrefix("203.0.113.7/32")},
		"net":  {Network: netip.MustParsePrefix("203.0.113.0/24")},
		"shop": {PathPrefix: "/.env.local", App: "shop"},
		"all":  {PathPrefix: "/.env.local", App: "blog"},
		"":     {PathPrefix: "/.en", App: "shop"},
	} {
		got := ""
		if b := waf.Covering(blocks, r); b != nil {
			got = b.ID
		}
		if got != want {
			t.Errorf("%+v: %q, want %q", r, got, want)
		}
	}
}

func TestUnsafeBlock(t *testing.T) {
	for network, want := range map[string]bool{
		"10.0.0.5/32": true, "10.0.0.0/24": true, "10.0.1.0/24": false, "::1/128": true, "2001:db8::/64": false,
	} {
		if got := unsafeBlock(netip.MustParsePrefix(network), "10.0.0.5") != ""; got != want {
			t.Errorf("%s: %v", network, got)
		}
	}
}

func TestAutoBlockOnAlert(t *testing.T) {
	e := setupWith(t, func(c *Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	c := e.login(t)
	ctx := context.Background()
	_, body := e.get(t, c, "/alerts/1")
	lacks(t, body, `id="autoblock"`)

	at := time.Now()
	for _, tc := range []struct {
		block alert.AutoBlock
		want  string
	}{
		{alert.AutoBlock{Status: alert.BlockPlaced, Until: at.Add(time.Hour)}, "until " + at.Add(time.Hour).Format("2006-01-02 15:04:05")},
		{alert.AutoBlock{Status: alert.BlockCovered}, "already blocked in the WAF until it is removed"},
		{alert.AutoBlock{Status: alert.BlockSkipped, Detail: "It is private."}, "was not blocked. It is private."},
		{alert.AutoBlock{Status: alert.BlockFailed, Detail: "No WAF <b>."}, "could not be blocked. No WAF &lt;b&gt;."},
		{alert.AutoBlock{Status: alert.BlockPending}, "is being blocked"},
	} {
		tc.block.AlertID, tc.block.Target, tc.block.At = 1, "203.0.113.7", at
		if err := e.alerts.SaveAutoBlock(ctx, tc.block); err != nil {
			t.Fatal(err)
		}
		_, body := e.get(t, c, "/alerts/1")
		contains(t, body, `id="autoblock"`, "203.0.113.7", tc.want)
	}

	// Whoever is signed in is remembered; others and private addresses are not.
	from := func(c *http.Client, ip string) {
		req, _ := http.NewRequest("GET", e.ts.URL+"/alerts", nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	from(c, "198.51.100.20")
	from(c, "192.168.1.20")
	from(e.client(), "198.51.100.21")
	for ip, want := range map[string]bool{"198.51.100.20": true, "198.51.100.21": false, "192.168.1.20": false} {
		got, err := e.alerts.IsOperator(ctx, netip.MustParsePrefix(ip+"/32"), at.Add(-time.Minute))
		if err != nil || got != want {
			t.Errorf("%s: operator = %v, %v", ip, got, err)
		}
	}
}
