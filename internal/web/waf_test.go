package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
}

func (f *fakeWAF) Status(context.Context) (waf.Status, error) {
	return waf.Status{Version: "1.0", Client: f.client, Apps: []waf.App{{Name: "shop", ApprovalMode: "approve"}, {Name: "blog"}}}, f.down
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
