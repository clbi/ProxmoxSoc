package web

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/proxmoxsoc/internal/cloudflare"
)

type fakePusher struct {
	pushed  []cloudflare.Suggestion
	notes   []string
	removed []cloudflare.Ref
	fail    error
	configs []cloudflare.Config // configs the client was made with
	verify  error
}

func (f *fakePusher) Verify(context.Context) error { return f.verify }

const (
	testAccount = "0123456789abcdef0123456789abcdef"
	testToken   = "tok_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

// withCloudflare points the server at a config file holding a token and
// makes every client the fake.
func withCloudflare(fp *fakePusher, configured bool) func(*Config) {
	return func(c *Config) {
		c.CloudflareFile = filepath.Join(filepath.Dir(c.PasswordFile), "cloudflare")
		if configured {
			cloudflare.SaveConfig(c.CloudflareFile, cloudflare.Config{Token: testToken, AccountID: testAccount})
		}
		c.CloudflareClient = func(cc cloudflare.Config) CloudflareAPI {
			fp.configs = append(fp.configs, cc)
			return fp
		}
	}
}

func (f *fakePusher) Push(_ context.Context, s cloudflare.Suggestion, note string) (cloudflare.Ref, error) {
	if f.fail != nil {
		return cloudflare.Ref{}, f.fail
	}
	f.pushed = append(f.pushed, s)
	f.notes = append(f.notes, note)
	return cloudflare.Ref{Kind: s.Kind, ScopeID: "acc", RuleID: "rule-" + s.Key}, nil
}

func (f *fakePusher) Remove(_ context.Context, r cloudflare.Ref) error {
	f.removed = append(f.removed, r)
	return nil
}

func TestCloudflareOff(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	_, body := e.get(t, c, "/alerts/1")
	if !strings.Contains(body, "Block 203.0.113.7") || !strings.Contains(body, "not configured") || !strings.Contains(body, " disabled>") {
		t.Errorf("alert page without Cloudflare:\n%s", body)
	}
	resp := e.post(t, c, "/alerts/1/cloudflare", url.Values{"key": {"ip-block"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("push without config: %d", resp.StatusCode)
	}
}

func TestCloudflarePushAndRemove(t *testing.T) {
	fp := &fakePusher{}
	e := setupWith(t, withCloudflare(fp, true))
	c := e.login(t)
	ctx := context.Background()

	resp := e.post(t, c, "/alerts/1/cloudflare", url.Values{"key": {"ip-block"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "cf=") {
		t.Fatalf("push: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if len(fp.pushed) != 1 || fp.pushed[0].Value != "203.0.113.7" || fp.pushed[0].Mode != "block" {
		t.Fatalf("pushed = %+v", fp.pushed)
	}
	if !strings.HasPrefix(fp.notes[0], "socd alert #1 (ip-block, ") {
		t.Errorf("note = %q", fp.notes[0])
	}
	rs, _ := e.alerts.CloudflareRules(ctx, 1)
	if len(rs) != 1 || rs[0].RuleID != "rule-ip-block" || !rs[0].Removed.IsZero() {
		t.Fatalf("stored = %+v", rs)
	}
	if !strings.Contains(e.audit[len(e.audit)-1].Message, "cloudflare rule pushed") {
		t.Errorf("audit = %+v", e.audit[len(e.audit)-1])
	}

	// Pushing again does not create a second rule.
	resp = e.post(t, c, "/alerts/1/cloudflare", url.Values{"key": {"ip-block"}})
	resp.Body.Close()
	if len(fp.pushed) != 1 {
		t.Errorf("pushed twice")
	}
	if _, body := e.get(t, c, "/alerts/1"); !strings.Contains(body, "/alerts/1/cloudflare/1/remove") {
		t.Error("page does not offer removal")
	}

	resp = e.post(t, c, "/alerts/1/cloudflare/1/remove", nil)
	resp.Body.Close()
	if len(fp.removed) != 1 || fp.removed[0].RuleID != "rule-ip-block" {
		t.Fatalf("removed = %+v", fp.removed)
	}
	rs, _ = e.alerts.CloudflareRules(ctx, 1)
	if rs[0].Removed.IsZero() {
		t.Error("not marked removed")
	}

	resp = e.post(t, c, "/alerts/1/cloudflare", url.Values{"key": {"made-up"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown key: %d", resp.StatusCode)
	}
	resp = e.post(t, c, "/alerts/2/cloudflare/1/remove", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("other alert's rule: %d", resp.StatusCode)
	}

	fp.fail = errors.New("cloudflare: HTTP 403: Authentication error")
	resp = e.post(t, c, "/alerts/1/cloudflare", url.Values{"key": {"ip-challenge"}})
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "cferr=") {
		t.Fatalf("failure redirect = %s", loc)
	}
	if _, body := e.get(t, c, loc); !strings.Contains(body, "Authentication error") {
		t.Error("error not shown")
	}
}

func TestCloudflareRefusesOperatorAddress(t *testing.T) {
	fp := &fakePusher{}
	cf := withCloudflare(fp, true)
	e := setupWith(t, func(c *Config) {
		cf(c)
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")}
	})
	c := e.login(t)
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/alerts/1/cloudflare", strings.NewReader("key=ip-block"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.ts.URL)
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict || len(fp.pushed) != 0 {
		t.Errorf("own address: %d, pushed %d", resp.StatusCode, len(fp.pushed))
	}
}

func TestCloudflareSettings(t *testing.T) {
	fp := &fakePusher{}
	e := setupWith(t, withCloudflare(fp, false))
	c := e.login(t)
	file := filepath.Join(e.dir, "cloudflare")

	if _, body := e.get(t, c, "/settings/cloudflare"); !strings.Contains(body, "not connected") {
		t.Fatalf("settings page:\n%s", body)
	}

	// Bad input is refused before Cloudflare is asked.
	resp := e.post(t, c, "/settings/cloudflare", url.Values{"account_id": {"nope"}, "token": {testToken}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || len(fp.configs) != 0 {
		t.Errorf("bad account: %d, clients %d", resp.StatusCode, len(fp.configs))
	}
	resp = e.post(t, c, "/settings/cloudflare", url.Values{"account_id": {testAccount}, "token": {"short\nx=1"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad token: %d", resp.StatusCode)
	}

	// A token Cloudflare rejects is not saved.
	fp.verify = errors.New("cloudflare: HTTP 403: Authentication error")
	resp = e.post(t, c, "/settings/cloudflare", url.Values{"account_id": {testAccount}, "token": {testToken}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("rejected token: %d", resp.StatusCode)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("rejected token saved")
	}

	fp.verify = nil
	resp = e.post(t, c, "/settings/cloudflare", url.Values{"account_id": {strings.ToUpper(testAccount)}, "token": {testToken}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", resp.StatusCode)
	}
	got, err := cloudflare.LoadConfig(file)
	if err != nil || got.Token != testToken || got.AccountID != testAccount {
		t.Fatalf("saved %+v %v", got, err)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode())
	}
	_, body := e.get(t, c, "/settings/cloudflare")
	if !strings.Contains(body, `st-on">connected`) || strings.Contains(body, testToken) || !strings.Contains(body, "…WXYZ") {
		t.Errorf("settings page after save:\n%s", body)
	}
	// The alert page can push without a restart.
	resp = e.post(t, c, "/alerts/1/cloudflare", url.Values{"key": {"ip-block"}})
	resp.Body.Close()
	if len(fp.pushed) != 1 {
		t.Fatalf("push after save: %d", resp.StatusCode)
	}

	// An empty token keeps the saved one.
	resp = e.post(t, c, "/settings/cloudflare", url.Values{"account_id": {testAccount}, "token": {""}})
	resp.Body.Close()
	if got, _ := cloudflare.LoadConfig(file); resp.StatusCode != http.StatusSeeOther || got.Token != testToken {
		t.Errorf("keep token: %d %+v", resp.StatusCode, got)
	}

	resp = e.post(t, c, "/settings/cloudflare", url.Values{"action": {"remove"}})
	resp.Body.Close()
	if _, err := os.Stat(file); err == nil {
		t.Error("file not removed")
	}
	resp = e.post(t, c, "/alerts/1/cloudflare", url.Values{"key": {"ip-challenge"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("push after remove: %d", resp.StatusCode)
	}
	var saved int
	for _, ev := range e.audit {
		if strings.HasPrefix(ev.Message, "cloudflare settings saved") {
			saved++
		}
	}
	if saved != 2 {
		t.Errorf("audit saved events = %d", saved)
	}
}
