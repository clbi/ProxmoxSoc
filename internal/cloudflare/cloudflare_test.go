package cloudflare

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func keys(ss []Suggestion) string {
	var k []string
	for _, s := range ss {
		k = append(k, s.Key)
	}
	return strings.Join(k, ",")
}

func TestSuggestAddress(t *testing.T) {
	ss := Suggest(map[string]string{"src_ip": "::ffff:203.0.113.7"}, "198.51.100.1")
	if got := keys(ss); got != "ip-block,ip-challenge,range-block" {
		t.Fatalf("keys = %s", got)
	}
	if ss[0].Target != "ip" || ss[0].Value != "203.0.113.7" || ss[0].Mode != "block" || ss[0].Unsafe != "" {
		t.Errorf("ip-block = %+v", ss[0])
	}
	if ss[2].Target != "ip_range" || ss[2].Value != "203.0.113.0/24" {
		t.Errorf("range-block = %+v", ss[2])
	}
	v6 := Suggest(map[string]string{"client_ip": "2001:db8:1:2::5"}, "")
	if v6[0].Target != "ip6" || v6[2].Value != "2001:db8:1:2::/64" {
		t.Errorf("v6 = %+v", v6)
	}
}

func TestSuggestSigmaWebserver(t *testing.T) {
	ss := Suggest(map[string]string{"c-ip": "203.0.113.7", "cs-host": "app.example.com", "c-uri": "/hudson"}, "")
	if got := keys(ss); got != "ip-block,ip-challenge,range-block,path-block" {
		t.Fatalf("keys = %s", got)
	}
	if ss[3].Host != "app.example.com" || !strings.Contains(ss[3].Expression, `"/hudson"`) {
		t.Errorf("path = %+v", ss[3])
	}
	// A request to the bare address has no zone to put a rule in.
	ss = Suggest(map[string]string{"c-ip": "203.0.113.7", "cs-host": "198.51.100.9", "c-uri": "/hudson"}, "")
	if got := keys(ss); got != "ip-block,ip-challenge,range-block" {
		t.Errorf("address host: %s", got)
	}
}

func TestSuggestSkipsUnblockable(t *testing.T) {
	for _, ip := range []string{"192.168.1.10", "10.0.0.1", "127.0.0.1", "100.64.3.3", "fe80::1", "fd00::1", "104.16.1.1", "2606:4700::1", "not-an-ip"} {
		if ss := Suggest(map[string]string{"src_ip": ip}, ""); len(ss) != 0 {
			t.Errorf("%s: got %s", ip, keys(ss))
		}
	}
}

func TestSuggestMarksOperator(t *testing.T) {
	ss := Suggest(map[string]string{"src_ip": "203.0.113.7"}, "203.0.113.7")
	for _, s := range ss {
		if s.Unsafe == "" {
			t.Errorf("%s not marked unsafe", s.Key)
		}
	}
	ss = Suggest(map[string]string{"src_ip": "203.0.113.7"}, "203.0.113.99")
	if ss[0].Unsafe != "" || ss[2].Unsafe == "" {
		t.Errorf("neighbour: ip %q range %q", ss[0].Unsafe, ss[2].Unsafe)
	}
}

func TestSuggestPath(t *testing.T) {
	ss := Suggest(map[string]string{"client_ip": "203.0.113.7", "vhost": "www.example.com", "uri": "/.ENV.bak?x=1"}, "")
	p := ss[len(ss)-1]
	if p.Key != "path-block" || p.Host != "www.example.com" ||
		p.Expression != `starts_with(lower(http.request.uri.path), "/.env.bak")` {
		t.Fatalf("path = %+v", p)
	}
	for _, f := range []map[string]string{
		{"vhost": "www.example.com", "uri": "/"},
		{"vhost": "www.example.com", "uri": `/"or"1`},
		{"vhost": "localhost", "uri": "/.env"},
		{"vhost": "", "uri": "/.env"},
	} {
		if ss := Suggest(f, ""); len(ss) != 0 {
			t.Errorf("%v: got %s", f, keys(ss))
		}
	}
	if q := quote(`a"b\c`); q != `"a\"b\\c"` {
		t.Errorf("quote = %s", q)
	}
}

func TestLoadConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cf")
	os.WriteFile(p, []byte("# x\ntoken = abc\naccount_id=acc\n"), 0o600)
	c, err := LoadConfig(p)
	if err != nil || c.Token != "abc" || c.AccountID != "acc" {
		t.Fatalf("%+v %v", c, err)
	}
	os.WriteFile(p, []byte("token=abc\n"), 0o600)
	if _, err := LoadConfig(p); err == nil {
		t.Error("missing account_id accepted")
	}
	os.WriteFile(p, []byte("tokn=abc\n"), 0o600)
	if _, err := LoadConfig(p); err == nil {
		t.Error("unknown key accepted")
	}
}

// fakeAPI is a tiny Cloudflare API.
type fakeAPI struct {
	mu       sync.Mutex
	calls    []string
	bodies   []map[string]any
	ruleset  []map[string]any // nil: no entry point
	zoneName string
	noZones  bool
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	var body map[string]any
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		json.Unmarshal(b, &body)
	}
	f.bodies = append(f.bodies, body)
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(403)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000, "message": "Authentication error"}}})
		return
	}
	ok := func(res any) { json.NewEncoder(w).Encode(map[string]any{"success": true, "result": res}) }
	entry := "/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint"
	switch {
	case r.Method == "POST" && r.URL.Path == "/accounts/acc/firewall/access_rules/rules":
		ok(map[string]any{"id": "ar1"})
	case r.Method == "DELETE" && r.URL.Path == "/accounts/acc/firewall/access_rules/rules/ar1":
		ok(map[string]any{"id": "ar1"})
	case r.Method == "GET" && r.URL.Path == "/accounts/acc/firewall/access_rules/rules":
		ok([]any{})
	case r.Method == "GET" && r.URL.Path == "/zones" && !r.URL.Query().Has("name"):
		if f.noZones {
			ok([]any{})
		} else {
			ok([]any{map[string]any{"id": "z1"}})
		}
	case r.Method == "GET" && r.URL.Path == "/zones":
		if r.URL.Query().Get("name") == f.zoneName {
			ok([]any{map[string]any{"id": "z1"}})
		} else {
			ok([]any{})
		}
	case r.Method == "GET" && r.URL.Path == entry:
		if f.ruleset == nil {
			w.WriteHeader(404)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 10003, "message": "not found"}}})
			return
		}
		ok(map[string]any{"id": "rs1", "rules": f.ruleset})
	case r.Method == "PUT" && r.URL.Path == entry:
		f.ruleset = []map[string]any{{"id": "r1", "description": body["rules"].([]any)[0].(map[string]any)["description"]}}
		ok(map[string]any{"id": "rs1", "rules": f.ruleset})
	case r.Method == "POST" && r.URL.Path == "/zones/z1/rulesets/rs1/rules":
		f.ruleset = append(f.ruleset, map[string]any{"id": "r2", "description": body["description"]})
		ok(map[string]any{"id": "rs1", "rules": f.ruleset})
	case r.Method == "DELETE" && r.URL.Path == "/zones/z1/rulesets/rs1/rules/r2":
		ok(map[string]any{"id": "rs1"})
	default:
		w.WriteHeader(404)
		json.NewEncoder(w).Encode(map[string]any{"success": false})
	}
}

func newFake(t *testing.T, token string) (*fakeAPI, *Client) {
	f := &fakeAPI{zoneName: "example.com"}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	return f, New(Config{Token: token, AccountID: "acc", BaseURL: ts.URL})
}

func TestPushAccessRule(t *testing.T) {
	f, c := newFake(t, "tok")
	s := Suggest(map[string]string{"src_ip": "203.0.113.7"}, "")[0]
	ref, err := c.Push(context.Background(), s, "socd larm #1")
	if err != nil || ref != (Ref{Kind: KindAccessRule, ScopeID: "acc", RuleID: "ar1"}) {
		t.Fatalf("%+v %v", ref, err)
	}
	b := f.bodies[0]
	if b["mode"] != "block" || b["notes"] != "socd larm #1" ||
		b["configuration"].(map[string]any)["value"] != "203.0.113.7" {
		t.Errorf("body = %v", b)
	}
	if err := c.Remove(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	// Already gone in Cloudflare: fine.
	if err := c.Remove(context.Background(), Ref{Kind: KindAccessRule, ScopeID: "acc", RuleID: "nope"}); err != nil {
		t.Errorf("remove missing: %v", err)
	}
}

func TestPushCustomRule(t *testing.T) {
	f, c := newFake(t, "tok")
	s := Suggest(map[string]string{"vhost": "a.b.example.com", "uri": "/wp-login.php"}, "")[0]
	ref, err := c.Push(context.Background(), s, "first")
	if err != nil || ref != (Ref{Kind: KindCustomRule, ScopeID: "z1", RulesetID: "rs1", RuleID: "r1"}) {
		t.Fatalf("first: %+v %v", ref, err)
	}
	ref, err = c.Push(context.Background(), s, "second")
	if err != nil || ref.RuleID != "r2" {
		t.Fatalf("second: %+v %v", ref, err)
	}
	if err := c.Remove(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GET /zones?account.id=acc&name=a.b.example.com",
		"GET /zones?account.id=acc&name=b.example.com",
		"GET /zones?account.id=acc&name=example.com",
		"GET /zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint",
		"PUT /zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint",
		"GET /zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint",
		"POST /zones/z1/rulesets/rs1/rules",
		"DELETE /zones/z1/rulesets/rs1/rules/r2",
	}
	if got := strings.Join(f.calls, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	if b := f.bodies[6]; b["action"] != "block" || b["expression"] != `starts_with(lower(http.request.uri.path), "/wp-login.php")` {
		t.Errorf("rule body = %v", b)
	}
}

func TestAPIError(t *testing.T) {
	_, c := newFake(t, "wrong")
	_, err := c.Push(context.Background(), Suggest(map[string]string{"src_ip": "203.0.113.7"}, "")[0], "x")
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "Authentication error") {
		t.Fatalf("err = %v", err)
	}
}

func TestSaveConfigAndVerify(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cf")
	good := Config{Token: "tok_ABCDEFGHIJKLMNOPQRSTUVWXYZ", AccountID: "0123456789abcdef0123456789abcdef"}
	if err := SaveConfig(p, good); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(p); err != nil || c.Token != good.Token || c.AccountID != good.AccountID {
		t.Fatalf("%+v %v", c, err)
	}
	bad := good
	bad.Token = "abc\naccount_id=x"
	if err := SaveConfig(p, bad); err == nil {
		t.Error("token with newline accepted")
	}

	f, c := newFake(t, "tok")
	if err := c.Verify(context.Background()); err != nil {
		t.Errorf("verify: %v", err)
	}
	f.noZones = true
	if err := c.Verify(context.Background()); err == nil || !strings.Contains(err.Error(), "zoner") {
		t.Errorf("no zones: %v", err)
	}
	_, c = newFake(t, "wrong")
	if err := c.Verify(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("bad token: %v", err)
	}
}
