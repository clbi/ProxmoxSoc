package waf

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const token = "0123456789abcdef0123456789abcdef"

// server starts an admin API with a certificate of its own, and returns the
// config that reaches it.
func server(t *testing.T, h http.HandlerFunc) Config {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	c, err := Config{URL: ts.URL + "/", Token: " " + token + "\n", CA: string(ca)}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNormalize(t *testing.T) {
	for _, c := range []Config{
		{URL: "", Token: token},
		{URL: "waf.internal:9180", Token: token},
		{URL: "http://waf.internal:9180", Token: token},
		{URL: "https://user:pw@waf.internal", Token: token},
		{URL: "https://waf.internal/v1", Token: token},
		{URL: "https://waf.internal", Token: "short"},
		{URL: "https://waf.internal", Token: token + "\r\nX: y"},
		{URL: "https://waf.internal", Token: token, CA: "nonsense"},
	} {
		if _, err := c.Normalize(); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	for _, u := range []string{"https://waf.internal:9180", "http://127.0.0.1:9180", "http://[::1]:9180", "http://localhost:9180"} {
		if _, err := (Config{URL: u, Token: token}).Normalize(); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "waf.json")
	want := server(t, func(http.ResponseWriter, *http.Request) {})
	if err := SaveConfig(path, want); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode())
	}
	if got, err := LoadConfig(path); err != nil || got != want {
		t.Errorf("got %+v, %v", got, err)
	}
	if _, err := LoadConfig(path + "x"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

func TestRulesReadsAllPages(t *testing.T) {
	c := New(server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.URL.EscapedPath() != "/v1/apps/my%2Fapp/rules" {
			t.Errorf("%s %v", r.URL.EscapedPath(), r.Header)
		}
		if r.URL.Query().Get("cursor") == "" {
			io.WriteString(w, `{"items":[{"id":"r_1","version":2,"state":"proposed"}],"next_cursor":"a+b"}`)
			return
		}
		if r.URL.Query().Get("cursor") != "a+b" {
			t.Errorf("cursor = %q", r.URL.Query().Get("cursor"))
		}
		io.WriteString(w, `{"items":[{"id":"r_2","version":1,"state":"active","pending":{"loosens":true,"explanation":"x"}}]}`)
	}))
	rules, err := c.Rules(context.Background(), "my/app")
	if err != nil || len(rules) != 2 || !rules[0].Undecided() || !rules[1].Undecided() || !rules[1].Pending.Loosens {
		t.Fatalf("%+v, %v", rules, err)
	}
}

func TestDecide(t *testing.T) {
	c := New(server(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Actor string
			Rules []Choice
		}
		json.NewDecoder(r.Body).Decode(&body)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/apps/shop/rules/approve" ||
			r.Header.Get("Content-Type") != "application/json" || body.Actor != "Kim"+strings.Repeat("å", 98) || len(body.Rules) != 2 || body.Rules[1] != (Choice{"r_2", 7}) {
			t.Errorf("%s %s %+v", r.Method, r.URL.Path, body)
		}
		io.WriteString(w, `{"items":[{"id":"r_1","rule":{"id":"r_1","version":4,"state":"active"}},
			{"id":"r_2","error":{"code":"rule_changed","message":"m"}}]}`)
	}))
	out, err := c.Decide(context.Background(), "shop", true, "Kim\n"+strings.Repeat("å", 150), []Choice{{"r_1", 3}, {"r_2", 7}})
	if err != nil || out[0].Err != nil || out[0].Rule.State != StateActive || out[1].Err.Code != CodeRuleChanged {
		t.Fatalf("%+v, %v", out, err)
	}
}

func TestErrorsAreExplained(t *testing.T) {
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); io.WriteString(w, body) }
	}
	apiErr := func(status int, code string) Config {
		return server(t, answer(status, fmt.Sprintf(`{"error":{"code":%q,"message":"m"}}`, code)))
	}
	untrusted := server(t, answer(200, `{}`))
	untrusted.CA = ""
	otherName := server(t, answer(200, `{}`))
	otherName.URL = strings.Replace(otherName.URL, "127.0.0.1", "localhost", 1)
	plain := httptest.NewServer(answer(200, `{}`))
	t.Cleanup(plain.Close)
	elsewhere := false
	other := server(t, func(http.ResponseWriter, *http.Request) { elsewhere = true })
	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"token":     {apiErr(401, "unauthorized"), "did not accept the token"},
		"access":    {apiErr(403, "insufficient_access"), "may only read"},
		"host":      {apiErr(403, "host_not_allowed"), "allowed_hosts"},
		"other":     {apiErr(500, "internal"), "m (internal)"},
		"not json":  {server(t, answer(502, "<html>")), "HTTP 502"},
		"not a waf": {server(t, answer(200, `{}`)), "not like the WAF"},
		"untrusted": {untrusted, "not trusted"},
		"name":      {otherName, "another name"},
		"plain":     {Config{URL: strings.Replace(plain.URL, "http:", "https:", 1), Token: token}, "plain HTTP"},
		"redirect": {server(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusFound)
		}), "HTTP 302"},
	} {
		_, err := New(tc.cfg).Status(context.Background())
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if got := Explain(err); !strings.Contains(got, tc.want) || strings.Contains(got, token) {
			t.Errorf("%s: %q", name, got)
		}
	}
	if elsewhere {
		t.Error("followed a redirect")
	}
}

func TestBlocks(t *testing.T) {
	const block = `{"id":"b_1","network":"203.0.113.7/32","reason":"x","created_at":"2026-01-31T12:00:00Z","created_by":"socd","refused":3}`
	var sent []string
	c := New(server(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = append(sent, r.Method+" "+r.URL.Path+" "+string(b))
		switch r.Method {
		case http.MethodGet:
			io.WriteString(w, `{"items":[`+block+`]}`)
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, block)
		case http.MethodDelete:
			if r.Header.Get("Content-Type") != "application/json" {
				t.Error("the API refuses changes without a content type")
			}
			io.WriteString(w, block)
		}
	}))
	ctx := context.Background()
	list, err := c.Blocks(ctx)
	if err != nil || len(list) != 1 || list[0].Target() != "203.0.113.7" || list[0].Refused != 3 || !list[0].ExpiresAt.IsZero() {
		t.Fatalf("%+v %v", list, err)
	}
	if _, err := c.Block(ctx, BlockRequest{Network: netip.MustParsePrefix("203.0.113.7/32"), Reason: strings.Repeat("å", 400)}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sent[1], "expires_at") || len(sent[1]) > 600 {
		t.Errorf("sent %s", sent[1])
	}
	for _, f := range []string{"path_prefix", "app", "force"} { // an older WAF refuses these
		if strings.Contains(sent[1], f) {
			t.Errorf("sent %s", sent[1])
		}
	}
	if b, err := c.Unblock(ctx, "b_1"); err != nil || b.ID != "b_1" || !strings.HasPrefix(sent[2], "DELETE /v1/blocks/b_1 {}") {
		t.Errorf("%+v %v %q", b, err, sent)
	}
	if _, err := c.Block(ctx, BlockRequest{PathPrefix: "/.env", App: "shop", Force: true}); err != nil || !strings.Contains(sent[3], `{"app":"shop","force":true,"path_prefix":"/.env","reason":""}`) {
		t.Errorf("%v %q", err, sent[3])
	}
}
