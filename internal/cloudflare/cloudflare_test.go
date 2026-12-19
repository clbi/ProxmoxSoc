package cloudflare_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	. "github.com/clbi/proxmoxsoc/internal/cloudflare"
	"github.com/clbi/proxmoxsoc/internal/cloudflare/cftest"
)

func ids(a Advice) []string {
	var out []string
	for _, s := range a.Suggestions {
		out = append(out, s.ID)
	}
	return out
}

func TestSuggestIP(t *testing.T) {
	a := Suggest(Input{AlertID: 7, RuleID: "caddy-404-scan", Fields: map[string]string{
		"app": "caddy", "client_ip": "198.51.100.23", "host": "caddy", "source": "192.168.200.172:514",
	}})
	got := strings.Join(ids(a), " ")
	want := "ip-block:198.51.100.23 ip-challenge:198.51.100.23 net-block:198.51.100.0/24"
	if got != want {
		t.Fatalf("ids = %q, want %q", got, want)
	}
	if len(a.Notes) != 0 {
		t.Errorf("notes for a web alert: %v", a.Notes)
	}
	act := a.Suggestions[0].Action
	if act.Kind != KindIP || act.Target != "ip" || act.Mode != ModeBlock || !strings.Contains(act.Note, "larm 7") {
		t.Errorf("action = %+v", act)
	}
	if s, ok := a.Find("net-block:198.51.100.0/24"); !ok || s.Action.Target != "ip_range" {
		t.Errorf("find = %+v %v", s, ok)
	}
	if _, ok := a.Find("ip-block:1.2.3.4"); ok {
		t.Error("found a suggestion that was not made")
	}
}

func TestSuggestSkips(t *testing.T) {
	cases := map[string]Input{
		"private":    {Fields: map[string]string{"src_ip": "192.168.1.5"}},
		"loopback":   {Fields: map[string]string{"src_ip": "127.0.0.1"}},
		"cgnat":      {Fields: map[string]string{"src_ip": "100.80.1.1"}},
		"cloudflare": {Fields: map[string]string{"client_ip": "172.70.1.2"}},
		"self":       {Fields: map[string]string{"src_ip": "198.51.100.23"}, Self: "198.51.100.23"},
		"not an ip":  {Fields: map[string]string{"user": "root"}},
	}
	for name, in := range cases {
		if a := Suggest(in); len(a.Suggestions) != 0 {
			t.Errorf("%s: suggested %v", name, ids(a))
		}
	}
	if a := Suggest(cases["cloudflare"]); len(a.Notes) != 1 || !strings.Contains(a.Notes[0], "trusted_proxies") {
		t.Errorf("cloudflare note = %v", a.Notes)
	}
	// Self in the same /24 keeps the single address but not the network.
	a := Suggest(Input{Fields: map[string]string{"src_ip": "198.51.100.23"}, Self: "198.51.100.99"})
	if got := strings.Join(ids(a), " "); strings.Contains(got, "net-block") || !strings.Contains(got, "ip-block") {
		t.Errorf("ids = %q", got)
	}
}

func TestSuggestNonWebNote(t *testing.T) {
	a := Suggest(Input{Fields: map[string]string{"app": "sshd-session", "src_ip": "2001:db8::1"}})
	if len(a.Suggestions) != 2 || a.Suggestions[0].Action.Target != "ip6" {
		t.Fatalf("suggestions = %v", ids(a))
	}
	if len(a.Notes) != 1 || !strings.Contains(a.Notes[0], "sshd-session") {
		t.Errorf("notes = %v", a.Notes)
	}
}

func TestSuggestPath(t *testing.T) {
	a := Suggest(Input{Fields: map[string]string{
		"app": "caddy", "client_ip": "172.70.1.2", "vhost": "Fidma.example.com", "uri": "/.ENV/x?y=1",
	}})
	s, ok := a.Find("waf-path:fidma.example.com/.env")
	if !ok {
		t.Fatalf("ids = %v", ids(a))
	}
	want := `(http.host eq "fidma.example.com" and starts_with(lower(http.request.uri.path), "/.env"))`
	if s.Action.Kind != KindWAF || s.Action.Expression != want {
		t.Errorf("action = %+v", s.Action)
	}
	// Nothing that could break out of the expression.
	for _, f := range []map[string]string{
		{"vhost": `x.com" or true or "`, "uri": "/a"},
		{"vhost": "x.com", "uri": `/a"b`},
		{"vhost": "x.com", "uri": "/"},
		{"vhost": "x.com", "uri": "relative"},
		{"vhost": "localhost", "uri": "/a"},
	} {
		if a := Suggest(Input{Fields: f}); len(a.Suggestions) != 0 {
			t.Errorf("%v: suggested %v", f, ids(a))
		}
	}
}

func TestIsCloudflare(t *testing.T) {
	for ip, want := range map[string]bool{"104.21.42.10": true, "2606:4700::1": true, "::ffff:172.67.1.1": true, "8.8.8.8": false} {
		if got := IsCloudflare(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

func TestClient(t *testing.T) {
	ctx := context.Background()
	c, f := cftest.New(t)
	// Someone else's rule, which socd must leave alone.
	f.Access = append(f.Access, map[string]any{"id": "other", "mode": "block", "notes": "manual",
		"configuration": map[string]any{"target": "ip", "value": "203.0.113.9"}})

	id, err := c.Push(ctx, Action{Kind: KindIP, Mode: ModeBlock, Target: "ip", Value: "198.51.100.23", Note: "test"})
	if err != nil || id == "" {
		t.Fatalf("push ip: %q %v", id, err)
	}
	if f.Auth != "Bearer tok" {
		t.Errorf("auth = %q", f.Auth)
	}
	if _, err := c.Push(ctx, Action{Kind: KindIP, Mode: ModeBlock, Target: "ip", Value: "198.51.100.23"}); err == nil ||
		!strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate push: %v", err)
	}
	// First custom rule creates the entry point, the second is appended.
	w1, err := c.Push(ctx, Action{Kind: KindWAF, Mode: ModeBlock, Expression: `(http.host eq "a.example.com")`, Note: "one"})
	if err != nil || w1 == "" {
		t.Fatalf("push waf 1: %q %v", w1, err)
	}
	w2, err := c.Push(ctx, Action{Kind: KindWAF, Mode: ModeChallenge, Expression: `(http.host eq "b.example.com")`, Note: "two"})
	if err != nil || w2 == "" || w2 == w1 {
		t.Fatalf("push waf 2: %q %v", w2, err)
	}
	if _, err := c.Push(ctx, Action{Kind: KindIP, Mode: "allow", Target: "ip", Value: "1.1.1.1"}); err == nil {
		t.Error("allow accepted")
	}

	list, err := c.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Value != "198.51.100.23" || list[0].Note != "test" || list[2].Mode != ModeChallenge {
		t.Fatalf("list = %+v", list)
	}

	if _, err := c.Remove(ctx, KindIP, "other"); err == nil {
		t.Error("removed a rule socd did not create")
	}
	if r, err := c.Remove(ctx, KindWAF, w1); err != nil || r.Note != "one" {
		t.Fatalf("remove waf: %+v %v", r, err)
	}
	if _, err := c.Remove(ctx, KindIP, id); err != nil {
		t.Fatal(err)
	}
	list, _ = c.List(ctx)
	if len(list) != 1 || list[0].ID != w2 || len(f.Access) != 1 {
		t.Errorf("after remove: %+v, access %v", list, f.Access)
	}

	bad := &Client{Token: "tok", Zone: "missing.com", BaseURL: c.BaseURL}
	if _, err := bad.List(ctx); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing zone: %v", err)
	}
}
