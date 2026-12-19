// Package cftest has a fake Cloudflare API for tests.
package cftest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/clbi/proxmoxsoc/internal/cloudflare"
)

// Fake is a small in-memory Cloudflare API with one zone, example.com.
type Fake struct {
	mu        sync.Mutex
	Access    []map[string]any // IP access rules
	Custom    []map[string]any // rules in the custom WAF entry point
	Auth      string           // Authorization header of the last request
	hasCustom bool
	next      int
}

func (f *Fake) id() string { f.next++; return fmt.Sprintf("id%d", f.next) }

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Auth = r.Header.Get("Authorization")
	ok := func(res any) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": res})
	}
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000 + code, "message": msg}}})
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	p := r.URL.Path
	switch {
	case r.Method == "GET" && p == "/zones":
		if r.URL.Query().Get("name") != "example.com" {
			ok([]any{})
			return
		}
		ok([]any{map[string]any{"id": "z1", "name": "example.com"}})
	case r.Method == "POST" && p == "/zones/z1/firewall/access_rules/rules":
		cfg := body["configuration"].(map[string]any)
		for _, a := range f.Access {
			if a["configuration"].(map[string]any)["value"] == cfg["value"] {
				fail(400, "firewallaccessrules.api.duplicate_of_existing")
				return
			}
		}
		body["id"] = f.id()
		f.Access = append(f.Access, body)
		ok(body)
	case r.Method == "GET" && p == "/zones/z1/firewall/access_rules/rules":
		var out []any
		for _, a := range f.Access {
			if strings.Contains(a["notes"].(string), r.URL.Query().Get("notes")) {
				out = append(out, a)
			}
		}
		ok(out)
	case r.Method == "DELETE" && strings.HasPrefix(p, "/zones/z1/firewall/access_rules/rules/"):
		id := strings.TrimPrefix(p, "/zones/z1/firewall/access_rules/rules/")
		for i, a := range f.Access {
			if a["id"] == id {
				f.Access = append(f.Access[:i], f.Access[i+1:]...)
				ok(map[string]any{"id": id})
				return
			}
		}
		fail(404, "not found")
	case p == "/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint":
		if r.Method == "PUT" {
			f.hasCustom = true
			for _, rr := range body["rules"].([]any) {
				m := rr.(map[string]any)
				m["id"] = f.id()
				f.Custom = append(f.Custom, m)
			}
		}
		if !f.hasCustom {
			fail(404, "could not find entrypoint ruleset")
			return
		}
		ok(map[string]any{"id": "rs1", "rules": f.Custom})
	case r.Method == "POST" && p == "/zones/z1/rulesets/rs1/rules":
		body["id"] = f.id()
		f.Custom = append(f.Custom, body)
		ok(map[string]any{"id": "rs1", "rules": f.Custom})
	case r.Method == "DELETE" && strings.HasPrefix(p, "/zones/z1/rulesets/rs1/rules/"):
		id := strings.TrimPrefix(p, "/zones/z1/rulesets/rs1/rules/")
		for i, c := range f.Custom {
			if c["id"] == id {
				f.Custom = append(f.Custom[:i], f.Custom[i+1:]...)
				ok(map[string]any{"id": "rs1", "rules": f.Custom})
				return
			}
		}
		fail(404, "not found")
	default:
		fail(404, "no route "+r.Method+" "+p)
	}
}

// New starts a fake Cloudflare API and returns a client for it, with token "tok".
func New(t testing.TB) (*cloudflare.Client, *Fake) {
	f := &Fake{}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	return &cloudflare.Client{Token: "tok", Zone: "example.com", BaseURL: ts.URL}, f
}
