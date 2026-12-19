package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/clbi/proxmoxsoc/internal/cloudflare/cftest"
)

func TestCloudflareSuggestionsWithoutToken(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	code, body := e.get(t, c, "/alerts/1")
	if code != http.StatusOK || !strings.Contains(body, "Stoppa i Cloudflare") || !strings.Contains(body, "Blockera 203.0.113.7") {
		t.Fatalf("alert page: %d", code)
	}
	if strings.Contains(body, "Skicka till Cloudflare") || !strings.Contains(body, "inte kopplat") {
		t.Error("push button shown without a token")
	}
	// sshd is not behind Cloudflare, and the page says so.
	if !strings.Contains(body, "Adressen syntes i") {
		t.Error("no note about non-web traffic")
	}
	resp := e.post(t, c, "/alerts/1/cloudflare", url.Values{"suggestion": {"ip-block:203.0.113.7"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("push without token: %d", resp.StatusCode)
	}
	if code, body := e.get(t, c, "/cloudflare"); code != http.StatusOK || !strings.Contains(body, "inte kopplat") {
		t.Errorf("cloudflare page: %d", code)
	}
}

func TestCloudflarePushAndRemove(t *testing.T) {
	cf, fake := cftest.New(t)
	e := setupWith(t, func(c *Config) { c.Cloudflare = cf })
	c := e.login(t)

	code, body := e.get(t, c, "/alerts/1")
	if code != http.StatusOK || strings.Count(body, "Skicka till Cloudflare") != 3 {
		t.Fatalf("alert page: %d, buttons %d", code, strings.Count(body, "Skicka till Cloudflare"))
	}

	// A suggestion socd did not make is refused, so a forged form cannot
	// push arbitrary rules.
	resp := e.post(t, c, "/alerts/1/cloudflare", url.Values{"suggestion": {"ip-block:1.2.3.4"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || len(fake.Access) != 0 {
		t.Fatalf("forged suggestion: %d, rules %d", resp.StatusCode, len(fake.Access))
	}

	resp = e.post(t, c, "/alerts/1/cloudflare", url.Values{"suggestion": {"ip-block:203.0.113.7"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "cf=") {
		t.Fatalf("push: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if len(fake.Access) != 1 || fake.Access[0]["mode"] != "block" ||
		!strings.HasPrefix(fake.Access[0]["notes"].(string), "socd:") {
		t.Fatalf("cloudflare got %v", fake.Access)
	}
	e.mu.Lock()
	audited := len(e.audit) > 0 && strings.Contains(e.audit[len(e.audit)-1].Message, "cloudflare rule created")
	e.mu.Unlock()
	if !audited {
		t.Error("push not audited")
	}

	_, body = e.get(t, c, "/alerts/1?cf=x")
	if !strings.Contains(body, "Finns redan") || strings.Count(body, "Skicka till Cloudflare") != 2 {
		t.Error("pushed rule not marked")
	}

	// A duplicate shows Cloudflare's error instead of failing silently.
	resp = e.post(t, c, "/alerts/1/cloudflare", url.Values{"suggestion": {"ip-block:203.0.113.7"}})
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Location"), "cferr=") {
		t.Errorf("duplicate: %s", resp.Header.Get("Location"))
	}

	code, body = e.get(t, c, "/cloudflare")
	if code != http.StatusOK || !strings.Contains(body, "203.0.113.7") {
		t.Fatalf("cloudflare page: %d", code)
	}
	id := fake.Access[0]["id"].(string)
	resp = e.post(t, c, "/cloudflare/remove", url.Values{"kind": {"ip"}, "id": {id}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || len(fake.Access) != 0 {
		t.Fatalf("remove: %d, left %v", resp.StatusCode, fake.Access)
	}
}
