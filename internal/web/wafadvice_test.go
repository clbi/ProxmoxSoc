package web

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/rules"
	"github.com/clbi/proxmoxsoc/internal/waf"
)

func (e *env) logWAF(t *testing.T, at time.Time, client, method, uri string, status, times int) {
	t.Helper()
	var evs []event.Event
	for range times {
		evs = append(evs, event.Event{App: "waf", Received: at, Timestamp: at, Message: fmt.Sprintf(
			`{"event":"request","app":"shop","client_ip":%q,"method":%q,"vhost":"shop.example.com","uri":%q,"status":%d}`, client, method, uri, status)})
	}
	if err := e.events.Insert(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
}

func TestWAFAdvice(t *testing.T) {
	f := &fakeWAF{}
	e := setupWAF(t, f, true)
	f.rules[0].Condition = `{"methods":["GET"]}`
	c := e.login(t)
	now := time.Now()
	for i := range 3 {
		visitor := fmt.Sprintf("192.0.2.%d", i+1)
		e.logWAF(t, now, visitor, "GET", "/orders", 200, 10)
		scanner := fmt.Sprintf("198.51.100.%d", i+1)
		for _, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
			e.logWAF(t, now.AddDate(0, 0, -i), scanner, "GET", p, 404, 1)
		}
	}
	e.logWAF(t, now.AddDate(0, 0, -1), "198.51.100.1", "GET", "/.env", 404, 1) // came back
	e.logWAF(t, now.AddDate(0, 0, -8), "192.0.2.1", "PUT", "/orders", 200, 1)  // too old to count
	id, err := e.alerts.Add(context.Background(), rules.Alert{RuleID: "waf-attack", Title: "Scan", Severity: rules.Medium, Time: now, Count: 1,
		Fields: map[string]string{"client_ip": "198.51.100.1", "vhost": "shop.example.com", "uri": "/orders/1"}})
	if err != nil {
		t.Fatal(err)
	}
	_, body := e.get(t, c, fmt.Sprintf("/alerts/%d", id))
	contains(t, body, "3 pages that only scanners ask for", "3 of them only attack or scan", `value="168" selected`, "</html>")
	if n := strings.Count(body, ">recommended<"); n != 4 { // address and network, in the WAF and in Cloudflare
		t.Errorf("%d recommendations", n)
	}

	_, body = e.get(t, c, "/waf")
	contains(t, body, "Would not have stopped any ordinary visitor among 30 requests", `name="rule" value="3:r_new"`, "</html>")

	// The next page view sees what has been logged since, and a rule that
	// would stop visitors cannot be ticked.
	e.logWAF(t, now, "192.0.2.1", "POST", "/orders", 201, 2)
	_, body = e.get(t, c, "/waf")
	contains(t, body, "be careful", "Would have stopped 2 requests", "POST /orders", `value="approve:3:r_new"`)
	lacks(t, body, `name="rule" value="3:r_new"`)
}

func TestWAFAdviceOnOperator(t *testing.T) {
	e := setupWAF(t, &fakeWAF{}, true)
	c := e.login(t)
	r, _ := parseBlockTarget("203.0.113.7")
	if err := e.alerts.SawOperator(context.Background(), r.Addr(), time.Now()); err != nil {
		t.Fatal(err)
	}
	_, body := e.get(t, c, "/alerts/1")
	contains(t, body, "probably one of your own", "be careful")
	if strings.Index(body, "Block the network") > strings.Index(body, "Block 203.0.113.7") {
		t.Error("the doubtful block is not last")
	}
}

func TestWAFAdviceWithoutLog(t *testing.T) {
	e := setupWAF(t, &fakeWAF{}, true)
	c := e.login(t)
	for _, p := range []string{"/waf", "/waf?view=active", "/alerts/1"} {
		_, body := e.get(t, c, p)
		contains(t, body, "</html>")
		lacks(t, body, `class="advice`, "still reading")
	}
	if a := e.srv.targetAdvice(context.Background(), nil, waf.BlockRequest{PathPrefix: "/.env"}); a != nil {
		t.Errorf("advice without a log: %+v", a)
	}
}
