package web

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/geo"
	"github.com/clbi/proxmoxsoc/internal/rules"
)

type fakeGeo map[string]geo.Location

func (f fakeGeo) Locate(ip netip.Addr) (geo.Location, bool) {
	l, ok := f[ip.String()]
	return l, ok
}

func TestWorldMap(t *testing.T) {
	g := fakeGeo{
		"81.2.69.142":  {Country: "CN", City: "Beijing", Lon: 116.4, Lat: 39.9, Point: true, Exact: true},
		"81.2.69.160":  {Country: "US", Lon: -98, Lat: 39, Point: true},
		"2a00:1450::1": {Country: "SG"}, // country only, no point
	}
	e := setupWith(t, func(c *Config) { c.Geo = g })
	ctx := context.Background()
	now := time.Now()
	e.events.Insert(ctx, []event.Event{
		{Host: "caddy", App: "caddy", Received: now.Add(-time.Minute),
			Message: `{"request":{"remote_ip":"172.70.1.1","client_ip":"81.2.69.160","uri":"/"}}`},
		{Host: "pve", App: "sshd", Received: now.Add(-time.Minute), Message: "Connection from 2a00:1450::1 port 1"},
		{Host: "pve", App: "sshd", Received: now.Add(-time.Minute), Message: "Connection from 8.8.8.8 port 1"},
	})
	e.alerts.Add(ctx, rules.Alert{RuleID: "ssh-bruteforce", Title: "SSH", Severity: rules.High, Time: now.Add(-time.Minute),
		Count: 5, Fields: map[string]string{"src_ip": "81.2.69.142"}})

	c := e.login(t)
	code, body := e.get(t, c, "/map?range=1h")
	if code != 200 {
		t.Fatalf("map: %d", code)
	}
	for _, want := range []string{
		`class="dot att`, `class="dot trf`, `class="arc d0 hot"`, `class="cty att`, "Beijing, China",
		"🇨🇳", "Singapore", "1 address without a location", `aria-current="true">1 hour`,
		`<meta http-equiv="refresh" content="10">`, `data-refresh="10"`, "/static/refresh.js",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("map page lacks %q", want)
		}
	}
	if strings.Contains(body, "172.70.1.1") {
		t.Error("proxy address counted as traffic")
	}

	_, body = e.get(t, c, "/map?layer=attacks")
	if strings.Contains(body, `class="dot trf`) {
		t.Error("attacks layer shows traffic")
	}
	_, body = e.get(t, c, "/")
	if !strings.Contains(body, `class="worldmap"`) || !strings.Contains(body, "Open the map") {
		t.Error("dashboard lacks the map")
	}
}

func TestWorldMapWithoutGeo(t *testing.T) {
	e := setup(t)
	c := e.login(t)
	code, body := e.get(t, c, "/map")
	if code != 200 || !strings.Contains(body, "No GeoIP database") {
		t.Errorf("map without geo: %d", code)
	}
}

func TestArcPathStaysOnMap(t *testing.T) {
	if p := arcPath(0, 10, 1000, 10); !strings.Contains(p, "Q500.0 2.0") {
		t.Errorf("arcPath = %s", p)
	}
}
