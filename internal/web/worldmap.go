package web

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/geo"
)

// The world map places the source addresses of alerts (attacks) and the
// public addresses seen in logs (traffic). Like the other charts it is SVG
// drawn on the server.

type mapRange struct {
	Key, Label string
	D          time.Duration
}

var mapRanges = []mapRange{
	{"1h", "1 hour", time.Hour},
	{"24h", "24 hours", 24 * time.Hour},
	{"7d", "7 days", 7 * 24 * time.Hour},
}

type mapLayer struct{ Key, Label string }

var mapLayers = []mapLayer{{"all", "All"}, {"attacks", "Attacks"}, {"traffic", "Traffic"}}

type mapDot struct {
	X, Y      string
	R         string
	Attacks   int
	Traffic   int
	Attack    bool // drawn as an attack
	Title     string
	Delay     int // animation phase class, 0–7
	weight    int
	lon, lat  float64
	addrs     map[string]int
	place     string
	countryCC string
}

type mapArc struct {
	D     string
	Delay int
	Hot   bool
}

type mapCountry struct {
	Code, Name, Flag string
	Path             string
	Attacks, Traffic int
	Level            int    // 1–5, for the fill
	Kind             string // att or trf
	Width            string // bar width of 200
	Title            string
}

type worldMap struct {
	W, H       string
	HomeX      string
	HomeY      string
	Dots       []mapDot
	Arcs       []mapArc
	Countries  []mapCountry // with outlines and hits, for the fill
	Top        []mapCountry // most active, for the list
	Attacks    int          // alerts with a located address
	Traffic    int          // log lines with a located address
	AttackSrcs int          // distinct attacking addresses
	TrafficSrc int          // distinct traffic addresses
	CountryN   int
	Unlocated  int // public addresses the database could not place
	HasGeo     bool
	GeoBuilt   time.Time
	GeoErr     string
}

// addrCounts counts hits per address.
type addrCounts map[netip.Addr]int

// alertAddrs counts the public source addresses named in alerts.
func alertAddrs(list []alert.Stored) addrCounts {
	out := addrCounts{}
	for _, a := range list {
		if ip, err := netip.ParseAddr(alertAddr(a)); err == nil && geo.Public(ip) {
			out[ip.Unmap()]++
		}
	}
	return out
}

func alertAddr(a alert.Stored) string {
	for _, k := range []string{"src_ip", "client_ip", "c-ip", "rhost", "client"} {
		if v := a.Fields[k]; v != "" {
			return strings.TrimPrefix(v, "::ffff:")
		}
	}
	return ""
}

// trafficCache keeps the addresses seen in the logs, per day file and time
// slot, so that a page view reads only the events added since the last.
type trafficCache struct {
	mu   sync.Mutex
	days map[string]*trafficDay
}

type trafficDay struct {
	upTo  int64 // highest event id read
	slots map[int64]addrCounts
}

// trafficSlot is the resolution of the cache. Ranges start on a slot.
const trafficSlot = 5 * time.Minute

func (s *Server) trafficAddrs(ctx context.Context, r mapRange) (addrCounts, error) {
	now := s.cfg.now()
	since := now.Add(-r.D)
	first := since.UnixNano() / trafficSlot.Nanoseconds()
	sinceDay := since.UTC().Format(time.DateOnly)
	oldest := now.Add(-mapRanges[len(mapRanges)-1].D).UTC().Format(time.DateOnly)
	days, err := s.cfg.Events.Days()
	if err != nil {
		return nil, err
	}

	s.traffic.mu.Lock()
	defer s.traffic.mu.Unlock()
	if s.traffic.days == nil {
		s.traffic.days = map[string]*trafficDay{}
	}
	for day := range s.traffic.days {
		if day < oldest {
			delete(s.traffic.days, day)
		}
	}
	counts := addrCounts{}
	for _, day := range days {
		if day < sinceDay {
			continue
		}
		d := s.traffic.days[day]
		if d == nil {
			d = &trafficDay{slots: map[int64]addrCounts{}}
			s.traffic.days[day] = d
		}
		d.upTo, err = s.cfg.Events.NewMessages(ctx, day, d.upTo, func(received time.Time, msg string) {
			for _, ip := range geo.PublicAddrs(msg) {
				k := received.UnixNano() / trafficSlot.Nanoseconds()
				if d.slots[k] == nil {
					d.slots[k] = addrCounts{}
				}
				d.slots[k][ip]++
			}
		})
		if err != nil {
			return nil, err
		}
		for k, slot := range d.slots {
			if k < first {
				continue
			}
			for ip, n := range slot {
				counts[ip] += n
			}
		}
	}
	return counts, nil
}

// Warm reads the last day's events into the caches behind the overview, so
// that the first visitor after a start does not wait for it.
func (s *Server) Warm(ctx context.Context) error {
	if _, err := s.cfg.Events.Summarize(ctx, s.cfg.now().Add(-24*time.Hour), time.Hour); err != nil {
		return err
	}
	if _, err := s.trafficAddrs(ctx, findRange("24h")); err != nil {
		return err
	}
	if api, _ := s.wafConn(); api != nil {
		s.wafView(ctx)
	}
	return nil
}

func flag(code string) string {
	if len(code) != 2 {
		return "🌐"
	}
	var b strings.Builder
	for _, c := range strings.ToUpper(code) {
		if c < 'A' || c > 'Z' {
			return "🌐"
		}
		b.WriteRune(0x1F1E6 + c - 'A')
	}
	return b.String()
}

// countryOf returns the flag and country name of an address, or empty
// strings when it cannot be placed.
func (s *Server) countryOf(addr string) (string, string) {
	ip, err := netip.ParseAddr(addr)
	if err != nil || s.cfg.Geo == nil || !geo.Public(ip) {
		return "", ""
	}
	loc, ok := s.cfg.Geo.Locate(ip)
	if !ok || loc.Country == "" {
		return "", ""
	}
	return flag(loc.Country), countryName(loc.Country)
}

func countryName(code string) string {
	if c, ok := geo.CountryByCode(code); ok {
		return c.Name
	}
	if code == "" {
		return "Unknown country"
	}
	return code
}

// buildMap places attacks and traffic. topN limits the country list.
func (s *Server) buildMap(attacks, traffic addrCounts, topN int) worldMap {
	m := worldMap{W: fmt.Sprintf("%.0f", geo.Width), H: fmt.Sprintf("%.0f", math.Ceil(geo.Height))}
	hx, hy := geo.Project(s.cfg.HomeLon, s.cfg.HomeLat)
	m.HomeX, m.HomeY = fmt.Sprintf("%.1f", hx), fmt.Sprintf("%.1f", hy)
	if st, ok := s.cfg.Geo.(interface {
		Status() (bool, time.Time, error)
	}); ok {
		var err error
		m.HasGeo, m.GeoBuilt, err = st.Status()
		if err != nil {
			m.GeoErr = err.Error()
		}
	} else {
		m.HasGeo = s.cfg.Geo != nil
	}
	if s.cfg.Geo == nil {
		return m
	}

	dots := map[[2]int]*mapDot{}
	ctry := map[string]*mapCountry{}
	place := func(ip netip.Addr, n int, attack bool) {
		loc, ok := s.cfg.Geo.Locate(ip)
		if !ok {
			m.Unlocated++
			return
		}
		c := ctry[loc.Country]
		if c == nil {
			c = &mapCountry{Code: loc.Country, Name: countryName(loc.Country), Flag: flag(loc.Country)}
			ctry[loc.Country] = c
		}
		if attack {
			c.Attacks += n
			m.Attacks += n
			m.AttackSrcs++
		} else {
			c.Traffic += n
			m.Traffic += n
			m.TrafficSrc++
		}
		if !loc.Point {
			return
		}
		// One dot per degree cell, so a busy city is one dot.
		k := [2]int{int(math.Floor(loc.Lon)), int(math.Floor(loc.Lat))}
		d := dots[k]
		if d == nil {
			d = &mapDot{lon: loc.Lon, lat: loc.Lat, addrs: map[string]int{}, countryCC: loc.Country}
			d.place = countryName(loc.Country)
			if loc.City != "" {
				d.place = loc.City + ", " + d.place
			}
			dots[k] = d
		}
		if attack {
			d.Attacks += n
		} else {
			d.Traffic += n
		}
		d.addrs[ip.String()] += n
	}
	for ip, n := range attacks {
		place(ip, n, true)
	}
	for ip, n := range traffic {
		place(ip, n, false)
	}

	var list []*mapDot
	maxW := 1
	for _, d := range dots {
		// Attacks weigh more than ordinary traffic.
		d.weight = d.Attacks*20 + d.Traffic
		d.Attack = d.Attacks > 0
		if d.weight > maxW {
			maxW = d.weight
		}
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].weight != list[j].weight {
			return list[i].weight > list[j].weight
		}
		return list[i].lon < list[j].lon
	})
	if len(list) > 300 {
		list = list[:300]
	}
	arcs := 0
	for i, d := range list {
		x, y := geo.Project(d.lon, d.lat)
		d.X, d.Y = fmt.Sprintf("%.1f", x), fmt.Sprintf("%.1f", y)
		d.R = fmt.Sprintf("%.1f", 1.8+5.5*math.Sqrt(float64(d.weight)/float64(maxW)))
		d.Delay = i % 8
		d.Title = dotTitle(d)
		if d.Attack && arcs < 24 {
			m.Arcs = append(m.Arcs, mapArc{D: arcPath(x, y, hx, hy), Delay: arcs % 8, Hot: arcs < 3})
			arcs++
		}
	}
	// Draw the busiest last, on top.
	for i := len(list) - 1; i >= 0; i-- {
		m.Dots = append(m.Dots, *list[i])
	}

	var top []mapCountry
	maxC := 1
	for _, c := range ctry {
		if v := c.Attacks*20 + c.Traffic; v > maxC {
			maxC = v
		}
	}
	for _, c := range ctry {
		v := c.Attacks*20 + c.Traffic
		c.Level = 1 + int(4*math.Log1p(float64(v))/math.Log1p(float64(maxC)))
		if c.Level > 5 {
			c.Level = 5
		}
		c.Kind = "trf"
		if c.Attacks > 0 {
			c.Kind = "att"
		}
		c.Title = fmt.Sprintf("%s · %d alerts · %d log lines", c.Name, c.Attacks, c.Traffic)
		if gc, ok := geo.CountryByCode(c.Code); ok && gc.Path != "" {
			cc := *c
			cc.Path = gc.Path
			m.Countries = append(m.Countries, cc)
		}
		top = append(top, *c)
	}
	m.CountryN = len(top)
	sort.Slice(top, func(i, j int) bool {
		a, b := top[i].Attacks*20+top[i].Traffic, top[j].Attacks*20+top[j].Traffic
		if a != b {
			return a > b
		}
		return top[i].Code < top[j].Code
	})
	if len(top) > topN {
		top = top[:topN]
	}
	for i := range top {
		v := top[i].Attacks*20 + top[i].Traffic
		top[i].Width = fmt.Sprintf("%d", 2+v*198/maxC)
	}
	m.Top = top
	sort.Slice(m.Countries, func(i, j int) bool { return m.Countries[i].Code < m.Countries[j].Code })
	return m
}

func dotTitle(d *mapDot) string {
	type kv struct {
		a string
		n int
	}
	var as []kv
	for a, n := range d.addrs {
		as = append(as, kv{a, n})
	}
	sort.Slice(as, func(i, j int) bool {
		if as[i].n != as[j].n {
			return as[i].n > as[j].n
		}
		return as[i].a < as[j].a
	})
	var b strings.Builder
	b.WriteString(d.place)
	if d.Attacks > 0 {
		fmt.Fprintf(&b, "\n%d alerts", d.Attacks)
	}
	if d.Traffic > 0 {
		fmt.Fprintf(&b, "\n%d log lines", d.Traffic)
	}
	for i, x := range as {
		if i == 5 {
			fmt.Fprintf(&b, "\n… and %d more", len(as)-5)
			break
		}
		fmt.Fprintf(&b, "\n%s (%d)", x.a, x.n)
	}
	return b.String()
}

// arcPath bends a line from (x1,y1) to (x2,y2) upwards, like a flight path.
func arcPath(x1, y1, x2, y2 float64) string {
	mx, my := (x1+x2)/2, (y1+y2)/2
	dist := math.Hypot(x2-x1, y2-y1)
	cy := my - dist*0.35
	if cy < 2 {
		cy = 2
	}
	return fmt.Sprintf("M%.1f %.1f Q%.1f %.1f %.1f %.1f", x1, y1, mx, cy, x2, y2)
}

func findRange(key string) mapRange {
	for _, r := range mapRanges {
		if r.Key == key {
			return r
		}
	}
	return mapRanges[1]
}

func (s *Server) worldMapPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rng := findRange(r.URL.Query().Get("range"))
	layer := r.URL.Query().Get("layer")
	if layer != "attacks" && layer != "traffic" {
		layer = "all"
	}
	attacks, traffic := addrCounts{}, addrCounts{}
	if layer != "traffic" {
		recent, err := s.cfg.Alerts.List(ctx, alert.Query{Since: s.cfg.now().Add(-rng.D), Limit: 5000})
		if err != nil {
			s.fail(w, err)
			return
		}
		attacks = alertAddrs(recent)
	}
	if layer != "attacks" {
		var err error
		if traffic, err = s.trafficAddrs(ctx, rng); err != nil {
			s.fail(w, err)
			return
		}
	}
	s.render(w, "map", map[string]any{
		"Map": s.buildMap(attacks, traffic, 15), "Range": rng, "Ranges": mapRanges,
		"Layer": layer, "Layers": mapLayers, "Refresh": autoRefresh,
	})
}
