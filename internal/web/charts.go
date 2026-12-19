package web

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/store"
)

// Charts are drawn as SVG on the server: the page runs no scripts.

type area struct {
	W, H      int
	Line      string // path for the stroke
	Fill      string // closed path for the gradient fill
	Max       int64
	GridY     []int
	Labels    []axisLabel
	Points    []point
	HasEvents bool
}

type axisLabel struct {
	X    int
	Text string
}

type point struct {
	X, Y  float64
	Label string
}

func areaChart(buckets []store.Bucket, w, h int) area {
	a := area{W: w, H: h}
	if len(buckets) == 0 {
		return a
	}
	const top, bottom = 10, 24 // room for labels
	plotH := float64(h - top - bottom)
	var max int64 = 1
	for _, b := range buckets {
		if b.Count > max {
			max = b.Count
		}
		if b.Count > 0 {
			a.HasEvents = true
		}
	}
	a.Max = max
	step := float64(w) / float64(max1(len(buckets)-1, 1))
	var line strings.Builder
	for i, b := range buckets {
		x := float64(i) * step
		y := float64(top) + plotH - float64(b.Count)/float64(max)*plotH
		cmd := "L"
		if i == 0 {
			cmd = "M"
		}
		fmt.Fprintf(&line, "%s%.1f %.1f ", cmd, x, y)
		a.Points = append(a.Points, point{x, y, fmt.Sprintf("%s · %d händelser", b.Start.Local().Format("15:04"), b.Count)})
		if i%4 == 0 || i == len(buckets)-1 {
			a.Labels = append(a.Labels, axisLabel{int(x), b.Start.Local().Format("15:04")})
		}
	}
	a.Line = strings.TrimSpace(line.String())
	a.Fill = fmt.Sprintf("%s L%.1f %d L0 %d Z", a.Line, float64(len(buckets)-1)*step, h-bottom, h-bottom)
	for i := 0; i <= 3; i++ {
		a.GridY = append(a.GridY, top+int(plotH*float64(i)/3))
	}
	return a
}

type spark struct {
	W, H int
	Line string
}

func sparkline(buckets []store.Bucket, w, h int) spark {
	s := spark{W: w, H: h}
	if len(buckets) < 2 {
		return s
	}
	var max int64 = 1
	for _, b := range buckets {
		if b.Count > max {
			max = b.Count
		}
	}
	step := float64(w) / float64(len(buckets)-1)
	var b strings.Builder
	for i, bk := range buckets {
		cmd := "L"
		if i == 0 {
			cmd = "M"
		}
		fmt.Fprintf(&b, "%s%.1f %.1f ", cmd, float64(i)*step, float64(h-2)-float64(bk.Count)/float64(max)*float64(h-4))
	}
	s.Line = strings.TrimSpace(b.String())
	return s
}

type donutInput struct {
	Label, Class string
	Value        int
}

type donutSeg struct {
	donutInput
	Dash, Offset string
	Pct          int
}

type donutChart struct {
	Total int
	Segs  []donutSeg
	C     string // circumference
}

const donutR = 54.0

func donut(in []donutInput) donutChart {
	c := 2 * math.Pi * donutR
	d := donutChart{C: fmt.Sprintf("%.2f", c)}
	for _, v := range in {
		d.Total += v.Value
	}
	offset := 0.0
	for _, v := range in {
		seg := donutSeg{donutInput: v}
		if d.Total > 0 && v.Value > 0 {
			l := c * float64(v.Value) / float64(d.Total)
			gap := math.Min(3, l/2)
			seg.Dash = fmt.Sprintf("%.2f %.2f", l-gap, c-l+gap)
			seg.Offset = fmt.Sprintf("%.2f", -offset)
			seg.Pct = int(math.Round(100 * float64(v.Value) / float64(d.Total)))
			offset += l
		}
		d.Segs = append(d.Segs, seg)
	}
	return d
}

type ringChart struct {
	Pct        int
	Dash       string
	C          string
	Good, Warn bool
}

func ring(ok, total int) ringChart {
	c := 2 * math.Pi * 34
	r := ringChart{C: fmt.Sprintf("%.2f", c)}
	if total == 0 {
		r.Dash = fmt.Sprintf("0 %.2f", c)
		return r
	}
	r.Pct = 100 * ok / total
	l := c * float64(ok) / float64(total)
	r.Dash = fmt.Sprintf("%.2f %.2f", l, c-l)
	r.Good = r.Pct == 100
	r.Warn = r.Pct < 100
	return r
}

type attacker struct {
	Addr   string
	Alerts int
	Rules  int
	Pct    int // of the busiest address, for the bar
	Width  string
}

// topAttackers ranks source addresses named in alerts.
func topAttackers(list []alert.Stored, n int) []attacker {
	type agg struct {
		alerts int
		rules  map[string]bool
	}
	m := map[string]*agg{}
	for _, a := range list {
		addr := ""
		for _, k := range []string{"src_ip", "client_ip", "c-ip", "rhost", "client"} {
			if v := a.Fields[k]; v != "" {
				addr = strings.TrimPrefix(v, "::ffff:")
				break
			}
		}
		if addr == "" {
			continue
		}
		g := m[addr]
		if g == nil {
			g = &agg{rules: map[string]bool{}}
			m[addr] = g
		}
		g.alerts++
		g.rules[a.RuleID] = true
	}
	var out []attacker
	for addr, g := range m {
		out = append(out, attacker{Addr: addr, Alerts: g.alerts, Rules: len(g.rules)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alerts != out[j].Alerts {
			return out[i].Alerts > out[j].Alerts
		}
		return out[i].Addr < out[j].Addr
	})
	if len(out) > n {
		out = out[:n]
	}
	for i := range out {
		out[i].Pct = 100 * out[i].Alerts / out[0].Alerts
		out[i].Width = fmt.Sprintf("%d", 2+out[i].Pct*198/100)
	}
	return out
}

func max1(a, b int) int {
	if a > b {
		return a
	}
	return b
}
