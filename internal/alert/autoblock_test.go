package alert

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/rules"
	"github.com/clbi/proxmoxsoc/internal/waf"
)

type fakeAPI struct {
	blocks []waf.Block
	errs   []error // for the first calls to Block
	calls  int
}

func (f *fakeAPI) Blocks(context.Context) ([]waf.Block, error) { return f.blocks, nil }

func (f *fakeAPI) Block(_ context.Context, r waf.BlockRequest) (waf.Block, error) {
	f.calls++
	if f.calls <= len(f.errs) {
		return waf.Block{}, f.errs[f.calls-1]
	}
	b := waf.Block{Network: r.Network, Reason: r.Reason, ExpiresAt: r.ExpiresAt}
	f.blocks = append(f.blocks, b)
	return b, nil
}

type noEvents struct{}

func (noEvents) Insert(context.Context, []event.Event) error { return nil }

func TestAutoBlock(t *testing.T) {
	ctx := context.Background()
	down := errors.New("connection refused")
	in := func(d time.Duration) time.Time { return time.Now().Add(d) }
	for _, tc := range []struct {
		name   string
		addr   string
		api    *fakeAPI
		status string
		detail string
		target string // what is blocked, if anything new is
	}{
		{name: "blocked", addr: "198.51.100.4", api: &fakeAPI{}, status: BlockPlaced, target: "198.51.100.4"},
		{name: "ipv6 visitor", addr: "2a01:1234:5:6::9", api: &fakeAPI{}, status: BlockPlaced, target: "2a01:1234:5:6::/64"},
		{name: "retried", addr: "198.51.100.4", api: &fakeAPI{errs: []error{down, down}}, status: BlockPlaced, target: "198.51.100.4"},
		{name: "never answers", addr: "198.51.100.4", api: &fakeAPI{errs: []error{down, down, down}}, status: BlockFailed, detail: "connection refused"},
		{name: "refused", addr: "198.51.100.4", api: &fakeAPI{errs: []error{&waf.APIError{Status: 403, Code: waf.CodeInsufficientAccess}}}, status: BlockFailed, detail: "may only read"},
		{name: "no waf", addr: "198.51.100.4", status: BlockFailed, detail: "No WAF"},
		{name: "not an address", addr: "x", api: &fakeAPI{}, status: BlockFailed, detail: "no valid address"},
		{name: "private", addr: "192.168.1.5", api: &fakeAPI{}, status: BlockSkipped, detail: "private"},
		{name: "cloudflare", addr: "172.68.1.1", api: &fakeAPI{}, status: BlockSkipped, detail: "Cloudflare"},
		{name: "on the list", addr: "192.0.2.77", api: &fakeAPI{}, status: BlockSkipped, detail: "never blocked"},
		{name: "operator", addr: "203.0.113.9", api: &fakeAPI{}, status: BlockSkipped, detail: "signed in"},
		{name: "operator's ipv6 network", addr: "2a01:aaaa:0:1::2", api: &fakeAPI{}, status: BlockSkipped, detail: "signed in"},
		{name: "operator long ago", addr: "203.0.113.8", api: &fakeAPI{}, status: BlockPlaced, target: "203.0.113.8"},
		{name: "blocked for good", addr: "198.51.100.4", status: BlockCovered,
			api: &fakeAPI{blocks: []waf.Block{{Network: netip.MustParsePrefix("198.51.100.0/24")}}}},
		{name: "blocked for longer", addr: "198.51.100.4", status: BlockCovered,
			api: &fakeAPI{blocks: []waf.Block{{Network: netip.MustParsePrefix("198.51.100.4/32"), ExpiresAt: in(24 * time.Hour)}}}},
		{name: "block about to end", addr: "198.51.100.4", status: BlockPlaced, target: "198.51.100.4",
			api: &fakeAPI{blocks: []waf.Block{{Network: netip.MustParsePrefix("198.51.100.4/32"), ExpiresAt: in(time.Minute)}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alerts, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer alerts.Close()
			alerts.SawOperator(ctx, netip.MustParseAddr("203.0.113.8"), in(-40*24*time.Hour))
			alerts.SawOperator(ctx, netip.MustParseAddr("203.0.113.9"), in(-20*24*time.Hour))
			alerts.SawOperator(ctx, netip.MustParseAddr("2a01:aaaa:0:1::1"), time.Now())
			b := NewBlocker(alerts, quiet)
			b.retry = time.Millisecond
			b.Never = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			var audit []string
			b.Audit = func(m string) { audit = append(audit, m) }
			before := 0
			if tc.api != nil {
				b.API = func() BlockAPI { return tc.api }
				before = len(tc.api.blocks)
			}

			d := &Detector{Events: noEvents{}, Alerts: alerts, Blocks: b, Log: quiet}
			d.SetRules([]*rules.Rule{scanRule(t)})
			start := time.Now()
			for i := range 3 {
				d.Insert(ctx, []event.Event{{App: "waf", Received: start.Add(time.Duration(i)), Message: "404 " + tc.addr}})
			}
			if r, err := alerts.AutoBlock(ctx, 1); err != nil || r == nil || r.Status != BlockPending {
				t.Fatalf("before the WAF is asked: %+v, %v", r, err)
			}
			b.handle(ctx, <-b.queue)

			r, err := alerts.AutoBlock(ctx, 1)
			if err != nil || r.Status != tc.status || !strings.Contains(r.Detail, tc.detail) || (tc.detail == "") != (r.Detail == "") {
				t.Fatalf("got %+v, %v", r, err)
			}
			if len(audit) != 1 || !strings.HasPrefix(audit[0], "waf automatic block "+tc.status+": ") {
				t.Errorf("audit = %q", audit)
			}
			if tc.api == nil {
				return
			}
			if tc.target == "" {
				if len(tc.api.blocks) != before {
					t.Errorf("blocked %+v", tc.api.blocks)
				}
				return
			}
			got := tc.api.blocks[len(tc.api.blocks)-1]
			if got.Target() != tc.target || r.Target != tc.target || !strings.Contains(got.Reason, "socd alert #1, automatic: Scan") {
				t.Errorf("blocked %+v, alert says %+v", got, r)
			}
			if left := got.ExpiresAt.Sub(start); left < time.Hour || left > time.Hour+time.Minute || !got.ExpiresAt.Equal(r.Until) {
				t.Errorf("ends after %v, alert says %v", left, r.Until)
			}
		})
	}
}

func TestNeverBlockName(t *testing.T) {
	ctx := context.Background()
	alerts, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer alerts.Close()
	api := &fakeAPI{}
	b := NewBlocker(alerts, quiet)
	b.retry, b.API, b.NeverNames = time.Millisecond, func() BlockAPI { return api }, []string{"home.example.com"}
	home, fails := "203.0.113.5", 0
	b.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if fails > 0 {
			fails--
			return nil, errors.New("no such host")
		}
		// As the resolver may return IPv4 addresses.
		return []netip.Addr{netip.MustParseAddr("2a01:1234:5:6::1"), netip.MustParseAddr("::ffff:" + home)}, nil
	}
	try := func(addr string) AutoBlock {
		return b.block(ctx, Stored{ID: 1, Alert: rules.Alert{Fields: map[string]string{"ip": addr},
			Block: &rules.Block{Field: "ip", For: rules.Duration(time.Hour)}}})
	}
	for _, addr := range []string{home, "2a01:1234:5:6::99"} {
		if r := try(addr); r.Status != BlockSkipped || !strings.Contains(r.Detail, "home.example.com") {
			t.Errorf("%s: %+v", addr, r)
		}
	}
	fails = 3
	if r := try("203.0.113.6"); r.Status != BlockFailed || !strings.Contains(r.Detail, "no such host") || len(api.blocks) != 0 {
		t.Errorf("name not found: %+v", r)
	}
	fails = 2
	if r := try("203.0.113.6"); r.Status != BlockPlaced {
		t.Errorf("found on the third try: %+v", r)
	}
	home = "203.0.113.7" // the address changes while socd runs
	if r := try("203.0.113.7"); r.Status != BlockSkipped {
		t.Errorf("new address: %+v", r)
	}
	if r := try("203.0.113.5"); r.Status != BlockPlaced {
		t.Errorf("old address: %+v", r)
	}
}

func scanRule(t *testing.T) *rules.Rule {
	t.Helper()
	return loadRule(t, `
id: scan
title: "Scan from {{client_ip}}"
severity: medium
where: {app: waf}
regex: {message: '^404 (?P<client_ip>\S+)$'}
threshold: {count: 3, window: 5m, group_by: [client_ip]}
suppress: 1h
block: {field: client_ip, for: 1h}
`)
}

// A rule without block must never lead to one.
func TestAutoBlockOnlyWhenAsked(t *testing.T) {
	alerts, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer alerts.Close()
	d := &Detector{Events: noEvents{}, Alerts: alerts, Blocks: NewBlocker(alerts, quiet), Log: quiet}
	r := scanRule(t)
	r.Block = nil
	d.SetRules([]*rules.Rule{r})
	for range 3 {
		d.Insert(context.Background(), []event.Event{{App: "waf", Received: time.Now(), Message: "404 198.51.100.4"}})
	}
	if list, _ := alerts.List(context.Background(), Query{}); len(list) != 1 {
		t.Fatalf("%d alerts", len(list))
	}
	if r, _ := alerts.AutoBlock(context.Background(), 1); r != nil || len(d.Blocks.queue) != 0 {
		t.Errorf("block = %+v", r)
	}
}

func TestAutoBlockQueueFull(t *testing.T) {
	ctx := context.Background()
	alerts, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer alerts.Close()
	d := &Detector{Events: noEvents{}, Alerts: alerts, Blocks: NewBlocker(alerts, quiet), Log: quiet}
	d.SetRules([]*rules.Rule{scanRule(t)})
	n := cap(d.Blocks.queue) + 1
	for i := range n * 3 {
		d.Insert(ctx, []event.Event{{App: "waf", Received: time.Now(), Message: fmt.Sprintf("404 198.51.100.%d", i/3)}})
	}
	if r, _ := alerts.AutoBlock(ctx, int64(n)); r == nil || r.Status != BlockFailed {
		t.Errorf("one too many: %+v", r)
	}
	// socd is stopped here, with the rest waiting.
	if err := alerts.FailPendingBlocks(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ := alerts.AutoBlock(ctx, 1); r.Status != BlockFailed || !strings.Contains(r.Detail, "stopped") {
		t.Errorf("after a restart: %+v", r)
	}
}

func loadRule(t *testing.T, src string) *rules.Rule {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rule.yml")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := rules.LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return rs[0]
}
