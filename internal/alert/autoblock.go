package alert

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/clbi/proxmoxsoc/internal/cloudflare"
	"github.com/clbi/proxmoxsoc/internal/waf"
)

// BlockAPI is the part of the WAF that automatic blocks need.
type BlockAPI interface {
	Blocks(ctx context.Context) ([]waf.Block, error)
	Block(ctx context.Context, r waf.BlockRequest) (waf.Block, error)
}

// operatorDays is how long an address that someone has used the web interface
// from is never blocked automatically.
const operatorDays = 30

// Blocker blocks addresses in the WAF for rules that ask for it. It works in
// the background, so that a slow WAF never holds up ingestion. What became of
// each block is kept with the alert.
type Blocker struct {
	Alerts *Store
	// API returns the WAF, or nil when none is connected. Set it before Run.
	API func() BlockAPI
	// Never lists networks that are left alone, besides private addresses,
	// Cloudflare's and those of the operators.
	Never []netip.Prefix
	// NeverNames are host names whose addresses are left alone too. They are
	// looked up before each block, since a home's address can change.
	NeverNames []string
	Audit      func(message string) // may be nil
	Log        *slog.Logger

	queue  chan Stored
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	retry  time.Duration // before the second attempt; doubled after that
}

// NewBlocker returns a Blocker that queues blocks until Run is called.
func NewBlocker(alerts *Store, log *slog.Logger) *Blocker {
	return &Blocker{Alerts: alerts, Log: log, queue: make(chan Stored, 100), retry: 2 * time.Second,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}}
}

// Run blocks what is queued until ctx is done.
func (b *Blocker) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-b.queue:
			b.handle(ctx, a)
		}
	}
}

// queueBlock records that the alert's address is to be blocked. It does not
// wait for the WAF.
func (b *Blocker) queueBlock(ctx context.Context, a Stored) {
	r := AutoBlock{AlertID: a.ID, Target: a.Fields[a.Block.Field], Status: BlockPending, At: time.Now()}
	b.save(ctx, r)
	select {
	case b.queue <- a:
	default:
		r.Status, r.Detail = BlockFailed, "Too many blocks were waiting."
		b.finish(ctx, r)
	}
}

func (b *Blocker) handle(ctx context.Context, a Stored) {
	r := b.block(ctx, a)
	// Saved even if socd is on its way down.
	b.finish(context.WithoutCancel(ctx), r)
}

func (b *Blocker) block(ctx context.Context, a Stored) AutoBlock {
	r := AutoBlock{AlertID: a.ID, Target: a.Fields[a.Block.Field], At: time.Now()}
	end := func(status, detail string) AutoBlock {
		r.Status, r.Detail = status, detail
		return r
	}
	addr, err := netip.ParseAddr(r.Target)
	if err != nil {
		return end(BlockFailed, "The alert has no valid address.")
	}
	network := visitorNetwork(addr)
	r.Target = waf.Block{Network: network}.Target()

	why, err := b.spared(ctx, network)
	if err != nil {
		// Not knowing whose address it is, leave it alone.
		return end(BlockFailed, "socd could not check whether the address is one of yours: "+err.Error())
	}
	if why != "" {
		return end(BlockSkipped, why)
	}
	var api BlockAPI
	if b.API != nil {
		api = b.API()
	}
	if api == nil {
		return end(BlockFailed, "No WAF is connected.")
	}
	delay := b.retry
	for attempt := 1; ; attempt++ {
		r.At = time.Now()
		req := waf.BlockRequest{
			Network: network, ExpiresAt: r.At.Add(time.Duration(a.Block.For)),
			Reason: fmt.Sprintf("socd alert #%d, automatic: %s", a.ID, a.Title),
		}
		status, until, err := place(ctx, api, req)
		if err == nil {
			r.Until = until
			return end(status, "")
		}
		var refused *waf.APIError
		if attempt == 3 || errors.As(err, &refused) && refused.Status < 500 {
			return end(BlockFailed, waf.Explain(err))
		}
		b.Log.Warn("automatic block, trying again", "alert", a.ID, "address", r.Target, "err", err)
		select {
		case <-ctx.Done():
			return end(BlockFailed, "socd was stopped before the WAF had answered.")
		case <-time.After(delay):
		}
		delay *= 2
	}
}

// place blocks what req says, unless a block that lasts at least as long is
// already there: blocking again would replace its end, and cut short what a
// person has decided.
func place(ctx context.Context, api BlockAPI, req waf.BlockRequest) (status string, until time.Time, err error) {
	blocks, err := api.Blocks(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if old := waf.Covering(blocks, req); old != nil && (old.ExpiresAt.IsZero() || !old.ExpiresAt.Before(req.ExpiresAt)) {
		return BlockCovered, old.ExpiresAt, nil
	}
	if _, err := api.Block(ctx, req); err != nil {
		return "", time.Time{}, err
	}
	return BlockPlaced, req.ExpiresAt, nil
}

// spared says why the network must not be blocked automatically, or nothing.
func (b *Blocker) spared(ctx context.Context, network netip.Prefix) (string, error) {
	if !cloudflare.Blockable(network.Addr()) {
		return "It is a private address, or belongs to Cloudflare.", nil
	}
	for _, p := range b.Never {
		if p.Overlaps(network) {
			return "It is on the list of addresses that are never blocked.", nil
		}
	}
	for _, name := range b.NeverNames {
		addrs, err := b.addresses(ctx, name)
		if err != nil {
			return "", err
		}
		for _, a := range addrs {
			if visitorNetwork(a).Overlaps(network) {
				return "It is the address of " + name + ", which is never blocked.", nil
			}
		}
	}
	own, err := b.Alerts.IsOperator(ctx, network, time.Now().AddDate(0, 0, -operatorDays))
	if own {
		return fmt.Sprintf("Someone has been signed in to socd from it in the last %d days.", operatorDays), nil
	}
	return "", err
}

// addresses looks up a name, and tries again if that fails.
func (b *Blocker) addresses(ctx context.Context, name string) ([]netip.Addr, error) {
	delay := b.retry
	for attempt := 1; ; attempt++ {
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := b.lookup(lctx, name)
		cancel()
		if err == nil || attempt == 3 {
			return addrs, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
	}
}

func (b *Blocker) finish(ctx context.Context, r AutoBlock) {
	b.save(ctx, r)
	msg := fmt.Sprintf("waf automatic block %s: %s for alert %d", r.Status, r.Target, r.AlertID)
	if r.Status == BlockPlaced {
		msg += " until " + r.Until.UTC().Format(time.RFC3339)
	}
	if r.Detail != "" {
		msg += ": " + r.Detail
	}
	level := slog.LevelInfo
	if r.Status == BlockFailed {
		level = slog.LevelError
	}
	b.Log.Log(ctx, level, "automatic block", "alert", r.AlertID, "address", r.Target, "status", r.Status, "until", r.Until, "detail", r.Detail)
	if b.Audit != nil {
		b.Audit(msg)
	}
}

func (b *Blocker) save(ctx context.Context, r AutoBlock) {
	if err := b.Alerts.SaveAutoBlock(ctx, r); err != nil {
		b.Log.Error("save automatic block", "alert", r.AlertID, "err", err)
	}
}

// visitorNetwork is what belongs to one visitor: the address for IPv4, and
// the /64 around it for IPv6, where a visitor can change address at will.
func visitorNetwork(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		return cloudflare.Network(a)
	}
	return netip.PrefixFrom(a, a.BitLen())
}

// What became of an automatic block.
const (
	BlockPending = "pending" // the WAF has not answered yet
	BlockPlaced  = "placed"
	BlockCovered = "covered" // it was already blocked for at least as long
	BlockSkipped = "skipped" // the address is one that must not be blocked
	BlockFailed  = "failed"
)

// AutoBlock is what became of the block that an alert's rule asked for.
type AutoBlock struct {
	AlertID int64
	Target  string // address or network
	Status  string
	Detail  string    // why it was skipped or failed
	At      time.Time // when it got this status
	Until   time.Time // when the block ends; zero for covered: until it is removed
}

// SaveAutoBlock stores what became of a block, replacing what was there.
func (s *Store) SaveAutoBlock(ctx context.Context, r AutoBlock) error {
	var until int64
	if !r.Until.IsZero() {
		until = r.Until.UnixNano()
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO auto_blocks(alert_id, target, status, detail, at, until)
		VALUES (?, ?, ?, ?, ?, ?)`, r.AlertID, r.Target, r.Status, r.Detail, r.At.UnixNano(), until)
	return err
}

// AutoBlock returns what became of an alert's automatic block, or nil if its
// rule asked for none.
func (s *Store) AutoBlock(ctx context.Context, alertID int64) (*AutoBlock, error) {
	r := AutoBlock{AlertID: alertID}
	var at, until int64
	err := s.db.QueryRowContext(ctx, `SELECT target, status, detail, at, until FROM auto_blocks WHERE alert_id = ?`, alertID).
		Scan(&r.Target, &r.Status, &r.Detail, &at, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.At = time.Unix(0, at)
	if until != 0 {
		r.Until = time.Unix(0, until)
	}
	return &r, nil
}

// FailPendingBlocks marks the blocks that socd was stopped in the middle of.
// Call it at start.
func (s *Store) FailPendingBlocks(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE auto_blocks SET status = ?, detail = ? WHERE status = ?`,
		BlockFailed, "socd was stopped before the WAF had answered.", BlockPending)
	return err
}

// SawOperator remembers that someone signed in uses the web interface from an
// address, so that it is not blocked automatically.
func (s *Store) SawOperator(ctx context.Context, addr netip.Addr, at time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM operators WHERE seen < ?`, at.AddDate(0, 0, -operatorDays).UnixNano()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO operators(network, seen) VALUES (?, ?)
		ON CONFLICT(network) DO UPDATE SET seen = excluded.seen`, visitorNetwork(addr).String(), at.UnixNano())
	return err
}

// IsOperator reports whether SawOperator was called for an address in the
// visitor's network since a time.
func (s *Store) IsOperator(ctx context.Context, network netip.Prefix, since time.Time) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM operators WHERE network = ? AND seen >= ?`,
		network.String(), since.UnixNano()).Scan(&n)
	return n > 0, err
}
