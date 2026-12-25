package web

import (
	"context"
	"sync"
	"time"

	"github.com/clbi/proxmoxsoc/internal/advice"
	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/cloudflare"
	"github.com/clbi/proxmoxsoc/internal/waf"
)

// wafLogApp is the syslog app name of SelfImprovingWAF.
const wafLogApp = "waf"

// wafLogWait is how long a page waits for the log. The first reading after a
// start goes through a week of events, and continues without the page.
const wafLogWait = 2 * time.Second

// wafLog keeps a summary of the WAF's log, so that a page view reads only the
// events added since the last.
type wafLog struct {
	log advice.Log

	mu      sync.Mutex
	running chan struct{} // closed when the reading in progress ends
	read    bool          // all of it has been read at least once

	upTo map[string]int64 // highest event id read, per day; only used by the reader
}

// wafView returns what the WAF's log says. It returns nil and true while the
// log is being read for the first time.
func (s *Server) wafView(ctx context.Context) (view *advice.View, reading bool) {
	l := &s.wafLog
	l.mu.Lock()
	done := l.running
	if done == nil {
		done = make(chan struct{})
		l.running = done
		go func() {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
			defer cancel()
			err := s.readWAFLog(rctx)
			if err != nil {
				s.cfg.Log.Error("read the WAF's log", "err", err)
			}
			l.mu.Lock()
			l.read, l.running = l.read || err == nil, nil
			l.mu.Unlock()
			close(done)
		}()
	}
	l.mu.Unlock()

	wait := time.NewTimer(wafLogWait)
	defer wait.Stop()
	select {
	case <-done:
	case <-wait.C:
		reading = true
	case <-ctx.Done():
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.read {
		return nil, reading
	}
	return l.log.View(), false
}

func (s *Server) readWAFLog(ctx context.Context) error {
	l := &s.wafLog
	oldest := s.cfg.now().UTC().AddDate(0, 0, 1-advice.Days).Format(time.DateOnly)
	days, err := s.cfg.Events.Days()
	if err != nil {
		return err
	}
	l.log.Forget(oldest)
	upTo := map[string]int64{}
	for _, day := range days {
		if day >= oldest {
			upTo[day] = l.upTo[day]
		}
	}
	l.upTo = upTo
	for day := range upTo {
		upTo[day], err = s.cfg.Events.NewAppMessages(ctx, day, wafLogApp, upTo[day], func(received time.Time, msg string) {
			l.log.Add(day, received, msg)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// wafAdviceFor returns the log if the alert has something to give advice on.
func (s *Server) wafAdviceFor(ctx context.Context, a alert.Stored) (*advice.View, bool) {
	_, hasAddr := cloudflare.Address(a.Fields)
	_, _, hasPath := cloudflare.ProbedPath(a.Fields)
	if api, _ := s.wafConn(); api == nil || !hasAddr && !hasPath {
		return nil, false
	}
	return s.wafView(ctx)
}

// targetAdvice says what the log knows about something to block. log can be
// nil.
func (s *Server) targetAdvice(ctx context.Context, log *advice.View, r waf.BlockRequest) *advice.Advice {
	if r.PathPrefix != "" {
		if log == nil {
			return nil
		}
		return log.Path(r.App, r.PathPrefix)
	}
	addr := r.Network.Addr()
	own := r.Network
	if own.IsSingleIP() && addr.Is6() {
		own = cloudflare.Network(addr) // operators are remembered by network
	}
	since := s.cfg.now().AddDate(0, 0, -alert.OperatorDays)
	if is, err := s.cfg.Alerts.IsOperator(ctx, own, since); err != nil {
		s.cfg.Log.Error("operator's address", "err", err)
	} else if is {
		return &advice.Advice{Level: advice.Careful, Text: "Someone has been signed in to socd from it lately, so it is probably one of your own."}
	}
	switch {
	case log == nil:
		return nil
	case r.Network.IsSingleIP():
		return log.Address(addr)
	}
	return log.Network(r.Network)
}

func (s *Server) cloudflareAdvice(ctx context.Context, log *advice.View, sg cloudflare.Suggestion) *advice.Advice {
	if sg.Kind == cloudflare.KindCustomRule {
		if log == nil {
			return nil
		}
		return log.Path("", sg.Prefix) // the rule covers every app in the zone
	}
	if sg.Mode != "block" {
		return nil // the milder choice; the advice is on the one to block
	}
	network, ok := parseBlockTarget(sg.Value)
	if !ok {
		return nil
	}
	return s.targetAdvice(ctx, log, waf.BlockRequest{Network: network})
}
