package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/cloudflare"
	"github.com/clbi/proxmoxsoc/internal/waf"
)

// maxBlockHours bounds what the form can ask for.
const maxBlockHours = 24 * 366

// parseBlockTarget reads an address, or a network such as 203.0.113.0/24.
func parseBlockTarget(v string) (netip.Prefix, bool) {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// unsafeBlock says why the operator should not block the network, or nothing.
func unsafeBlock(network netip.Prefix, operator string) string {
	op, err := netip.ParseAddr(operator)
	switch {
	case network.Contains(netip.IPv4Unspecified()), network.Addr().IsUnspecified(), network.Addr().IsLoopback():
		return "That is not the address of a visitor."
	case err == nil && network.Contains(op.Unmap()):
		if network.IsSingleIP() {
			return "This is the address you are browsing from."
		}
		return "Your own address is in this network."
	}
	return ""
}

// wafAlert is what the alert page shows about the WAF.
type wafAlert struct {
	Address string
	Block   *waf.Block // set while the address is blocked
	Unsafe  string
	Done    string
	Problem string
}

// wafAlertData returns nil if there is no WAF or no address to block. Private
// addresses are included: an infected computer in the own network is also
// worth keeping away from the apps.
func (s *Server) wafAlertData(r *http.Request, a alert.Stored) *wafAlert {
	api, _ := s.wafConn()
	addr, ok := cloudflare.Address(a.Fields)
	if api == nil || !ok || addr.IsLoopback() || addr.IsUnspecified() {
		return nil
	}
	network := netip.PrefixFrom(addr.WithZone(""), addr.BitLen())
	d := &wafAlert{Address: addr.String(), Unsafe: unsafeBlock(network, s.clientIP(r))}
	d.Done, d.Problem = blockNotice(r.URL.Query())
	// The alert must show even if the WAF does not answer.
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	blocks, err := api.Blocks(ctx)
	if err != nil {
		s.cfg.Log.Warn("waf", "err", err)
		d.Problem = waf.Explain(err)
		return d
	}
	if i := slices.IndexFunc(blocks, func(b waf.Block) bool { return b.Network.Contains(network.Addr()) }); i >= 0 {
		d.Block = &blocks[i]
	}
	return d
}

// blockNotice turns the result in the address into text that is made here.
func blockNotice(q url.Values) (done, problem string) {
	switch q.Get("waf") {
	case "blocked":
		done = "The address is blocked."
	case "removed":
		done = "The block has been removed."
	case "gone":
		done = "The block was already gone."
	case "refused":
		problem = "The WAF refused, and nothing was changed. See socd's log."
	case "unknown":
		problem = "The WAF did not confirm the change, so it may or may not have been made. The page shows how it is now."
	case "access":
		problem = "Nothing was changed. " + waf.Explain(&waf.APIError{Code: waf.CodeInsufficientAccess})
	case "proxy":
		problem = "Nothing was changed. " + waf.Explain(&waf.APIError{Code: waf.CodeTrustedProxy})
	}
	return done, problem
}

// blockFailure is the notice for an error from the WAF.
func blockFailure(err error) string {
	var refused *waf.APIError
	switch {
	case !errors.As(err, &refused) || refused.Status >= 500:
		return "unknown"
	case refused.Code == waf.CodeInsufficientAccess:
		return "access"
	case refused.Code == waf.CodeTrustedProxy:
		return "proxy"
	}
	return "refused"
}

func (s *Server) wafBlocksPage(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{}
	data["Done"], data["Problem"] = blockNotice(r.URL.Query())
	s.renderWAFBlocks(w, r, http.StatusOK, data)
}

func (s *Server) renderWAFBlocks(w http.ResponseWriter, r *http.Request, status int, data map[string]any) {
	api, _ := s.wafConn()
	data["Enabled"] = api != nil
	if api != nil {
		blocks, err := api.Blocks(r.Context())
		if err != nil {
			s.cfg.Log.Warn("waf", "err", err)
			data["Problem"], data["Unavailable"] = waf.Explain(err), true
			status = http.StatusBadGateway
		}
		data["Blocks"] = blocks
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	s.render(w, "wafblocks", data)
}

// blockReturn is where the browser goes after a change: back to the alert it
// was made from, or to the list.
func blockReturn(r *http.Request, result string) string {
	if id, err := strconv.ParseInt(r.PostFormValue("alert"), 10, 64); err == nil {
		return fmt.Sprintf("/alerts/%d?waf=%s#waf", id, result)
	}
	return "/waf/blocks?waf=" + result
}

// wafBlock blocks the address in the form, or the one in the alert that the
// form names.
func (s *Server) wafBlock(w http.ResponseWriter, r *http.Request) {
	api, _ := s.wafConn()
	if api == nil {
		http.Error(w, "the WAF is not connected", http.StatusConflict)
		return
	}
	hours, err := strconv.Atoi(r.PostFormValue("hours"))
	if err != nil || hours < 0 || hours > maxBlockHours {
		http.Error(w, "bad period", http.StatusBadRequest)
		return
	}
	target, reason := r.PostFormValue("address"), strings.TrimSpace(r.PostFormValue("reason"))
	fromAlert := r.PostFormValue("alert") != ""
	if fromAlert {
		// The address comes from the stored alert, not from the form.
		id, err := strconv.ParseInt(r.PostFormValue("alert"), 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		a, err := s.cfg.Alerts.Get(r.Context(), id)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		addr, ok := cloudflare.Address(a.Fields)
		if !ok {
			http.Error(w, "the alert has no address", http.StatusBadRequest)
			return
		}
		target, reason = addr.WithZone("").String(), fmt.Sprintf("socd alert #%d: %s", id, a.Title)
	}
	ip := s.clientIP(r)
	who, _ := s.auth.session(r, s.cfg.now())
	network, ok := parseBlockTarget(target)
	problem := "Write an IP address, or a network such as 203.0.113.0/24."
	if ok {
		problem = unsafeBlock(network, ip)
	}
	if problem != "" {
		if fromAlert {
			http.Error(w, problem, http.StatusConflict)
			return
		}
		s.renderWAFBlocks(w, r, http.StatusBadRequest, map[string]any{"Problem": "Not blocked. " + problem, "FormAddress": target, "FormReason": reason})
		return
	}
	if who != "" {
		reason = strings.TrimSpace(reason + " (" + who + ")")
	}
	var expires time.Time
	if hours > 0 {
		expires = s.cfg.now().Add(time.Duration(hours) * time.Hour)
	}
	// Followed to its end even if the browser goes away, so that the log says
	// what happened.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	if _, err := api.Block(ctx, network, reason, expires); err != nil {
		s.cfg.Log.Error("waf block", "address", network, "err", err)
		s.auditMessage(ip, fmt.Sprintf("waf block failed: %s from %s: %v", network, ip, err))
		http.Redirect(w, r, blockReturn(r, blockFailure(err)), http.StatusSeeOther)
		return
	}
	s.cfg.Log.Info("waf address blocked", "address", network, "hours", hours, "remote", ip, "who", who)
	s.auditMessage(ip, fmt.Sprintf("waf address blocked: %s for %d hours (0 is until removed) from %s by %q: %q", network, hours, ip, who, truncate(reason, 300)))
	http.Redirect(w, r, blockReturn(r, "blocked"), http.StatusSeeOther)
}

func (s *Server) wafUnblock(w http.ResponseWriter, r *http.Request) {
	api, _ := s.wafConn()
	if api == nil {
		http.Error(w, "the WAF is not connected", http.StatusConflict)
		return
	}
	ip := s.clientIP(r)
	who, _ := s.auth.session(r, s.cfg.now())
	id := r.PathValue("bid")
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	b, err := api.Unblock(ctx, id)
	if err != nil {
		result := blockFailure(err)
		var refused *waf.APIError
		if errors.As(err, &refused) && refused.Code == waf.CodeNotFound {
			result = "gone" // it expired, or someone else removed it
		} else {
			s.cfg.Log.Error("waf unblock", "block", id, "err", err)
			s.auditMessage(ip, fmt.Sprintf("waf unblock failed: %q from %s: %v", id, ip, err))
		}
		http.Redirect(w, r, blockReturn(r, result), http.StatusSeeOther)
		return
	}
	s.cfg.Log.Info("waf address unblocked", "address", b.Network, "remote", ip, "who", who)
	s.auditMessage(ip, fmt.Sprintf("waf address unblocked: %s from %s by %q", b.Network, ip, who))
	http.Redirect(w, r, blockReturn(r, "removed"), http.StatusSeeOther)
}
