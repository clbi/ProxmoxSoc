package web

import (
	"cmp"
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
	Enabled     bool
	Unavailable bool // the WAF does not answer, so nothing can be blocked
	Targets     []wafTarget
	Done        string
	Problem     string
}

// wafTarget is something in an alert that the WAF can block: a network or a
// path.
type wafTarget struct {
	waf.BlockRequest
	Scope  string // names the target in the form: address, network or path
	Title  string
	Detail string
	Block  *waf.Block // set while the whole target is blocked
	Unsafe string
	InUse  *pathInUse // set when the operator has to confirm
}

// pathInUse is the WAF's answer that visitors use a path, and for how long the
// operator wanted to block it.
type pathInUse struct {
	Message string
	Hours   int
}

// Target is the target the way waf.Block.Target writes it.
func (t wafTarget) Target() string {
	return waf.Block{Network: t.Network, PathPrefix: t.PathPrefix}.Target()
}

// wafAddressTargets returns the address in an alert, and the network around it
// if it is a public one. Private addresses are included: an infected computer
// in the own network is also worth keeping away from the apps, but not
// everything else in that network.
func wafAddressTargets(fields map[string]string, operator string) []wafTarget {
	addr, ok := cloudflare.Address(fields)
	if !ok || addr.IsLoopback() || addr.IsUnspecified() {
		return nil
	}
	addr = addr.WithZone("")
	targets := []wafTarget{{
		Scope: "address", Title: "Block " + addr.String(),
		Detail:       "Refuse every request from the address, in all apps behind the WAF.",
		BlockRequest: waf.BlockRequest{Network: netip.PrefixFrom(addr, addr.BitLen())},
	}}
	if cloudflare.Blockable(addr) {
		network := cloudflare.Network(addr)
		targets = append(targets, wafTarget{
			Scope: "network", Title: "Block the network " + network.String(),
			Detail:       "Refuse every request from the whole network, in all apps behind the WAF. Hits more than the attacker; use it when the attack comes from several neighbouring addresses.",
			BlockRequest: waf.BlockRequest{Network: network},
		})
	}
	for i := range targets {
		targets[i].Unsafe = unsafeBlock(targets[i].Network, operator)
	}
	return targets
}

// minPathPrefix is how many characters besides / the WAF asks for.
const minPathPrefix = 3

// wafPath returns the host name and the start of the path in an alert, if the
// WAF could block it.
func wafPath(fields map[string]string) (host, prefix string, ok bool) {
	host, prefix, ok = cloudflare.ProbedPath(fields)
	return host, strings.ToLower(prefix), ok && len(prefix) > minPathPrefix
}

// wafPathTarget blocks a path in one app. app is empty if it is not known.
func wafPathTarget(host, prefix, app string) wafTarget {
	return wafTarget{
		Scope: "path", Title: "Block " + prefix + " in " + cmp.Or(app, "the app"),
		Detail:       "Refuse every request to " + host + " and the app's other names whose path starts with " + prefix + ", whoever sends it.",
		BlockRequest: waf.BlockRequest{PathPrefix: prefix, App: app},
	}
}

// appFor returns the app that the WAF sends a host name to, or nothing. An
// exact name wins over *.example.com, which stands for one label.
func appFor(apps []waf.App, host string) string {
	_, parent, _ := strings.Cut(host, ".")
	for _, name := range []string{host, "*." + parent} {
		for _, a := range apps {
			if slices.Contains(a.Domains, name) {
				return a.Name
			}
		}
	}
	return ""
}

// covering returns the block that covers most narrowly all of what r would
// block, or nil.
func covering(blocks []waf.Block, r waf.BlockRequest) *waf.Block {
	var found *waf.Block
	for i, b := range blocks {
		if r.PathPrefix != "" {
			if b.PathPrefix != "" && strings.HasPrefix(r.PathPrefix, b.PathPrefix) && (b.App == "" || b.App == r.App) &&
				(found == nil || len(b.PathPrefix) > len(found.PathPrefix)) {
				found = &blocks[i]
			}
		} else if b.PathPrefix == "" && b.Network.Bits() <= r.Network.Bits() && b.Network.Contains(r.Network.Addr()) &&
			(found == nil || b.Network.Bits() > found.Network.Bits()) {
			found = &blocks[i]
		}
	}
	return found
}

// wafAlertData returns nil if there is nothing in the alert to block.
func (s *Server) wafAlertData(r *http.Request, a alert.Stored) *wafAlert {
	api, _ := s.wafConn()
	d := &wafAlert{Enabled: api != nil, Targets: wafAddressTargets(a.Fields, s.clientIP(r))}
	host, prefix, hasPath := wafPath(a.Fields)
	if api == nil {
		if hasPath {
			d.Targets = append(d.Targets, wafPathTarget(host, prefix, ""))
		}
		if d.Targets == nil {
			return nil
		}
		return d
	}
	if d.Targets == nil && !hasPath {
		return nil
	}
	d.Done, d.Problem = blockNotice(r.URL.Query())
	// The alert must show even if the WAF does not answer.
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	blocks, err := api.Blocks(ctx)
	if err == nil && hasPath {
		var st waf.Status
		if st, err = api.Status(ctx); err == nil {
			if app := appFor(st.Apps, host); app != "" {
				d.Targets = append(d.Targets, wafPathTarget(host, prefix, app))
			} else if d.Targets == nil {
				return nil // the host is not behind the WAF
			}
		}
	}
	if err != nil {
		s.cfg.Log.Warn("waf", "err", err)
		d.Problem, d.Unavailable = waf.Explain(err), true
		return d
	}
	for i := range d.Targets {
		d.Targets[i].Block = covering(blocks, d.Targets[i].BlockRequest)
	}
	return d
}

// wafAlertTarget finds what the form on an alert asks to block. The target
// itself comes from the stored alert. It returns nil if the alert has none.
func (s *Server) wafAlertTarget(ctx context.Context, api WAFAPI, a alert.Stored, scope, operator string) (*wafTarget, error) {
	if scope == "path" {
		host, prefix, ok := wafPath(a.Fields)
		if !ok {
			return nil, nil
		}
		st, err := api.Status(ctx)
		if err != nil {
			return nil, err
		}
		app := appFor(st.Apps, host)
		if app == "" {
			return nil, nil
		}
		t := wafPathTarget(host, prefix, app)
		return &t, nil
	}
	for _, t := range wafAddressTargets(a.Fields, operator) {
		if t.Scope == scope {
			return &t, nil
		}
	}
	return nil, nil
}

// blockNotice turns the result in the address into text that is made here.
func blockNotice(q url.Values) (done, problem string) {
	switch q.Get("waf") {
	case "blocked":
		done = "Blocked in the WAF."
	case "removed":
		done = "The block has been removed."
	case "gone":
		done = "The block was already gone."
	case "refused":
		problem = "The WAF refused, and nothing was changed. See socd's log."
	case "failed":
		problem = "Nothing was changed, because the WAF did not answer as it should. Try again."
	case "nopaths":
		problem = "Nothing was changed. The WAF is probably too old to block paths: build it from commit b4edce5 or later."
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

// describeBlock is for the log: what kind of target it is, and which.
func describeBlock(network netip.Prefix, path, app string) (kind, target string) {
	if path == "" {
		return "address", network.String()
	}
	return "path", path + " in " + cmp.Or(app, "all apps")
}

// wafBlock blocks the address in the form, or what the form names in an alert.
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
	ip := s.clientIP(r)
	who, _ := s.auth.session(r, s.cfg.now())
	// Followed to its end even if the browser goes away, so that the log says
	// what happened.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()

	var req waf.BlockRequest
	var from alert.Stored
	fromAlert := r.PostFormValue("alert") != ""
	if fromAlert {
		id, err := strconv.ParseInt(r.PostFormValue("alert"), 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if from, err = s.cfg.Alerts.Get(ctx, id); err != nil {
			http.NotFound(w, r)
			return
		}
		t, err := s.wafAlertTarget(ctx, api, from, cmp.Or(r.PostFormValue("scope"), "address"), ip)
		switch {
		case err != nil:
			s.cfg.Log.Warn("waf", "err", err)
			http.Redirect(w, r, blockReturn(r, "failed"), http.StatusSeeOther)
			return
		case t == nil:
			http.Error(w, "the alert has nothing like that to block in the WAF", http.StatusBadRequest)
			return
		case t.Unsafe != "":
			http.Error(w, t.Unsafe, http.StatusConflict)
			return
		}
		req = t.BlockRequest
		req.Force = t.Scope == "path" && r.PostFormValue("force") == "1"
		req.Reason = fmt.Sprintf("socd alert #%d: %s", id, from.Title)
	} else {
		target := r.PostFormValue("address")
		req.Reason = strings.TrimSpace(r.PostFormValue("reason"))
		var ok bool
		problem := "Write an IP address, or a network such as 203.0.113.0/24."
		if req.Network, ok = parseBlockTarget(target); ok {
			problem = unsafeBlock(req.Network, ip)
		}
		if problem != "" {
			s.renderWAFBlocks(w, r, http.StatusBadRequest, map[string]any{"Problem": "Not blocked. " + problem, "FormAddress": target, "FormReason": req.Reason})
			return
		}
	}
	if who != "" {
		req.Reason = strings.TrimSpace(req.Reason + " (" + who + ")")
	}
	if hours > 0 {
		req.ExpiresAt = s.cfg.now().Add(time.Duration(hours) * time.Hour)
	}
	kind, target := describeBlock(req.Network, req.PathPrefix, req.App)
	if _, err := api.Block(ctx, req); err != nil {
		var refused *waf.APIError
		if fromAlert && errors.As(err, &refused) && refused.Code == waf.CodePathInUse {
			// Shown at once and not after a redirect, since the question names
			// what the visitors use.
			s.renderAlert(w, r, http.StatusConflict, from, &pathInUse{Message: refused.Message, Hours: hours})
			return
		}
		s.cfg.Log.Error("waf block", kind, target, "err", err)
		s.auditMessage(ip, fmt.Sprintf("waf block failed: %s from %s: %v", target, ip, err))
		result := blockFailure(err)
		if req.PathPrefix != "" && errors.As(err, &refused) && refused.Code == waf.CodeInvalidBody {
			result = "nopaths"
		}
		http.Redirect(w, r, blockReturn(r, result), http.StatusSeeOther)
		return
	}
	s.cfg.Log.Info("waf "+kind+" blocked", kind, target, "hours", hours, "force", req.Force, "remote", ip, "who", who)
	s.auditMessage(ip, fmt.Sprintf("waf %s blocked: %s for %d hours (0 is until removed) from %s by %q: %q", kind, target, hours, ip, who, truncate(req.Reason, 300)))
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
	kind, target := describeBlock(b.Network, b.PathPrefix, b.App)
	s.cfg.Log.Info("waf "+kind+" unblocked", kind, target, "remote", ip, "who", who)
	s.auditMessage(ip, fmt.Sprintf("waf %s unblocked: %s from %s by %q", kind, target, ip, who))
	http.Redirect(w, r, blockReturn(r, "removed"), http.StatusSeeOther)
}
