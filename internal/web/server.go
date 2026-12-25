// Package web serves socd's web interface: dashboard, alerts, rules and
// search. It is meant for the local network only, behind TLS and a
// password, passkey or OpenID Connect sign-in.
package web

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/cloudflare"
	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/geo"
	"github.com/clbi/proxmoxsoc/internal/rules"
	"github.com/clbi/proxmoxsoc/internal/store"
	"github.com/clbi/proxmoxsoc/internal/waf"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Config wires the web interface to the rest of socd.
type Config struct {
	Events       *store.Store
	Alerts       *alert.Store
	Rules        func() []*rules.Rule // current rule set
	PasswordFile string               // bcrypt hash, see HashPassword
	// Origin is the address users browse to, such as
	// https://socd.example.com. Passkeys are bound to its host name and are
	// off when it is empty.
	Origin string
	// PasskeyFile stores registered passkeys; socd must be able to write it.
	PasskeyFile string
	// DisablePasswordLogin turns off the password form while at least one
	// passkey is registered.
	DisablePasswordLogin bool
	// OIDC, when set, adds sign-in through an OpenID Connect provider.
	OIDC *OIDC
	// TrustedProxies are reverse proxies (such as Caddy) whose
	// X-Forwarded-For header gives the client's address.
	TrustedProxies []netip.Prefix
	Log            *slog.Logger
	// AuditEvent, when set, receives an event for each login attempt so
	// rules can watch the interface itself.
	AuditEvent func(event.Event)
	// SilentAfter marks a source as silent on the dashboard when it has
	// sent nothing for this long (default 1h).
	SilentAfter time.Duration
	// CloudflareFile holds the Cloudflare API token and account id, which
	// the operator sets on the settings page. socd must be able to write it.
	// With no token the alert page shows suggestions but cannot push them.
	CloudflareFile string
	// CloudflareClient makes the API client (default: cloudflare.New).
	CloudflareClient func(cloudflare.Config) CloudflareAPI
	// WAFFile holds the address, token and certificate of a SelfImprovingWAF,
	// which the operator sets on the settings page. socd must be able to
	// write it.
	WAFFile string
	// WAFClient makes the API client (default: waf.New).
	WAFClient func(waf.Config) WAFAPI
	// Geo places addresses on the world map (nil: the map is empty).
	Geo geo.Locator
	// HomeLon and HomeLat are where attack arcs on the map end.
	HomeLon, HomeLat float64
	now              func() time.Time
}

// Server is the web interface.
type Server struct {
	cfg      Config
	auth     *auth
	passkeys *passkeys     // nil when Origin is unset
	oidc     *oidcProvider // nil when OIDC is unset
	cf       cfState
	waf      wafState
	seen     seenOperators
	traffic  trafficCache
	wafLog   wafLog
	tpl      map[string]*template.Template
	mux      *http.ServeMux
}

// New returns a Server. It fails if the password file does not exist, so
// the interface is never served without a password.
func New(cfg Config) (*Server, error) {
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.SilentAfter == 0 {
		cfg.SilentAfter = time.Hour
	}
	if cfg.HomeLon == 0 && cfg.HomeLat == 0 {
		cfg.HomeLon, cfg.HomeLat = 18.07, 59.33 // Stockholm
	}
	a, err := newAuth(cfg.PasswordFile)
	if err != nil {
		return nil, fmt.Errorf("web: password file: %w (create it with: socd web-passwd)", err)
	}
	s := &Server{cfg: cfg, auth: a, tpl: map[string]*template.Template{}, mux: http.NewServeMux()}
	if cfg.Origin != "" {
		if cfg.PasskeyFile == "" {
			return nil, fmt.Errorf("web: Origin is set but PasskeyFile is empty")
		}
		if s.passkeys, err = newPasskeys(cfg.Origin, cfg.PasskeyFile); err != nil {
			return nil, err
		}
	}
	if cfg.OIDC != nil {
		if s.oidc, err = newOIDC(*cfg.OIDC); err != nil {
			return nil, err
		}
	}
	if cfg.CloudflareClient == nil {
		s.cfg.CloudflareClient = newCloudflareClient
	}
	if err := s.loadCloudflare(); err != nil {
		return nil, err
	}
	if cfg.WAFClient == nil {
		s.cfg.WAFClient = newWAFClient
	}
	s.loadWAF()
	if err := s.parseTemplates(); err != nil {
		return nil, err
	}
	static, _ := fs.Sub(staticFS, "static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	s.mux.HandleFunc("GET /login", s.loginPage)
	s.mux.HandleFunc("POST /login", s.login)
	s.mux.HandleFunc("POST /logout", s.logout)
	if s.oidc != nil {
		s.mux.HandleFunc("GET /oidc/login", s.oidcLogin)
		s.mux.HandleFunc("GET "+oidcCallback, s.oidcFinish)
	}
	s.mux.Handle("GET /passkeys", s.private(s.passkeysPage))
	if s.passkeys != nil {
		s.mux.HandleFunc("POST /passkeys/login/begin", s.loginBegin)
		s.mux.HandleFunc("POST /passkeys/login/finish", s.loginFinish)
		s.mux.Handle("POST /passkeys/register/begin", s.private(s.registerBegin))
		s.mux.Handle("POST /passkeys/register/finish", s.private(s.registerFinish))
		s.mux.Handle("POST /passkeys/remove", s.private(s.passkeyRemove))
	}
	s.mux.Handle("GET /{$}", s.private(s.dashboard))
	s.mux.Handle("GET /alerts", s.private(s.alerts))
	s.mux.Handle("GET /alerts/{id}", s.private(s.alertDetail))
	s.mux.Handle("POST /alerts/ack-all", s.private(s.alertAckAll))
	s.mux.Handle("POST /alerts/{id}/status", s.private(s.alertStatus))
	s.mux.Handle("POST /alerts/{id}/cloudflare", s.private(s.cloudflarePush))
	s.mux.Handle("POST /alerts/{id}/cloudflare/{rid}/remove", s.private(s.cloudflareRemove))
	s.mux.Handle("GET /settings/cloudflare", s.private(s.cloudflareSettings))
	s.mux.Handle("POST /settings/cloudflare", s.private(s.cloudflareSave))
	s.mux.Handle("GET /waf", s.private(s.wafPage))
	s.mux.Handle("POST /waf/decide", s.private(s.wafDecideRules))
	s.mux.Handle("GET /waf/blocks", s.private(s.wafBlocksPage))
	s.mux.Handle("POST /waf/blocks", s.private(s.wafBlock))
	s.mux.Handle("POST /waf/blocks/{bid}/remove", s.private(s.wafUnblock))
	s.mux.Handle("GET /settings/waf", s.private(s.wafSettings))
	s.mux.Handle("POST /settings/waf", s.private(s.wafSave))
	s.mux.Handle("GET /rules", s.private(s.rulesPage))
	s.mux.Handle("GET /rules/{id}", s.private(s.ruleDetail))
	s.mux.Handle("POST /rules/{id}/mute", s.private(s.ruleMute))
	s.mux.Handle("GET /search", s.private(s.search))
	s.mux.Handle("GET /map", s.private(s.worldMapPage))
	return s, nil
}

var funcs = template.FuncMap{
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "–"
		}
		return t.Local().Format("2006-01-02 15:04:05")
	},
	"ago": func(t time.Time) string {
		d := time.Since(t).Round(time.Minute)
		switch {
		case d < time.Minute:
			return "just now"
		case d < time.Hour:
			return fmt.Sprintf("%d min ago", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%d h ago", int(d.Hours()))
		}
		return fmt.Sprintf("%d d ago", int(d.Hours()/24))
	},
	"sevclass": func(s rules.Severity) string { return "sev-" + s.String() },
	"upper":    strings.ToUpper,
	"visible":  visible,
	"num":      func(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) },
	"list":     func(xs ...string) []string { return xs },
	"plural": func(n any, one, many string) string {
		if fmt.Sprint(n) == "1" {
			return one
		}
		return many
	},
	"dur": func(d rules.Duration) string { return time.Duration(d).String() },
}

func (s *Server) parseTemplates() error {
	pages := []string{"login", "dashboard", "alerts", "alert", "rules", "rule", "search", "passkeys", "cloudflare", "map", "waf", "wafblocks", "wafsettings"}
	for _, p := range pages {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/worldmap.html", "templates/wafperiod.html", "templates/advice.html", "templates/"+p+".html")
		if err != nil {
			return fmt.Errorf("web: template %s: %w", p, err)
		}
		s.tpl[p] = t
	}
	return nil
}

// ServeHTTP adds security headers and checks the origin of state-changing
// requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	// same-origin, not no-referrer: with no-referrer browsers send "Origin: null"
	// on form posts, which sameOrigin rightly rejects.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost && !sameOrigin(r) {
		http.Error(w, "wrong origin", http.StatusForbidden)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// sameOrigin rejects cross-site POSTs (in addition to SameSite=Strict).
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

func (s *Server) private(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.auth.valid(r, s.cfg.now()) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		s.sawOperator(r)
		h(w, r)
	})
}

// seenOperators is when each address was last stored as an operator's.
type seenOperators struct {
	mu sync.Mutex
	at map[netip.Addr]time.Time
}

// sawOperator remembers the address of someone signed in, so that no rule
// blocks it automatically. Pages reload often, so it is stored once an hour.
func (s *Server) sawOperator(r *http.Request) {
	addr, err := netip.ParseAddr(s.clientIP(r))
	if err != nil || !cloudflare.Blockable(addr.Unmap()) {
		return // never blocked automatically anyway
	}
	now := s.cfg.now()
	s.seen.mu.Lock()
	defer s.seen.mu.Unlock()
	if now.Sub(s.seen.at[addr]) < time.Hour {
		return
	}
	if err := s.cfg.Alerts.SawOperator(r.Context(), addr, now); err != nil {
		s.cfg.Log.Error("remember operator's address", "err", err)
		return
	}
	if s.seen.at == nil || len(s.seen.at) > 1000 {
		s.seen.at = map[netip.Addr]time.Time{}
	}
	s.seen.at[addr] = now
}

// autoRefresh is how often, in seconds, live pages (the overview and the
// world map) reload themselves. The UI runs no scripts, so a meta refresh
// does it.
const autoRefresh = 10

func (s *Server) render(w http.ResponseWriter, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Page"] = page
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tpl[page].Execute(w, data); err != nil {
		s.cfg.Log.Error("render", "page", page, "err", err)
	}
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	s.cfg.Log.Error("web", "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// clientIP returns the client's address. Behind a trusted proxy it is the
// rightmost X-Forwarded-For entry that is not itself a trusted proxy.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !s.trusted(host) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if _, err := netip.ParseAddr(hop); err != nil {
			break
		}
		host = hop
		if !s.trusted(hop) {
			break
		}
	}
	return host
}

func (s *Server) trusted(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// passwordLogin reports whether the password form is on. Turning it off
// only takes effect while a passkey is registered, so removing the last
// passkey on the server cannot lock the operator out.
func (s *Server) passwordLogin() bool {
	return !s.cfg.DisablePasswordLogin || s.passkeys == nil || s.passkeys.count() == 0
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "login", s.loginData(""))
}

func (s *Server) loginData(errMsg string) map[string]any {
	return map[string]any{"Error": errMsg, "Passkeys": s.passkeys != nil, "OIDC": s.oidc != nil, "PasswordLogin": s.passwordLogin()}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.passwordLogin() {
		w.WriteHeader(http.StatusForbidden)
		s.render(w, "login", s.loginData("Password sign-in is turned off. Use a passkey."))
		return
	}
	now := s.cfg.now()
	ip := s.clientIP(r)
	ok, locked := s.auth.check(r.PostFormValue("password"), ip, now)
	s.auditLogin(ip, ok, "password", "")
	if !ok {
		msg := "Wrong password."
		if now.Before(locked) {
			msg = "Too many failed attempts. Wait a few minutes."
		}
		time.Sleep(time.Second)
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, "login", s.loginData(msg))
		return
	}
	s.auth.newSession(w, now, "")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// auditLogin records a login attempt. The message starts with
// "login <result> from <ip>" for every method, so rules keep matching.
// who is the passkey's name or the OpenID Connect user, when known.
func (s *Server) auditLogin(ip string, ok bool, method, who string) {
	result := "failed"
	if ok {
		result = "succeeded"
	}
	s.cfg.Log.Info("web login", "result", result, "remote", ip, "method", method, "who", who)
	msg := fmt.Sprintf("login %s from %s", result, ip)
	switch {
	case method == "oidc" && who != "":
		msg += fmt.Sprintf(" with single sign-on as %q", who)
	case method == "oidc":
		msg += " with single sign-on"
	case method == "passkey" && who != "":
		msg += fmt.Sprintf(" with passkey %q", who)
	case method == "passkey":
		msg += " with passkey"
	}
	s.auditMessage(ip, msg)
}

func (s *Server) auditMessage(ip, msg string) {
	if s.cfg.AuditEvent != nil {
		now := s.cfg.now()
		s.cfg.AuditEvent(event.Event{
			Received: now, Timestamp: now, Host: "socd", App: "socd-web",
			Facility: 10, Severity: 5, Transport: "internal", Source: ip,
			Message: msg,
		})
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type sourceRow struct {
	store.SourceStat
	Silent bool
}

// hostRow is one machine on the overview, with the apps it logged from.
type hostRow struct {
	Host     string
	Count    int64
	Last     time.Time
	Silent   bool // every app on the host is silent
	Apps     []sourceRow
	MoreApps int
}

// maxHostApps is how many apps each host shows on the overview.
const maxHostApps = 6

// groupByHost turns per host+app stats (most events first) into one row per
// host, busiest host first, so that every host that logged shows up.
func groupByHost(srcs []store.SourceStat, now time.Time, silentAfter time.Duration) []hostRow {
	idx := map[string]int{}
	var hosts []hostRow
	for _, src := range srcs {
		i, ok := idx[src.Host]
		if !ok {
			i = len(hosts)
			idx[src.Host] = i
			hosts = append(hosts, hostRow{Host: src.Host, Silent: true})
		}
		h := &hosts[i]
		row := sourceRow{SourceStat: src, Silent: now.Sub(src.Last) > silentAfter}
		h.Count += src.Count
		if src.Last.After(h.Last) {
			h.Last = src.Last
		}
		if !row.Silent {
			h.Silent = false
		}
		if len(h.Apps) < maxHostApps {
			h.Apps = append(h.Apps, row)
		} else {
			h.MoreApps++
		}
	}
	sort.SliceStable(hosts, func(i, j int) bool {
		if hosts[i].Count != hosts[j].Count {
			return hosts[i].Count > hosts[j].Count
		}
		return hosts[i].Host < hosts[j].Host
	})
	return hosts
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.cfg.now()
	sum, err := s.cfg.Events.Summarize(ctx, now.Add(-24*time.Hour), time.Hour)
	if err != nil {
		s.fail(w, err)
		return
	}
	counts, err := s.cfg.Alerts.OpenCounts(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	latest, err := s.cfg.Alerts.List(ctx, alert.Query{Status: alert.StatusOpen, Limit: 8})
	if err != nil {
		s.fail(w, err)
		return
	}
	recent, err := s.cfg.Alerts.List(ctx, alert.Query{Since: now.Add(-24 * time.Hour), Limit: 1000})
	if err != nil {
		s.fail(w, err)
		return
	}

	hostRows := groupByHost(sum.Sources, now, s.cfg.SilentAfter)
	silent := 0
	for _, h := range hostRows {
		if h.Silent {
			silent++
		}
	}

	sevs := []rules.Severity{rules.Critical, rules.High, rules.Medium, rules.Low}
	type sevCount struct {
		Severity rules.Severity
		Count    int
	}
	var open []sevCount
	openTotal := 0
	for _, sv := range sevs {
		open = append(open, sevCount{sv, counts[sv]})
		openTotal += counts[sv]
	}

	var bySev [5]int
	for _, a := range recent {
		if a.Severity >= 0 && int(a.Severity) < len(bySev) {
			bySev[a.Severity]++
		}
	}
	var donutIn []donutInput
	for _, sv := range sevs {
		donutIn = append(donutIn, donutInput{Label: sv.String(), Class: "sev-" + sv.String(), Value: bySev[sv]})
	}

	traffic, err := s.trafficAddrs(ctx, findRange("24h"))
	if err != nil {
		s.fail(w, err)
		return
	}
	top := topAttackers(recent, 6)
	for i := range top {
		top[i].Flag, top[i].Country = s.countryOf(top[i].Addr)
	}

	healthy := len(hostRows) - silent
	s.render(w, "dashboard", map[string]any{
		"Refresh":    autoRefresh,
		"Map":        s.buildMap(alertAddrs(recent), traffic, 6),
		"Total":      sum.Total,
		"Sources":    hostRows,
		"Hosts":      len(hostRows),
		"Silent":     silent,
		"Healthy":    healthy,
		"Ring":       ring(healthy, len(hostRows)),
		"Area":       areaChart(sum.Buckets, 760, 200),
		"Spark":      sparkline(sum.Buckets, 120, 32),
		"Open":       open,
		"OpenTotal":  openTotal,
		"Latest":     latest,
		"Donut":      donut(donutIn),
		"Alerts24h":  len(recent),
		"TopSources": top,
		"RuleCount":  len(s.cfg.Rules()),
	})
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	if status == "" {
		status = alert.StatusOpen
	}
	q := alert.Query{Status: status, Since: s.cfg.now().Add(-30 * 24 * time.Hour), Limit: 500}
	if status == "all" {
		q.Status = ""
	}
	list, err := s.cfg.Alerts.List(r.Context(), q)
	if err != nil {
		s.fail(w, err)
		return
	}
	var newest int64
	for _, a := range list {
		newest = max(newest, a.ID)
	}
	s.render(w, "alerts", map[string]any{"Alerts": list, "Status": status, "Newest": newest})
}

// alertAckAll acknowledges all open alerts up to the newest one the list
// showed.
func (s *Server) alertAckAll(w http.ResponseWriter, r *http.Request) {
	upTo, err := strconv.ParseInt(r.PostFormValue("upto"), 10, 64)
	if err != nil || upTo <= 0 {
		http.Error(w, "bad upto", http.StatusBadRequest)
		return
	}
	if _, err := s.cfg.Alerts.AckOpen(r.Context(), upTo); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/alerts", http.StatusSeeOther)
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil
}

type field struct{ Key, Value string }

func sortedFields(m map[string]string) []field {
	var out []field
	for k, v := range m {
		if v != "" {
			out = append(out, field{k, v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func (s *Server) alertDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	a, err := s.cfg.Alerts.Get(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.renderAlert(w, r, http.StatusOK, a, nil)
}

// renderAlert shows an alert. inUse is set when the WAF asks if a path really
// is to be blocked.
func (s *Server) renderAlert(w http.ResponseWriter, r *http.Request, status int, a alert.Stored, inUse *pathInUse) {
	// Surrounding events from the same host, for context.
	var around []event.Event
	if host := a.Fields["host"]; host != "" {
		around, _ = s.cfg.Events.Search(r.Context(), store.Query{
			Host: host, Since: a.Time.Add(-10 * time.Minute), Until: a.Time.Add(2 * time.Minute), Limit: 50,
		})
	}
	log, reading := s.wafAdviceFor(r.Context(), a)
	cf, err := s.cloudflareData(r.Context(), r, a, log)
	if err != nil {
		s.fail(w, err)
		return
	}
	auto, err := s.cfg.Alerts.AutoBlock(r.Context(), a.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	wa := s.wafAlertData(r, a, log)
	if wa != nil && inUse != nil {
		for i := range wa.Targets {
			if wa.Targets[i].Scope == "path" {
				wa.Targets[i].InUse = inUse
			}
		}
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	s.render(w, "alert", map[string]any{"Alert": a, "Fields": sortedFields(a.Fields), "Around": around, "CF": cf, "WAF": wa, "Auto": auto, "ReadingLog": reading})
}

func (s *Server) alertStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.cfg.Alerts.SetStatus(r.Context(), id, r.PostFormValue("status")); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	back := "/alerts/" + strconv.FormatInt(id, 10)
	if r.PostFormValue("back") == "list" {
		back = "/alerts"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

type ruleRow struct {
	*rules.Rule
	Kind       string
	Alerts7d   int
	MutedUntil time.Time
}

func kind(r *rules.Rule) string {
	switch {
	case r.Threshold != nil:
		return fmt.Sprintf("%d within %s", r.Threshold.Count, time.Duration(r.Threshold.Window))
	case r.FirstSeen != nil:
		return "first seen"
	}
	return "every match"
}

func (s *Server) ruleRows(ctx context.Context) ([]ruleRow, error) {
	counts, err := s.cfg.Alerts.CountByRule(ctx, s.cfg.now().Add(-7*24*time.Hour))
	if err != nil {
		return nil, err
	}
	muted, err := s.cfg.Alerts.Muted(ctx, s.cfg.now())
	if err != nil {
		return nil, err
	}
	var out []ruleRow
	for _, r := range s.cfg.Rules() {
		out = append(out, ruleRow{Rule: r, Kind: kind(r), Alerts7d: counts[r.ID], MutedUntil: muted[r.ID]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request) {
	rows, err := s.ruleRows(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "rules", map[string]any{"Rules": rows})
}

func (s *Server) findRule(ctx context.Context, id string) (*ruleRow, error) {
	rows, err := s.ruleRows(ctx)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		if rows[i].ID == id {
			return &rows[i], nil
		}
	}
	return nil, nil
}

var testWindows = []struct {
	Key   string
	Label string
	D     time.Duration
}{{"24h", "last 24 hours", 24 * time.Hour}, {"72h", "last 3 days", 72 * time.Hour}, {"168h", "last week", 7 * 24 * time.Hour}}

// maxReplay bounds how many events a test in the browser replays, so a
// click cannot exhaust the container's memory.
const maxReplay = 200_000

func (s *Server) ruleDetail(w http.ResponseWriter, r *http.Request) {
	row, err := s.findRule(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if row == nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"Rule": row, "Windows": testWindows}
	if key := r.URL.Query().Get("test"); key != "" {
		for _, win := range testWindows {
			if win.Key != key {
				continue
			}
			evs, err := s.cfg.Events.Search(r.Context(), store.Query{Since: s.cfg.now().Add(-win.D), Limit: maxReplay})
			if err != nil {
				s.fail(w, err)
				return
			}
			test := *row.Rule
			test.Disabled = false
			data["Tested"] = win.Label
			data["Replayed"] = len(evs)
			data["Truncated"] = len(evs) == maxReplay
			data["Results"] = rules.Replay([]*rules.Rule{&test}, evs)
		}
	}
	s.render(w, "rule", data)
}

func (s *Server) ruleMute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	row, err := s.findRule(r.Context(), id)
	if err != nil || row == nil {
		http.NotFound(w, r)
		return
	}
	var until time.Time
	if h := r.PostFormValue("hours"); h != "0" {
		n, err := strconv.Atoi(h)
		if err != nil || n < 1 || n > 24*30 {
			http.Error(w, "ogiltig tid", http.StatusBadRequest)
			return
		}
		until = s.cfg.now().Add(time.Duration(n) * time.Hour)
	}
	if err := s.cfg.Alerts.Mute(r.Context(), id, until); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/rules/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, err := time.ParseDuration(q.Get("since"))
	if err != nil || since <= 0 {
		since = 24 * time.Hour
	}
	data := map[string]any{"Q": q.Get("q"), "Host": q.Get("host"), "App": q.Get("app"), "Since": since.String()}
	if q.Has("q") || q.Has("host") || q.Has("app") {
		evs, err := s.cfg.Events.Search(r.Context(), store.Query{
			Text: q.Get("q"), Host: q.Get("host"), App: q.Get("app"),
			Since: s.cfg.now().Add(-since), Limit: 500,
		})
		if err != nil {
			// Usually an FTS5 syntax error; show it instead of a 500.
			data["Error"] = err.Error()
		}
		data["Results"] = evs
		data["Searched"] = true
	}
	s.render(w, "search", data)
}
