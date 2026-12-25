package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/clbi/proxmoxsoc/internal/advice"
	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/waf"
)

// WAFAPI reads maps and decides on rules in a SelfImprovingWAF. It is
// *waf.Client in production.
type WAFAPI interface {
	Status(ctx context.Context) (waf.Status, error)
	Map(ctx context.Context, app string) (waf.Map, error)
	Rules(ctx context.Context, app string) ([]waf.Rule, error)
	Decide(ctx context.Context, app string, approve bool, actor string, choices []waf.Choice) ([]waf.Outcome, error)
	Blocks(ctx context.Context) ([]waf.Block, error)
	Block(ctx context.Context, r waf.BlockRequest) (waf.Block, error)
	Unblock(ctx context.Context, id string) (waf.Block, error)
}

func newWAFClient(c waf.Config) WAFAPI { return waf.New(c) }

// wafState is the WAF connection in use; api is nil when none is configured.
type wafState struct {
	mu  sync.RWMutex
	api WAFAPI
	cfg waf.Config
}

// loadWAF reads WAFFile at start. A damaged file leaves the WAF page off
// instead of keeping all of socd from starting.
func (s *Server) loadWAF() {
	if s.cfg.WAFFile == "" {
		return
	}
	c, err := waf.LoadConfig(s.cfg.WAFFile)
	switch {
	case err == nil:
		s.setWAF(c)
	case !errors.Is(err, os.ErrNotExist):
		s.cfg.Log.Error("waf settings ignored; save them again in the web interface", "err", err)
	}
}

func (s *Server) setWAF(c waf.Config) {
	s.waf.mu.Lock()
	defer s.waf.mu.Unlock()
	s.waf.cfg, s.waf.api = c, nil
	if c.Token != "" {
		s.waf.api = s.cfg.WAFClient(c)
	}
}

func (s *Server) wafConn() (WAFAPI, waf.Config) {
	s.waf.mu.RLock()
	defer s.waf.mu.RUnlock()
	return s.waf.api, s.waf.cfg
}

// BlockAPI returns the connected WAF for automatic blocks, or nil.
func (s *Server) BlockAPI() alert.BlockAPI {
	if api, _ := s.wafConn(); api != nil {
		return api
	}
	return nil
}

// visible makes characters that cannot be seen, or that change the direction
// of the text, show as escapes. Paths and field names in the WAF come from
// visitors, and must not make a rule look like something else.
func visible(v string) string {
	if !strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return v
	}
	var b strings.Builder
	for _, r := range v {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\u{%04X}`, r)
		}
	}
	return b.String()
}

// Views of the WAF page.
const (
	wafDecide = "decide"
	wafActive = "active"
	wafPast   = "past"
	wafMap    = "map"
)

var wafViews = []string{wafDecide, wafActive, wafPast, wafMap}

type wafKind struct{ ID, Title, About string }

// wafKinds is in the order the groups are shown.
var wafKinds = []wafKind{
	{"access", "Access", "Who can reach a page, usually one that the scanner found."},
	{"unknown_path", "Unknown paths", "Block paths that are not on the map."},
	{"method", "Methods", "Block methods that a path is not used with."},
	{"unknown_field", "Unknown fields", "Block fields that an endpoint does not take."},
	{"type", "Types", "Block values of the wrong type."},
	{"limits", "Limits", "Block numbers out of range and texts that are too long."},
}

type wafGroup struct {
	wafKind
	Rules []wafRule
	Bulk  int // how many can be decided together
}

type wafRule struct {
	waf.Rule
	Changed bool // changed while the operator was deciding on it
	Advice  *advice.Advice
}

// Key names the rule and the version that the page shows.
func (r wafRule) Key() string { return strconv.FormatInt(r.Version, 10) + ":" + r.ID }

// Bulk is false for changes that let more through, and for rules that the log
// speaks against. Those are decided on one at a time.
func (r wafRule) Bulk() bool {
	return !r.Advice.Doubtful() && (r.Pending == nil || !r.Pending.Loosens && !r.Pending.Remove)
}

// groupWAFRules sorts the rules into kinds. advise may return nil.
func groupWAFRules(list []waf.Rule, changed []string, advise func(waf.Rule) *advice.Advice) []wafGroup {
	groups := make([]wafGroup, len(wafKinds))
	for i, k := range wafKinds {
		groups[i].wafKind = k
	}
	for _, r := range list {
		i := slices.IndexFunc(groups, func(g wafGroup) bool { return g.ID == r.Kind })
		if i < 0 { // a kind that this version of socd does not know
			i = len(groups)
			groups = append(groups, wafGroup{wafKind: wafKind{ID: r.Kind, Title: r.Kind}})
		}
		row := wafRule{Rule: r, Changed: slices.Contains(changed, r.ID), Advice: advise(r)}
		groups[i].Rules = append(groups[i].Rules, row)
		if row.Bulk() {
			groups[i].Bulk++
		}
	}
	for _, g := range groups {
		slices.SortStableFunc(g.Rules, func(a, b wafRule) int { return cmp.Compare(a.Advice.Rank(), b.Advice.Rank()) })
	}
	return slices.DeleteFunc(groups, func(g wafGroup) bool { return len(g.Rules) == 0 })
}

type wafEndpoint struct {
	waf.Endpoint
	Share            int // requests compared to the busiest endpoint, 0-100
	Rules            []waf.Rule
	InForce, Waiting int
}

type wafArea struct {
	Name      string
	Requests  int64
	Endpoints []wafEndpoint
}

// maxWAFEndpoints bounds the size of the map page. The filter finds the rest.
const maxWAFEndpoints = 500

// wafAreas groups the map by the first part of the path, busiest first. It
// also returns how many endpoints match the filter, shown or not.
func wafAreas(m waf.Map, list []waf.Rule, filter string) ([]wafArea, int) {
	byEndpoint := map[string][]waf.Rule{}
	for _, r := range list {
		if r.State != waf.StateRejected && r.State != waf.StateRetired {
			byEndpoint[r.Endpoint] = append(byEndpoint[r.Endpoint], r)
		}
	}
	var eps []waf.Endpoint
	var busiest int64 = 1
	filter = strings.ToLower(filter)
	for _, e := range m.Endpoints {
		if strings.Contains(strings.ToLower(e.Method+" "+e.Path), filter) {
			eps = append(eps, e)
			busiest = max(busiest, e.Requests)
		}
	}
	total := len(eps)
	slices.SortStableFunc(eps, func(a, b waf.Endpoint) int { return cmp.Compare(b.Requests, a.Requests) })
	eps = eps[:min(total, maxWAFEndpoints)]

	var areas []wafArea
	index := map[string]int{}
	for _, e := range eps {
		first, _, _ := strings.Cut(strings.TrimPrefix(e.Path, "/"), "/")
		name := "/" + first
		i, ok := index[name]
		if !ok {
			i = len(areas)
			index[name] = i
			areas = append(areas, wafArea{Name: name})
		}
		row := wafEndpoint{Endpoint: e, Share: int(e.Requests * 100 / busiest)}
		// Rules about methods and access name only the path.
		row.Rules = append(slices.Clone(byEndpoint[e.Method+" "+e.Path]), byEndpoint[e.Path]...)
		for _, r := range row.Rules {
			if r.State == waf.StateActive {
				row.InForce++
			}
			if r.Undecided() {
				row.Waiting++
			}
		}
		areas[i].Requests += e.Requests
		areas[i].Endpoints = append(areas[i].Endpoints, row)
	}
	slices.SortStableFunc(areas, func(a, b wafArea) int { return cmp.Compare(b.Requests, a.Requests) })
	return areas, total
}

// wafNotice turns the numbers from a decision into text. The text is made
// here, so that a link cannot put words in socd's mouth.
func wafNotice(q url.Values) (done, problem string) {
	num := func(key string) int {
		n, err := strconv.Atoi(q.Get(key))
		if err != nil || n < 0 {
			return 0
		}
		return n
	}
	are := func(n int, rest string) string {
		if n == 1 {
			return "1 rule " + rest
		}
		return strconv.Itoa(n) + " rules " + rest
	}
	if n := num("ok"); n > 0 {
		switch q.Get("did") {
		case "approve":
			done = are(n, "approved.")
		case "reject":
			done = are(n, "rejected.")
		}
	}
	var parts []string
	if n := num("changed"); n > 0 {
		parts = append(parts, are(n, "changed after you opened the page, so nothing was decided there. Read again and decide on the new version."))
	}
	if n := num("gone"); n > 0 {
		parts = append(parts, are(n, "no longer waited for a decision."))
	}
	if n := num("failed"); n > 0 {
		parts = append(parts, are(n, "could not be decided on. See socd's log."))
	}
	switch q.Get("err") {
	case "none":
		parts = append(parts, "No rules were selected.")
	case "access":
		parts = append(parts, "Nothing was changed. "+waf.Explain(&waf.APIError{Code: waf.CodeInsufficientAccess}))
	case "old":
		parts = append(parts, "Nothing was changed. "+waf.Explain(&waf.APIError{Code: waf.CodeInvalidBody}))
	case "refused":
		parts = append(parts, "The WAF refused the decision and nothing was changed. See socd's log.")
	case "unknown":
		parts = append(parts, "The WAF did not confirm the decision, so it may or may not have been made. The page shows how the rules are now.")
	}
	return done, strings.Join(parts, " ")
}

func (s *Server) wafPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	view := q.Get("view")
	if !slices.Contains(wafViews, view) {
		view = wafDecide
	}
	api, cfg := s.wafConn()
	data := map[string]any{"Enabled": api != nil, "Address": cfg.Host(), "View": view}
	if api == nil {
		s.render(w, "waf", data)
		return
	}
	unavailable := func(err error) {
		s.cfg.Log.Warn("waf", "err", err)
		data["Unavailable"] = waf.Explain(err)
		w.WriteHeader(http.StatusBadGateway)
		s.render(w, "waf", data)
	}
	ctx := r.Context()
	st, err := api.Status(ctx)
	if err != nil {
		unavailable(err)
		return
	}
	data["Status"], data["ReadOnly"] = st, st.ReadOnly()
	if len(st.Apps) == 0 {
		s.render(w, "waf", data)
		return
	}
	app := st.Apps[0]
	if name := q.Get("app"); name != "" {
		i := slices.IndexFunc(st.Apps, func(a waf.App) bool { return a.Name == name })
		if i < 0 {
			http.NotFound(w, r)
			return
		}
		app = st.Apps[i]
	}
	data["App"] = app
	seen, err := s.cfg.Alerts.WAFRequests(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	data["Seen"] = seen
	list, err := api.Rules(ctx, app.Name)
	if err != nil {
		unavailable(err)
		return
	}
	var undecided, inForce, past []waf.Rule
	for _, rule := range list {
		if rule.Undecided() {
			undecided = append(undecided, rule)
		}
		switch rule.State {
		case waf.StateActive, waf.StatePaused:
			inForce = append(inForce, rule)
		case waf.StateRejected, waf.StateRetired:
			past = append(past, rule)
		}
	}
	data["CountDecide"], data["CountActive"], data["CountPast"] = len(undecided), len(inForce), len(past)
	data["Done"], data["Problem"] = wafNotice(q)
	noAdvice := func(waf.Rule) *advice.Advice { return nil }
	advise := noAdvice
	if view == wafDecide && len(undecided) > 0 || view == wafActive && len(inForce) > 0 {
		log, reading := s.wafView(ctx)
		data["ReadingLog"] = reading
		if log != nil {
			advise = func(r waf.Rule) *advice.Advice { return log.Rule(app.Name, r, s.cfg.now()) }
		}
	}
	switch view {
	case wafDecide:
		data["Groups"] = groupWAFRules(undecided, q["again"], advise)
	case wafActive:
		data["Groups"] = groupWAFRules(inForce, nil, advise)
	case wafPast:
		data["Groups"] = groupWAFRules(past, nil, noAdvice)
	case wafMap:
		m, err := api.Map(ctx, app.Name)
		if err != nil {
			unavailable(err)
			return
		}
		filter := strings.TrimSpace(q.Get("q"))
		areas, total := wafAreas(m, list, filter)
		data["Areas"], data["Matching"], data["Shown"] = areas, total, min(total, maxWAFEndpoints)
		data["Endpoints"], data["Updated"], data["Filter"] = len(m.Endpoints), m.UpdatedAt, filter
	}
	s.render(w, "waf", data)
}

// parseWAFChoice reads what wafRule.Key wrote.
func parseWAFChoice(v string) (waf.Choice, bool) {
	version, id, _ := strings.Cut(v, ":")
	n, err := strconv.ParseInt(version, 10, 64)
	return waf.Choice{ID: id, Version: n}, err == nil && n > 0 && id != "" && len(id) <= 200
}

// wafDecideRules approves or rejects either the one rule whose button was
// pressed, or all that are ticked. The form carries the version that was
// shown, so a rule that has changed since is never decided on unseen.
func (s *Server) wafDecideRules(w http.ResponseWriter, r *http.Request) {
	app := r.PostFormValue("app")
	action, values := r.PostFormValue("action"), r.PostForm["rule"]
	if one := r.PostFormValue("one"); one != "" {
		verb, key, _ := strings.Cut(one, ":")
		action, values = verb, []string{key}
	}
	if action == "none" { // Enter was pressed in the form
		http.Redirect(w, r, "/waf?"+url.Values{"app": {app}}.Encode(), http.StatusSeeOther)
		return
	}
	if app == "" || action != "approve" && action != "reject" || len(values) > waf.MaxDecisions {
		http.Error(w, "bad decision", http.StatusBadRequest)
		return
	}
	var choices []waf.Choice
	for _, v := range values {
		c, ok := parseWAFChoice(v)
		if !ok || slices.ContainsFunc(choices, func(o waf.Choice) bool { return o.ID == c.ID }) {
			http.Error(w, "bad rule", http.StatusBadRequest)
			return
		}
		choices = append(choices, c)
	}
	api, _ := s.wafConn()
	if api == nil {
		http.Error(w, "the WAF is not connected", http.StatusConflict)
		return
	}
	to := url.Values{"app": {app}, "did": {action}}
	back := func() { http.Redirect(w, r, "/waf?"+to.Encode(), http.StatusSeeOther) }
	if len(choices) == 0 {
		to.Set("err", "none")
		back()
		return
	}

	ip := s.clientIP(r)
	who, _ := s.auth.session(r, s.cfg.now())
	// A decision that has been sent is followed to its end, even if the
	// browser goes away, so that the log says what happened.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	outcomes, err := api.Decide(ctx, app, action == "approve", who, choices)
	if err != nil {
		var refused *waf.APIError
		switch {
		case !errors.As(err, &refused) || refused.Status >= 500:
			to.Set("err", "unknown")
		case refused.Code == waf.CodeInsufficientAccess:
			to.Set("err", "access")
		case refused.Code == waf.CodeInvalidBody:
			to.Set("err", "old")
		default:
			to.Set("err", "refused")
		}
		s.cfg.Log.Error("waf decision", "action", action, "app", app, "rules", len(choices), "err", err)
		s.auditMessage(ip, fmt.Sprintf("waf %s failed for %d rules in app %q from %s: %v", action, len(choices), app, ip, err))
		back()
		return
	}
	n := map[string]int{}
	for i, o := range outcomes {
		result := "ok"
		if o.Err != nil {
			switch result = o.Err.Code; result {
			case waf.CodeRuleChanged:
				n["changed"]++
				if len(to["again"]) < 50 { // keeps the address short
					to.Add("again", choices[i].ID)
				}
			case waf.CodeInvalidState, waf.CodeNotFound:
				n["gone"]++
			default:
				n["failed"]++
			}
		} else {
			n["ok"]++
		}
		about := ""
		if o.Rule != nil {
			about = truncate(o.Rule.Explanation, 300)
		}
		s.cfg.Log.Info("waf decision", "action", action, "app", app, "rule", choices[i].ID,
			"version", choices[i].Version, "result", result, "remote", ip, "who", who)
		s.auditMessage(ip, fmt.Sprintf("waf rule %s: app %q rule %q version %d result %q from %s by %q: %q",
			action, app, choices[i].ID, choices[i].Version, result, ip, who, about))
	}
	for key, count := range n {
		to.Set(key, strconv.Itoa(count))
	}
	back()
}

func (s *Server) wafSettings(w http.ResponseWriter, r *http.Request) {
	s.renderWAFSettings(w, r, "")
}

func (s *Server) renderWAFSettings(w http.ResponseWriter, r *http.Request, problem string) {
	api, c := s.wafConn()
	data := map[string]any{
		"Enabled": api != nil, "URL": c.URL, "CA": c.CA, "File": s.cfg.WAFFile,
		"Saved": r.URL.Query().Get("saved"), "Error": problem,
	}
	if api != nil {
		data["Hint"] = tokenHint(c.Token)
	}
	if problem != "" {
		data["URL"], data["CA"] = r.PostFormValue("url"), r.PostFormValue("ca")
		if strings.Contains(r.PostFormValue("ca"), "PRIVATE KEY") {
			data["CA"] = "" // do not send a key back
		}
		w.WriteHeader(http.StatusBadRequest)
	}
	s.render(w, "wafsettings", data)
}

func (s *Server) wafSave(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	fail := func(msg string) { s.renderWAFSettings(w, r, msg) }
	if s.cfg.WAFFile == "" {
		fail("socd was started without -waf-file, so the setting cannot be saved.")
		return
	}
	if r.PostFormValue("action") == "remove" {
		if err := os.Remove(s.cfg.WAFFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			fail("Could not remove the file: " + err.Error())
			return
		}
		s.setWAF(waf.Config{})
		s.cfg.Log.Info("waf settings removed", "remote", ip)
		s.auditMessage(ip, "waf settings removed from "+ip)
		http.Redirect(w, r, "/settings/waf?saved=removed", http.StatusSeeOther)
		return
	}
	c := waf.Config{URL: r.PostFormValue("url"), Token: r.PostFormValue("token"), CA: r.PostFormValue("ca")}
	if strings.TrimSpace(c.Token) == "" {
		// The saved token is only ever sent to the address it was saved for.
		api, old := s.wafConn()
		if api != nil {
			if strings.TrimRight(strings.TrimSpace(c.URL), "/") != old.URL {
				fail("Paste the token again when you change the address.")
				return
			}
			c.Token = old.Token
		}
	}
	c, err := c.Normalize()
	if err != nil {
		fail("Not saved: " + err.Error() + ".")
		return
	}
	if _, err := s.cfg.WAFClient(c).Status(r.Context()); err != nil {
		s.cfg.Log.Warn("waf settings rejected", "remote", ip, "err", err)
		s.auditMessage(ip, "waf settings rejected from "+ip)
		fail("Not saved. " + waf.Explain(err))
		return
	}
	if err := waf.SaveConfig(s.cfg.WAFFile, c); err != nil {
		fail("Could not save: " + err.Error())
		return
	}
	s.setWAF(c)
	s.cfg.Log.Info("waf settings saved", "remote", ip, "address", c.Host())
	s.auditMessage(ip, "waf settings saved from "+ip)
	http.Redirect(w, r, "/settings/waf?saved=ok", http.StatusSeeOther)
}
