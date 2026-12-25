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

	"github.com/clbi/proxmoxsoc/internal/advice"
	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/cloudflare"
)

// CloudflareAPI creates and removes rules in Cloudflare. It is
// *cloudflare.Client in production.
type CloudflareAPI interface {
	Push(ctx context.Context, s cloudflare.Suggestion, note string) (cloudflare.Ref, error)
	Remove(ctx context.Context, r cloudflare.Ref) error
	Verify(ctx context.Context) error
}

func newCloudflareClient(c cloudflare.Config) CloudflareAPI { return cloudflare.New(c) }

// cfState is the Cloudflare connection in use; api is nil when none is
// configured.
type cfState struct {
	mu      sync.RWMutex
	api     CloudflareAPI
	account string
	hint    string // last characters of the token
}

func tokenHint(t string) string {
	if len(t) <= 4 {
		return "…"
	}
	return "…" + t[len(t)-4:]
}

// loadCloudflare reads CloudflareFile at start. A missing file leaves
// Cloudflare off.
func (s *Server) loadCloudflare() error {
	if s.cfg.CloudflareFile == "" {
		return nil
	}
	c, err := cloudflare.LoadConfig(s.cfg.CloudflareFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	s.setCloudflare(c)
	return nil
}

func (s *Server) setCloudflare(c cloudflare.Config) {
	s.cf.mu.Lock()
	defer s.cf.mu.Unlock()
	if c.Token == "" {
		s.cf.api, s.cf.account, s.cf.hint = nil, "", ""
		return
	}
	s.cf.api, s.cf.account, s.cf.hint = s.cfg.CloudflareClient(c), c.AccountID, tokenHint(c.Token)
}

func (s *Server) cloudflare() CloudflareAPI {
	s.cf.mu.RLock()
	defer s.cf.mu.RUnlock()
	return s.cf.api
}

type cfSuggestion struct {
	cloudflare.Suggestion
	Advice *advice.Advice
	Active *alert.CloudflareRule // set while a rule from this suggestion is in place
}

// cloudflareData returns what the alert page shows about Cloudflare.
func (s *Server) cloudflareData(ctx context.Context, r *http.Request, a alert.Stored, log *advice.View) (map[string]any, error) {
	pushed, err := s.cfg.Alerts.CloudflareRules(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	var rows []cfSuggestion
	for _, sg := range cloudflare.Suggest(a.Fields, s.clientIP(r)) {
		row := cfSuggestion{Suggestion: sg}
		if sg.Unsafe == "" {
			row.Advice = s.cloudflareAdvice(ctx, log, sg)
		}
		for i := range pushed {
			if pushed[i].Key == sg.Key && pushed[i].Removed.IsZero() {
				row.Active = &pushed[i]
			}
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b cfSuggestion) int { return cmp.Compare(a.Advice.Rank(), b.Advice.Rank()) })
	q := r.URL.Query()
	return map[string]any{
		"Suggestions": rows,
		"Pushed":      pushed,
		"Enabled":     s.cloudflare() != nil,
		"Error":       q.Get("cferr"),
		"Done":        q.Get("cf"),
	}, nil
}

func cfRedirect(w http.ResponseWriter, r *http.Request, id int64, key, val string) {
	http.Redirect(w, r, fmt.Sprintf("/alerts/%d?%s=%s#cloudflare", id, key, url.QueryEscape(val)), http.StatusSeeOther)
}

func (s *Server) cloudflarePush(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	a, err := s.cfg.Alerts.Get(ctx, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	api := s.cloudflare()
	if api == nil {
		http.Error(w, "Cloudflare is not configured", http.StatusConflict)
		return
	}
	// The rule is rebuilt from the stored alert; the form only names it.
	ip := s.clientIP(r)
	key := r.PostFormValue("key")
	var sg *cloudflare.Suggestion
	for _, c := range cloudflare.Suggest(a.Fields, ip) {
		if c.Key == key {
			sg = &c
			break
		}
	}
	if sg == nil {
		http.Error(w, "unknown suggestion", http.StatusBadRequest)
		return
	}
	if sg.Unsafe != "" {
		http.Error(w, sg.Unsafe, http.StatusConflict)
		return
	}
	pushed, err := s.cfg.Alerts.CloudflareRules(ctx, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, p := range pushed {
		if p.Key == key && p.Removed.IsZero() {
			cfRedirect(w, r, id, "cf", "The rule already exists.")
			return
		}
	}

	now := s.cfg.now()
	note := truncate(fmt.Sprintf("socd alert #%d (%s, %s): %s", id, key, now.UTC().Format(time.RFC3339), a.Title), 500)
	ref, err := api.Push(ctx, *sg, note)
	if err != nil {
		s.cfg.Log.Error("cloudflare push", "alert", id, "key", key, "err", err)
		s.auditMessage(ip, fmt.Sprintf("cloudflare push failed: %s (alert %d): %v", sg.Title, id, err))
		cfRedirect(w, r, id, "cferr", err.Error())
		return
	}
	if _, err := s.cfg.Alerts.AddCloudflareRule(ctx, alert.CloudflareRule{
		AlertID: id, Key: key, Kind: ref.Kind, Title: sg.Title,
		ScopeID: ref.ScopeID, RulesetID: ref.RulesetID, RuleID: ref.RuleID, Created: now,
	}); err != nil {
		// The rule exists in Cloudflare but socd lost track of it; say so.
		s.cfg.Log.Error("cloudflare record", "alert", id, "rule", ref.RuleID, "err", err)
		cfRedirect(w, r, id, "cferr", "The rule was created in Cloudflare but could not be saved in socd: "+err.Error())
		return
	}
	s.cfg.Log.Info("cloudflare rule pushed", "alert", id, "key", key, "rule", ref.RuleID, "remote", ip)
	s.auditMessage(ip, fmt.Sprintf("cloudflare rule pushed: %s (alert %d, rule %s)", sg.Title, id, ref.RuleID))
	cfRedirect(w, r, id, "cf", sg.Title+": done.")
}

func (s *Server) cloudflareRemove(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if !ok || err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	rule, err := s.cfg.Alerts.CloudflareRule(ctx, rid)
	if err != nil || rule.AlertID != id {
		http.NotFound(w, r)
		return
	}
	if !rule.Removed.IsZero() {
		cfRedirect(w, r, id, "cf", "The rule has already been removed.")
		return
	}
	api := s.cloudflare()
	if api == nil {
		http.Error(w, "Cloudflare is not configured", http.StatusConflict)
		return
	}
	ip := s.clientIP(r)
	ref := cloudflare.Ref{Kind: rule.Kind, ScopeID: rule.ScopeID, RulesetID: rule.RulesetID, RuleID: rule.RuleID}
	if err := api.Remove(ctx, ref); err != nil {
		s.cfg.Log.Error("cloudflare remove", "alert", id, "rule", rule.RuleID, "err", err)
		cfRedirect(w, r, id, "cferr", err.Error())
		return
	}
	if err := s.cfg.Alerts.RemoveCloudflareRule(ctx, rid, s.cfg.now()); err != nil {
		s.fail(w, err)
		return
	}
	s.cfg.Log.Info("cloudflare rule removed", "alert", id, "rule", rule.RuleID, "remote", ip)
	s.auditMessage(ip, fmt.Sprintf("cloudflare rule removed: %s (alert %d, rule %s)", rule.Title, id, rule.RuleID))
	cfRedirect(w, r, id, "cf", rule.Title+": removed.")
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func (s *Server) cloudflareSettings(w http.ResponseWriter, r *http.Request) {
	s.cf.mu.RLock()
	data := map[string]any{
		"Enabled": s.cf.api != nil, "Account": s.cf.account, "Hint": s.cf.hint,
		"File": s.cfg.CloudflareFile, "Saved": r.URL.Query().Get("saved"),
	}
	s.cf.mu.RUnlock()
	s.render(w, "cloudflare", data)
}

func (s *Server) cloudflareSave(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	fail := func(msg string) {
		s.cf.mu.RLock()
		data := map[string]any{
			"Enabled": s.cf.api != nil, "Account": s.cf.account, "Hint": s.cf.hint,
			"File": s.cfg.CloudflareFile, "Error": msg, "FormAccount": r.PostFormValue("account_id"),
		}
		s.cf.mu.RUnlock()
		w.WriteHeader(http.StatusBadRequest)
		s.render(w, "cloudflare", data)
	}
	if s.cfg.CloudflareFile == "" {
		fail("socd was started without -cloudflare-file, so the setting cannot be saved.")
		return
	}
	if r.PostFormValue("action") == "remove" {
		if err := os.Remove(s.cfg.CloudflareFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			fail("Could not remove the file: " + err.Error())
			return
		}
		s.setCloudflare(cloudflare.Config{})
		s.cfg.Log.Info("cloudflare settings removed", "remote", ip)
		s.auditMessage(ip, "cloudflare settings removed from "+ip)
		http.Redirect(w, r, "/settings/cloudflare?saved=removed", http.StatusSeeOther)
		return
	}
	c := cloudflare.Config{
		AccountID: strings.ToLower(strings.TrimSpace(r.PostFormValue("account_id"))),
		Token:     strings.TrimSpace(r.PostFormValue("token")),
	}
	if c.Token == "" {
		// Keep the current token and change only the account.
		s.cf.mu.RLock()
		has := s.cf.api != nil
		s.cf.mu.RUnlock()
		if has {
			if old, err := cloudflare.LoadConfig(s.cfg.CloudflareFile); err == nil {
				c.Token = old.Token
			}
		}
	}
	if err := c.Valid(); err != nil {
		fail(err.Error())
		return
	}
	api := s.cfg.CloudflareClient(c)
	if err := api.Verify(r.Context()); err != nil {
		s.cfg.Log.Warn("cloudflare settings rejected", "remote", ip, "err", err)
		s.auditMessage(ip, "cloudflare settings rejected from "+ip)
		fail("Cloudflare did not accept the token: " + err.Error())
		return
	}
	if err := cloudflare.SaveConfig(s.cfg.CloudflareFile, c); err != nil {
		fail("Could not save: " + err.Error())
		return
	}
	s.setCloudflare(c)
	s.cfg.Log.Info("cloudflare settings saved", "remote", ip, "account", c.AccountID)
	s.auditMessage(ip, "cloudflare settings saved from "+ip)
	http.Redirect(w, r, "/settings/cloudflare?saved=ok", http.StatusSeeOther)
}
