package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/cloudflare"
)

// CloudflarePusher creates and removes rules in Cloudflare. It is
// *cloudflare.Client in production.
type CloudflarePusher interface {
	Push(ctx context.Context, s cloudflare.Suggestion, note string) (cloudflare.Ref, error)
	Remove(ctx context.Context, r cloudflare.Ref) error
}

type cfSuggestion struct {
	cloudflare.Suggestion
	Active *alert.CloudflareRule // set while a rule from this suggestion is in place
}

// cloudflareData returns what the alert page shows about Cloudflare.
func (s *Server) cloudflareData(ctx context.Context, r *http.Request, a alert.Stored) (map[string]any, error) {
	pushed, err := s.cfg.Alerts.CloudflareRules(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	var rows []cfSuggestion
	for _, sg := range cloudflare.Suggest(a.Fields, s.clientIP(r)) {
		row := cfSuggestion{Suggestion: sg}
		for i := range pushed {
			if pushed[i].Key == sg.Key && pushed[i].Removed.IsZero() {
				row.Active = &pushed[i]
			}
		}
		rows = append(rows, row)
	}
	q := r.URL.Query()
	return map[string]any{
		"Suggestions": rows,
		"Pushed":      pushed,
		"Enabled":     s.cfg.Cloudflare != nil,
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
	if s.cfg.Cloudflare == nil {
		http.Error(w, "Cloudflare är inte konfigurerat", http.StatusConflict)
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
		http.Error(w, "okänt förslag", http.StatusBadRequest)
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
			cfRedirect(w, r, id, "cf", "Regeln finns redan.")
			return
		}
	}

	now := s.cfg.now()
	note := truncate(fmt.Sprintf("socd larm #%d (%s, %s): %s", id, key, now.UTC().Format(time.RFC3339), a.Title), 500)
	ref, err := s.cfg.Cloudflare.Push(ctx, *sg, note)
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
		cfRedirect(w, r, id, "cferr", "Regeln skapades i Cloudflare men kunde inte sparas i socd: "+err.Error())
		return
	}
	s.cfg.Log.Info("cloudflare rule pushed", "alert", id, "key", key, "rule", ref.RuleID, "remote", ip)
	s.auditMessage(ip, fmt.Sprintf("cloudflare rule pushed: %s (alert %d, rule %s)", sg.Title, id, ref.RuleID))
	cfRedirect(w, r, id, "cf", sg.Title+": klart.")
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
		cfRedirect(w, r, id, "cf", "Regeln är redan borttagen.")
		return
	}
	if s.cfg.Cloudflare == nil {
		http.Error(w, "Cloudflare är inte konfigurerat", http.StatusConflict)
		return
	}
	ip := s.clientIP(r)
	ref := cloudflare.Ref{Kind: rule.Kind, ScopeID: rule.ScopeID, RulesetID: rule.RulesetID, RuleID: rule.RuleID}
	if err := s.cfg.Cloudflare.Remove(ctx, ref); err != nil {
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
	cfRedirect(w, r, id, "cf", rule.Title+": borttagen.")
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
