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

// cfView is what the alert page shows about Cloudflare.
type cfView struct {
	Enabled bool
	Zone    string
	cloudflare.Advice
	Pushed map[string]bool // suggestion IDs that already exist in Cloudflare
	Error  string          // listing the existing rules failed
	Done   string          // flash after a push
	Failed string          // flash after a failed push
}

func (s *Server) cfAdvice(r *http.Request, a alert.Stored) cloudflare.Advice {
	var tags []string
	if s.cfg.Rules != nil {
		for _, rule := range s.cfg.Rules() {
			if rule.ID == a.RuleID {
				tags = rule.Tags
				break
			}
		}
	}
	return cloudflare.Suggest(cloudflare.Input{AlertID: a.ID, RuleID: a.RuleID, Fields: a.Fields, Tags: tags, Self: s.clientIP(r)})
}

func (s *Server) cfAlertView(r *http.Request, a alert.Stored) cfView {
	v := cfView{Advice: s.cfAdvice(r, a), Pushed: map[string]bool{}}
	q := r.URL.Query()
	v.Done, v.Failed = q.Get("cf"), q.Get("cferr")
	cf := s.cfg.Cloudflare
	if cf == nil {
		return v
	}
	v.Enabled, v.Zone = true, cf.Zone
	if len(v.Suggestions) == 0 {
		return v
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	existing, err := cf.List(ctx)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	for _, sg := range v.Suggestions {
		for _, e := range existing {
			if e.Kind == sg.Action.Kind && e.Mode == sg.Action.Mode &&
				(e.Value == sg.Action.Value || e.Value == sg.Action.Expression) {
				v.Pushed[sg.ID] = true
			}
		}
	}
	return v
}

func (s *Server) alertCloudflare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok || s.cfg.Cloudflare == nil {
		http.NotFound(w, r)
		return
	}
	a, err := s.cfg.Alerts.Get(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// The click names a suggestion; the rule itself is built again here, so
	// nothing from the form ends up in Cloudflare.
	sg, found := s.cfAdvice(r, a).Find(r.PostFormValue("suggestion"))
	if !found {
		http.Error(w, "okänt förslag", http.StatusBadRequest)
		return
	}
	back := "/alerts/" + strconv.FormatInt(id, 10)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ip := s.clientIP(r)
	ruleID, err := s.cfg.Cloudflare.Push(ctx, sg.Action)
	if err != nil {
		s.cfg.Log.Warn("cloudflare push failed", "suggestion", sg.ID, "alert", id, "err", err, "remote", ip)
		http.Redirect(w, r, back+"?cferr="+url.QueryEscape(err.Error())+"#cloudflare", http.StatusSeeOther)
		return
	}
	s.cfg.Log.Info("cloudflare rule created", "suggestion", sg.ID, "alert", id, "cloudflare_id", ruleID, "remote", ip)
	s.auditMessage(ip, fmt.Sprintf("cloudflare rule created: %s (%s) for alert %d", sg.Title, sg.ID, id))
	http.Redirect(w, r, back+"?cf="+url.QueryEscape(sg.Title)+"#cloudflare", http.StatusSeeOther)
}

func (s *Server) cloudflarePage(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Enabled": s.cfg.Cloudflare != nil, "Removed": r.URL.Query().Get("removed"), "Failed": r.URL.Query().Get("cferr")}
	if cf := s.cfg.Cloudflare; cf != nil {
		data["Zone"] = cf.Zone
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		list, err := cf.List(ctx)
		if err != nil {
			data["Error"] = err.Error()
		}
		data["Rules"] = list
	}
	s.render(w, "cloudflare", data)
}

func (s *Server) cloudflareRemove(w http.ResponseWriter, r *http.Request) {
	cf := s.cfg.Cloudflare
	if cf == nil {
		http.NotFound(w, r)
		return
	}
	kind, id := r.PostFormValue("kind"), r.PostFormValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ip := s.clientIP(r)
	rule, err := cf.Remove(ctx, kind, id)
	if err != nil {
		s.cfg.Log.Warn("cloudflare remove failed", "kind", kind, "id", id, "err", err, "remote", ip)
		http.Redirect(w, r, "/cloudflare?cferr="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	s.cfg.Log.Info("cloudflare rule removed", "kind", kind, "id", id, "remote", ip)
	s.auditMessage(ip, fmt.Sprintf("cloudflare rule removed: %s %s %s", rule.Kind, rule.Mode, rule.Value))
	http.Redirect(w, r, "/cloudflare?removed="+url.QueryEscape(rule.Value), http.StatusSeeOther)
}
