// Package cloudflare pushes blocking rules to a Cloudflare zone: IP access
// rules for single addresses and networks, and custom WAF rules for
// requests that match an expression. It only touches rules it created
// itself, which it recognises by the "socd:" prefix in their note.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Prefix starts the note or description of every rule socd creates.
const Prefix = "socd:"

// Kinds of rule.
const (
	KindIP  = "ip"  // IP access rule: one address or network, every site in the zone
	KindWAF = "waf" // custom WAF rule: a filter expression
)

// Modes. Cloudflare's free plan supports both for access rules and custom rules.
const (
	ModeBlock     = "block"
	ModeChallenge = "managed_challenge"
)

// Action is one rule to create.
type Action struct {
	Kind       string // KindIP or KindWAF
	Mode       string // ModeBlock or ModeChallenge
	Target     string // KindIP: "ip", "ip6" or "ip_range"
	Value      string // KindIP: the address or CIDR
	Expression string // KindWAF: Cloudflare rules language
	Note       string // without Prefix
}

// Rule is a rule socd created, as Cloudflare reports it.
type Rule struct {
	Kind    string
	ID      string
	Mode    string
	Value   string // address, network or expression
	Note    string // without Prefix
	Created time.Time
}

// Client talks to the Cloudflare API for one zone.
type Client struct {
	Token   string
	Zone    string // zone name, e.g. example.com
	BaseURL string // default https://api.cloudflare.com/client/v4
	HTTP    *http.Client

	mu     sync.Mutex
	zoneID string
}

const customPhase = "http_request_firewall_custom"

// APIError is an error Cloudflare returned.
type APIError struct {
	Status   int
	Messages []string
}

func (e *APIError) Error() string {
	if len(e.Messages) == 0 {
		return fmt.Sprintf("cloudflare: HTTP %d", e.Status)
	}
	return "cloudflare: " + strings.Join(e.Messages, "; ")
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  []apiMessage    `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type apiMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	base := c.BaseURL
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare: %w", err)
	}
	defer resp.Body.Close()
	var env envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&env); err != nil {
		return &APIError{Status: resp.StatusCode, Messages: []string{"unreadable response"}}
	}
	if !env.Success || resp.StatusCode >= 300 {
		e := &APIError{Status: resp.StatusCode}
		for _, m := range env.Errors {
			e.Messages = append(e.Messages, fmt.Sprintf("%s (%d)", m.Message, m.Code))
		}
		return e
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

// ZoneID looks up the zone's ID once.
func (c *Client) ZoneID(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.zoneID != "" {
		return c.zoneID, nil
	}
	var zones []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.do(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(c.Zone), nil, &zones); err != nil {
		return "", err
	}
	for _, z := range zones {
		if strings.EqualFold(z.Name, c.Zone) {
			c.zoneID = z.ID
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: zone %q not found (does the token cover it?)", c.Zone)
}

// Push creates the rule and returns its ID.
func (c *Client) Push(ctx context.Context, a Action) (string, error) {
	if a.Mode != ModeBlock && a.Mode != ModeChallenge {
		return "", fmt.Errorf("cloudflare: bad mode %q", a.Mode)
	}
	zid, err := c.ZoneID(ctx)
	if err != nil {
		return "", err
	}
	note := Prefix + " " + a.Note
	switch a.Kind {
	case KindIP:
		var res struct {
			ID string `json:"id"`
		}
		body := map[string]any{
			"mode":          a.Mode,
			"configuration": map[string]string{"target": a.Target, "value": a.Value},
			"notes":         note,
		}
		if err := c.do(ctx, http.MethodPost, "/zones/"+zid+"/firewall/access_rules/rules", body, &res); err != nil {
			return "", err
		}
		return res.ID, nil
	case KindWAF:
		rule := map[string]any{"action": a.Mode, "expression": a.Expression, "description": note, "enabled": true}
		rs, err := c.customRuleset(ctx, zid)
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
			// No custom rules yet: create the phase's entry point with this rule.
			var created ruleset
			if err := c.do(ctx, http.MethodPut, "/zones/"+zid+"/rulesets/phases/"+customPhase+"/entrypoint",
				map[string]any{"rules": []any{rule}}, &created); err != nil {
				return "", err
			}
			for _, r := range created.Rules {
				if r.Description == note && r.Expression == a.Expression {
					return r.ID, nil
				}
			}
			return "", nil
		}
		if err != nil {
			return "", err
		}
		var updated ruleset
		if err := c.do(ctx, http.MethodPost, "/zones/"+zid+"/rulesets/"+rs.ID+"/rules", rule, &updated); err != nil {
			return "", err
		}
		// The new rule is appended last.
		if n := len(updated.Rules); n > 0 {
			return updated.Rules[n-1].ID, nil
		}
		return "", nil
	}
	return "", fmt.Errorf("cloudflare: bad kind %q", a.Kind)
}

type ruleset struct {
	ID    string `json:"id"`
	Rules []struct {
		ID          string    `json:"id"`
		Action      string    `json:"action"`
		Expression  string    `json:"expression"`
		Description string    `json:"description"`
		LastUpdated time.Time `json:"last_updated"`
	} `json:"rules"`
}

func (c *Client) customRuleset(ctx context.Context, zid string) (*ruleset, error) {
	var rs ruleset
	if err := c.do(ctx, http.MethodGet, "/zones/"+zid+"/rulesets/phases/"+customPhase+"/entrypoint", nil, &rs); err != nil {
		return nil, err
	}
	return &rs, nil
}

// List returns the rules socd created, access rules first.
func (c *Client) List(ctx context.Context) ([]Rule, error) {
	zid, err := c.ZoneID(ctx)
	if err != nil {
		return nil, err
	}
	var out []Rule
	for page := 1; page <= 20; page++ {
		var res []struct {
			ID            string    `json:"id"`
			Mode          string    `json:"mode"`
			Notes         string    `json:"notes"`
			CreatedOn     time.Time `json:"created_on"`
			Configuration struct {
				Value string `json:"value"`
			} `json:"configuration"`
		}
		q := fmt.Sprintf("?per_page=100&page=%d&notes=%s", page, url.QueryEscape(Prefix))
		if err := c.do(ctx, http.MethodGet, "/zones/"+zid+"/firewall/access_rules/rules"+q, nil, &res); err != nil {
			return nil, err
		}
		for _, r := range res {
			if note, ok := strings.CutPrefix(r.Notes, Prefix); ok {
				out = append(out, Rule{Kind: KindIP, ID: r.ID, Mode: r.Mode, Value: r.Configuration.Value,
					Note: strings.TrimSpace(note), Created: r.CreatedOn})
			}
		}
		if len(res) < 100 {
			break
		}
	}
	rs, err := c.customRuleset(ctx, zid)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, r := range rs.Rules {
		if note, ok := strings.CutPrefix(r.Description, Prefix); ok {
			out = append(out, Rule{Kind: KindWAF, ID: r.ID, Mode: r.Action, Value: r.Expression,
				Note: strings.TrimSpace(note), Created: r.LastUpdated})
		}
	}
	return out, nil
}

// Remove deletes a rule socd created and returns it. It refuses rules
// without the prefix.
func (c *Client) Remove(ctx context.Context, kind, id string) (Rule, error) {
	rules, err := c.List(ctx)
	if err != nil {
		return Rule{}, err
	}
	var target *Rule
	for i := range rules {
		if rules[i].Kind == kind && rules[i].ID == id {
			target = &rules[i]
			break
		}
	}
	if target == nil {
		return Rule{}, fmt.Errorf("cloudflare: no rule %s/%s created by socd", kind, id)
	}
	zid, err := c.ZoneID(ctx)
	if err != nil {
		return Rule{}, err
	}
	switch kind {
	case KindIP:
		err = c.do(ctx, http.MethodDelete, "/zones/"+zid+"/firewall/access_rules/rules/"+url.PathEscape(id), nil, nil)
	default:
		var rs *ruleset
		if rs, err = c.customRuleset(ctx, zid); err == nil {
			err = c.do(ctx, http.MethodDelete, "/zones/"+zid+"/rulesets/"+rs.ID+"/rules/"+url.PathEscape(id), nil, nil)
		}
	}
	return *target, err
}
