package cloudflare

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Config holds the API token and the account that gets IP Access rules.
type Config struct {
	Token     string
	AccountID string
	BaseURL   string       // default https://api.cloudflare.com/client/v4
	HTTP      *http.Client // default: 20 s timeout
}

// LoadConfig reads a file of key=value lines:
//
//	token=<API token>
//	account_id=<account id>
//
// Lines starting with # are ignored.
func LoadConfig(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	var c Config
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return Config{}, fmt.Errorf("cloudflare: %s: line without '=': %q", path, k)
		}
		switch strings.TrimSpace(k) {
		case "token":
			c.Token = strings.TrimSpace(v)
		case "account_id":
			c.AccountID = strings.TrimSpace(v)
		default:
			return Config{}, fmt.Errorf("cloudflare: %s: unknown key %q", path, k)
		}
	}
	if err := sc.Err(); err != nil {
		return Config{}, err
	}
	if c.Token == "" || c.AccountID == "" {
		return Config{}, fmt.Errorf("cloudflare: %s needs both token and account_id", path)
	}
	return c, nil
}

// Client talks to the Cloudflare API.
type Client struct {
	cfg   Config
	mu    sync.Mutex
	zones map[string]string // host name -> zone id
}

// New returns a Client.
func New(cfg Config) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://api.cloudflare.com/client/v4"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 20 * time.Second}
	}
	return &Client{cfg: cfg, zones: map[string]string{}}
}

// Ref identifies a rule socd created, so it can be removed again.
type Ref struct {
	Kind      string
	ScopeID   string // account id for access rules, zone id for custom rules
	RulesetID string // custom rules only
	RuleID    string
}

// APIError is an error reported by Cloudflare.
type APIError struct {
	Status   int
	Messages []string
}

func (e *APIError) Error() string {
	if len(e.Messages) == 0 {
		return fmt.Sprintf("cloudflare: HTTP %d", e.Status)
	}
	return fmt.Sprintf("cloudflare: HTTP %d: %s", e.Status, strings.Join(e.Messages, "; "))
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

func (c *Client) do(ctx context.Context, method, path string, body, result any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return &APIError{Status: resp.StatusCode, Messages: []string{"svar som inte är JSON"}}
	}
	if resp.StatusCode/100 != 2 || !env.Success {
		e := &APIError{Status: resp.StatusCode}
		for _, m := range env.Errors {
			e.Messages = append(e.Messages, fmt.Sprintf("%d %s", m.Code, m.Message))
		}
		return e
	}
	if result != nil {
		return json.Unmarshal(env.Result, result)
	}
	return nil
}

// Push creates the rule a suggestion describes. note is stored with the
// rule in Cloudflare so it can be traced back to socd.
func (c *Client) Push(ctx context.Context, s Suggestion, note string) (Ref, error) {
	switch s.Kind {
	case KindAccessRule:
		return c.pushAccessRule(ctx, s, note)
	case KindCustomRule:
		return c.pushCustomRule(ctx, s, note)
	}
	return Ref{}, fmt.Errorf("cloudflare: unknown kind %q", s.Kind)
}

func (c *Client) pushAccessRule(ctx context.Context, s Suggestion, note string) (Ref, error) {
	body := map[string]any{
		"mode":          s.Mode,
		"configuration": map[string]string{"target": s.Target, "value": s.Value},
		"notes":         note,
	}
	var res struct {
		ID string `json:"id"`
	}
	path := "/accounts/" + url.PathEscape(c.cfg.AccountID) + "/firewall/access_rules/rules"
	if err := c.do(ctx, http.MethodPost, path, body, &res); err != nil {
		return Ref{}, err
	}
	return Ref{Kind: KindAccessRule, ScopeID: c.cfg.AccountID, RuleID: res.ID}, nil
}

const customPhase = "http_request_firewall_custom"

type ruleset struct {
	ID    string `json:"id"`
	Rules []struct {
		ID          string `json:"id"`
		Description string `json:"description"`
	} `json:"rules"`
}

func (c *Client) pushCustomRule(ctx context.Context, s Suggestion, note string) (Ref, error) {
	zone, err := c.zoneFor(ctx, s.Host)
	if err != nil {
		return Ref{}, err
	}
	rule := map[string]any{
		"action":      s.Action,
		"expression":  s.Expression,
		"description": note,
		"enabled":     true,
	}
	entry := "/zones/" + url.PathEscape(zone) + "/rulesets/phases/" + customPhase + "/entrypoint"
	var rs ruleset
	err = c.do(ctx, http.MethodGet, entry, nil, &rs)
	var apiErr *APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound:
		// The zone has no custom rules yet: create the entry point with ours.
		err = c.do(ctx, http.MethodPut, entry, map[string]any{"rules": []any{rule}}, &rs)
	case err == nil:
		err = c.do(ctx, http.MethodPost, "/zones/"+url.PathEscape(zone)+"/rulesets/"+url.PathEscape(rs.ID)+"/rules", rule, &rs)
	}
	if err != nil {
		return Ref{}, err
	}
	// New rules go last; take the last one with our description.
	for i := len(rs.Rules) - 1; i >= 0; i-- {
		if rs.Rules[i].Description == note {
			return Ref{Kind: KindCustomRule, ScopeID: zone, RulesetID: rs.ID, RuleID: rs.Rules[i].ID}, nil
		}
	}
	return Ref{}, fmt.Errorf("cloudflare: rule created but not found in ruleset %s", rs.ID)
}

// Remove deletes a rule socd created. A rule that is already gone is not
// an error.
func (c *Client) Remove(ctx context.Context, r Ref) error {
	var path string
	switch r.Kind {
	case KindAccessRule:
		path = "/accounts/" + url.PathEscape(r.ScopeID) + "/firewall/access_rules/rules/" + url.PathEscape(r.RuleID)
	case KindCustomRule:
		path = "/zones/" + url.PathEscape(r.ScopeID) + "/rulesets/" + url.PathEscape(r.RulesetID) + "/rules/" + url.PathEscape(r.RuleID)
	default:
		return fmt.Errorf("cloudflare: unknown kind %q", r.Kind)
	}
	err := c.do(ctx, http.MethodDelete, path, nil, nil)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
		return nil
	}
	return err
}

// zoneFor finds the zone serving host by trying host and its parents.
func (c *Client) zoneFor(ctx context.Context, host string) (string, error) {
	c.mu.Lock()
	id, ok := c.zones[host]
	c.mu.Unlock()
	if ok {
		return id, nil
	}
	labels := strings.Split(host, ".")
	for i := 0; i+1 < len(labels); i++ {
		name := strings.Join(labels[i:], ".")
		var zs []struct {
			ID string `json:"id"`
		}
		q := url.Values{"name": {name}, "account.id": {c.cfg.AccountID}}
		if err := c.do(ctx, http.MethodGet, "/zones?"+q.Encode(), nil, &zs); err != nil {
			return "", err
		}
		if len(zs) > 0 {
			c.mu.Lock()
			c.zones[host] = zs[0].ID
			c.mu.Unlock()
			return zs[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: ingen zon i kontot för %s", host)
}

// Valid reports whether the config looks right before it is tried: an
// account id of 32 hex digits and a token without spaces or line breaks.
func (c Config) Valid() error {
	if !accountID.MatchString(c.AccountID) {
		return errors.New("konto-id ska vara 32 tecken 0-9 och a-f")
	}
	if !apiToken.MatchString(c.Token) {
		return errors.New("token ska vara 20–200 tecken: bokstäver, siffror, - och _")
	}
	return nil
}

var (
	accountID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	apiToken  = regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`)
)

// SaveConfig writes the config so that LoadConfig reads it back. The file
// is replaced atomically and only its owner can read it.
func SaveConfig(path string, c Config) error {
	if err := c.Valid(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cloudflare-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := fmt.Fprintf(tmp, "token=%s\naccount_id=%s\n", c.Token, c.AccountID); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Verify checks that the token works and may read the account's IP Access
// rules and its zones.
func (c *Client) Verify(ctx context.Context) error {
	var rules []json.RawMessage
	if err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(c.cfg.AccountID)+"/firewall/access_rules/rules?per_page=1", nil, &rules); err != nil {
		return fmt.Errorf("IP Access rules: %w", err)
	}
	var zones []json.RawMessage
	q := url.Values{"account.id": {c.cfg.AccountID}, "per_page": {"1"}}
	if err := c.do(ctx, http.MethodGet, "/zones?"+q.Encode(), nil, &zones); err != nil {
		return fmt.Errorf("zoner: %w", err)
	}
	if len(zones) == 0 {
		return errors.New("token ser inga zoner: ge den Zone: Read för alla zoner")
	}
	return nil
}

// AccountID returns the account the client works on.
func (c *Client) AccountID() string { return c.cfg.AccountID }
