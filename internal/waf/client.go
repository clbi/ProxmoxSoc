package waf

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	pageSize  = 1000 // the API's maximum, also for how many rules one call decides on
	maxPages  = 50
	maxAnswer = 32 << 20
)

// MaxDecisions is how many rules Decide takes at once.
const MaxDecisions = pageSize

// Client talks to the admin API of one WAF.
type Client struct {
	cfg  Config
	http *http.Client
}

// New returns a Client for a normalized Config.
func New(cfg Config) *Client {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CA != "" {
		// Only this certificate is trusted, not every public authority too.
		tc.RootCAs = x509.NewCertPool()
		tc.RootCAs.AppendCertsFromPEM([]byte(cfg.CA))
	}
	return &Client{cfg: cfg, http: &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tc, ForceAttemptHTTP2: true,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConns:        2, IdleConnTimeout: time.Minute,
		},
		// The API never redirects, so a redirect comes from something else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Status describes the WAF and the apps it protects.
type Status struct {
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	Apps      []App     `json:"apps"`
	// Client is whose token was used. Older WAFs leave it out.
	Client *Caller `json:"client"`
}

// ReadOnly reports whether the token is known not to allow decisions.
func (s Status) ReadOnly() bool { return s.Client != nil && s.Client.Access == "read" }

// Caller is a client of the admin API.
type Caller struct {
	Name   string `json:"name"`
	Access string `json:"access"` // read, operate or full
}

// App is one protected application.
type App struct {
	Name         string   `json:"name"`
	Domains      []string `json:"domains"`
	ApprovalMode string   `json:"approval_mode"` // approve or auto
}

// Map is what the WAF has learned about an app.
type Map struct {
	UpdatedAt time.Time  `json:"updated_at"`
	Endpoints []Endpoint `json:"endpoints"`
}

// Endpoint is a method and a path template. Its names come from visitors.
type Endpoint struct {
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Requests  int64     `json:"requests"`
	Sources   int       `json:"sources"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Statuses  []int     `json:"statuses"`
	Fields    []Field   `json:"fields"`
}

// Field is one input of an endpoint.
type Field struct {
	In        string   `json:"in"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Required  bool     `json:"required"`
	Sensitive bool     `json:"sensitive"`
	Min       *float64 `json:"min"`
	Max       *float64 `json:"max"`
	MaxLength *int     `json:"max_length"`
	Sources   int      `json:"sources"`
}

// Rule states.
const (
	StateProposed = "proposed"
	StateActive   = "active"
	StatePaused   = "paused"
	StateRejected = "rejected"
	StateRetired  = "retired"
)

// Rule is a learned rule or an access rule.
type Rule struct {
	ID          string   `json:"id"`
	Version     int64    `json:"version"`
	Kind        string   `json:"kind"`
	State       string   `json:"state"`
	Endpoint    string   `json:"endpoint"`
	Condition   string   `json:"condition"`
	Explanation string   `json:"explanation"`
	Evidence    Evidence `json:"evidence"`
	Trial       *Trial   `json:"trial"`
	// Pending is a change to a rule that already exists. Decisions are then
	// about the change.
	Pending *Pending    `json:"pending"`
	History []RuleEvent `json:"history"`
}

// Undecided reports whether the rule waits for a person.
func (r Rule) Undecided() bool { return r.State == StateProposed || r.Pending != nil }

// Evidence is what a rule is based on.
type Evidence struct {
	Requests  int64     `json:"requests"`
	Sources   int       `json:"sources"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Finding   string    `json:"finding"`
}

// Trial counts what a rule would have done while it was not enforced.
type Trial struct {
	Since        time.Time `json:"since"`
	Requests     int64     `json:"requests"`
	WouldBlock   int64     `json:"would_block"`
	Undetermined int64     `json:"undetermined"`
}

// Pending is a proposed change to a rule.
type Pending struct {
	Remove      bool   `json:"remove"`
	Loosens     bool   `json:"loosens"`
	Condition   string `json:"condition"`
	Explanation string `json:"explanation"`
}

// RuleEvent is one step in a rule's history.
type RuleEvent struct {
	Time    time.Time `json:"time"`
	Version int64     `json:"version"`
	State   string    `json:"state"`
	Reason  string    `json:"reason"`
	By      string    `json:"by"`     // person or waf
	Client  string    `json:"client"` // whose token was used, if a person decided
	Actor   string    `json:"actor"`  // who it was, according to the client
}

// Choice is a rule and the version of it that the operator saw.
type Choice struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
}

// Outcome is what became of a Choice. Rule is nil if Err is set.
type Outcome struct {
	ID   string    `json:"id"`
	Rule *Rule     `json:"rule"`
	Err  *APIError `json:"error"`
}

// Error codes from the API that the web interface explains.
const (
	CodeRuleChanged        = "rule_changed"
	CodeInvalidState       = "invalid_state"
	CodeNotFound           = "not_found"
	CodeUnknownApp         = "unknown_app"
	CodeUnauthorized       = "unauthorized"
	CodeInsufficientAccess = "insufficient_access"
	CodeHostNotAllowed     = "host_not_allowed"
	CodeInvalidBody        = "invalid_body"
	CodeTrustedProxy       = "trusted_proxy"
	CodePathInUse          = "path_in_use"
)

// APIError is an error that the WAF answered with.
type APIError struct {
	Status  int    `json:"-"` // 0 for one rule of several
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("waf: HTTP %d", e.Status)
	}
	return fmt.Sprintf("waf: %s: %s", e.Code, e.Message)
}

// Explain says in words what went wrong and what to do about it. The text
// never contains the token.
func Explain(err error) string {
	var api *APIError
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var timeout net.Error
	switch {
	case errors.As(err, &api):
		switch api.Code {
		case CodeUnauthorized:
			return "The WAF did not accept the token."
		case CodeInsufficientAccess:
			return "The token may only read. Give socd's client access: operate in waf.yaml and reload the WAF."
		case CodeHostNotAllowed:
			return "The WAF does not answer to this name. Add it to allowed_hosts under admin in waf.yaml."
		case CodeInvalidBody:
			return "The WAF did not understand socd. It is probably too old: build it from commit 7c28932 or later."
		case CodeTrustedProxy:
			return "The address belongs to a proxy in front of the WAF. Blocking it would shut out everyone behind it."
		case CodeUnknownApp:
			return "The WAF no longer has this app."
		case "":
			return fmt.Sprintf("The address answered with HTTP %d, but not like the WAF's admin API.", api.Status)
		}
		return fmt.Sprintf("The WAF answered with an error: %s (%s).", api.Message, api.Code)
	case errors.As(err, &unknown):
		return "The WAF's certificate is not trusted. Paste admin-cert.pem, or the authority that signed it, in the settings."
	case errors.As(err, &name):
		return "The WAF's certificate is for another name than the one in the address."
	case errors.As(err, &invalid):
		return "The WAF's certificate is not valid. It may have expired."
	case errors.Is(err, http.ErrSchemeMismatch):
		return "The WAF answers with plain HTTP. Turn on admin.tls in waf.yaml."
	case errors.As(err, &timeout) && timeout.Timeout():
		return "The WAF did not answer in time."
	}
	return "The WAF cannot be reached: " + err.Error()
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
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.URL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return err
	}
	if len(raw) > maxAnswer {
		return fmt.Errorf("the answer is larger than %d MiB", maxAnswer>>20)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		var e struct {
			Error APIError `json:"error"`
		}
		json.Unmarshal(raw, &e) // not JSON: the status has to do
		e.Error.Status = resp.StatusCode
		return &e.Error
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return fmt.Errorf("the answer is not what the admin API sends: %w", err)
	}
	return nil
}

// Status returns the WAF's version and apps. It is also the way to check that
// the address, certificate and token work.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	err := c.do(ctx, http.MethodGet, "/v1/status", nil, &s)
	if err == nil && s.Version == "" && s.Apps == nil {
		err = &APIError{Status: http.StatusOK}
	}
	return s, err
}

func appPath(app, rest string) string { return "/v1/apps/" + url.PathEscape(app) + rest }

// Map returns what the WAF has learned about an app.
func (c *Client) Map(ctx context.Context, app string) (Map, error) {
	var m Map
	err := c.do(ctx, http.MethodGet, appPath(app, "/map"), nil, &m)
	return m, err
}

// Rules returns all of an app's rules, whatever their state.
func (c *Client) Rules(ctx context.Context, app string) ([]Rule, error) {
	var out []Rule
	q := url.Values{"limit": {strconv.Itoa(pageSize)}}
	for range maxPages {
		var page struct {
			Items []Rule `json:"items"`
			Next  string `json:"next_cursor"`
		}
		if err := c.do(ctx, http.MethodGet, appPath(app, "/rules?"+q.Encode()), nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if page.Next == "" {
			return out, nil
		}
		q.Set("cursor", page.Next)
	}
	return nil, fmt.Errorf("the app has more than %d rules", maxPages*pageSize)
}

// maxActor is the longest actor, in bytes, that the API takes.
const maxActor = 200

// clean makes a text that the API accepts, of at most n bytes.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	for len(s) > n {
		_, last := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-last]
	}
	return s
}

// Decide approves or rejects rules. Each succeeds or fails on its own. An
// error means that the outcome is unknown, unless it is an *APIError. actor is
// who decided, for the WAF's history, and can be empty.
func (c *Client) Decide(ctx context.Context, app string, approve bool, actor string, choices []Choice) ([]Outcome, error) {
	verb := "reject"
	if approve {
		verb = "approve"
	}
	var res struct {
		Items []Outcome `json:"items"`
	}
	body := map[string]any{"rules": choices}
	if actor = clean(actor, maxActor); actor != "" {
		body["actor"] = actor
	}
	if err := c.do(ctx, http.MethodPost, appPath(app, "/rules/"+verb), body, &res); err != nil {
		return nil, err
	}
	if len(res.Items) != len(choices) {
		return nil, fmt.Errorf("the WAF answered for %d rules out of %d", len(res.Items), len(choices))
	}
	return res.Items, nil
}

// Block is an address or a network that the WAF refuses in all apps, or the
// start of a path that it refuses in one app or all.
type Block struct {
	ID string `json:"id"`
	// Either Network or PathPrefix is set.
	Network    netip.Prefix `json:"network"`
	PathPrefix string       `json:"path_prefix"` // in lower case
	App        string       `json:"app"`         // only with PathPrefix; empty for all apps
	Reason     string       `json:"reason"`
	CreatedAt  time.Time    `json:"created_at"`
	CreatedBy  string       `json:"created_by"` // the client whose token was used
	ExpiresAt  time.Time    `json:"expires_at"` // zero: until it is removed
	Refused    int64        `json:"refused"`    // requests since the WAF started
}

// Target is what is blocked: a path, a network, or only the address if it is
// a single one.
func (b Block) Target() string {
	if b.PathPrefix != "" {
		return b.PathPrefix
	}
	if b.Network.IsSingleIP() {
		return b.Network.Addr().String()
	}
	return b.Network.String()
}

// Blocks returns the blocks in force, newest first.
func (c *Client) Blocks(ctx context.Context) ([]Block, error) {
	var out []Block
	q := url.Values{"limit": {strconv.Itoa(pageSize)}}
	for range maxPages {
		var page struct {
			Items []Block `json:"items"`
			Next  string  `json:"next_cursor"`
		}
		if err := c.do(ctx, http.MethodGet, "/v1/blocks?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if page.Next == "" {
			return out, nil
		}
		q.Set("cursor", page.Next)
	}
	return nil, fmt.Errorf("the WAF has more than %d blocks", maxPages*pageSize)
}

// maxReason is the longest reason, in bytes, that the API takes.
const maxReason = 500

// BlockRequest is what to block. Either Network or PathPrefix is set.
type BlockRequest struct {
	Network    netip.Prefix
	PathPrefix string
	App        string // only with PathPrefix; empty for all apps
	Force      bool   // block a path even if visitors use it
	Reason     string
	ExpiresAt  time.Time // zero: until it is removed
}

// Covering returns the block that covers most narrowly all of what r would
// block, or nil.
func Covering(blocks []Block, r BlockRequest) *Block {
	var found *Block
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

// Block adds a block. Blocking the same thing again replaces the reason and
// the end.
func (c *Client) Block(ctx context.Context, r BlockRequest) (Block, error) {
	body := map[string]any{"reason": clean(r.Reason, maxReason)}
	if r.PathPrefix != "" {
		body["path_prefix"] = r.PathPrefix
		if r.App != "" {
			body["app"] = r.App
		}
		if r.Force {
			body["force"] = true
		}
	} else {
		body["address"] = r.Network.String()
	}
	if !r.ExpiresAt.IsZero() {
		body["expires_at"] = r.ExpiresAt.UTC()
	}
	var b Block
	err := c.do(ctx, http.MethodPost, "/v1/blocks", body, &b)
	return b, err
}

// Unblock removes a block and returns what it was.
func (c *Client) Unblock(ctx context.Context, id string) (Block, error) {
	var b Block
	err := c.do(ctx, http.MethodDelete, "/v1/blocks/"+url.PathEscape(id), struct{}{}, &b)
	return b, err
}
