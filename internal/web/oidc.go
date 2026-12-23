package web

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	oidcCookie   = "socd_oidc"
	oidcFlowTTL  = 10 * time.Minute
	oidcCallback = "/oidc/callback"
	oidcLeeway   = time.Minute // clock difference allowed on the ID token
	oidcMaxBody  = 1 << 20
)

// OIDC configures sign-in through an OpenID Connect provider (authorization
// code flow with PKCE). The provider must sign ID tokens with RS256.
type OIDC struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	// Origin is the address users browse to, such as
	// https://socd.example.com. The provider must allow the redirect
	// address <Origin>/oidc/callback.
	Origin string
	// Groups lists who may sign in: the ID token's "groups" claim must hold
	// at least one of them. It must not be empty, since everyone who gets in
	// can read all logs.
	Groups []string
	// Client reaches the provider (default: the system's CAs).
	Client *http.Client
}

// oidcProvider talks to the provider. It is contacted at the first sign-in
// and not at startup, so socd starts also when the provider is down.
type oidcProvider struct {
	cfg OIDC

	mu   sync.Mutex
	disc *oidcDiscovery
	keys map[string]*rsa.PublicKey
}

type oidcDiscovery struct {
	Issuer   string `json:"issuer"`
	AuthURL  string `json:"authorization_endpoint"`
	TokenURL string `json:"token_endpoint"`
	JWKSURL  string `json:"jwks_uri"`
}

// oidcFlow is a sign-in in progress, kept in a signed cookie.
type oidcFlow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
}

type idToken struct {
	Issuer   string   `json:"iss"`
	Audience audience `json:"aud"`
	Expires  float64  `json:"exp"`
	Nonce    string   `json:"nonce"`
	Subject  string   `json:"sub"`
	Username string   `json:"preferred_username"`
	Groups   []string `json:"groups"`
}

func (t *idToken) user() string {
	if t.Username != "" {
		return t.Username
	}
	return t.Subject
}

// audience is a string or a list of strings in the token.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

func newOIDC(cfg OIDC) (*oidcProvider, error) {
	for _, u := range []string{cfg.Issuer, cfg.Origin} {
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Host == "" {
			return nil, fmt.Errorf("web: oidc: %q: want an https:// address", u)
		}
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("web: oidc: client id and secret are required")
	}
	if len(cfg.Groups) == 0 {
		return nil, errors.New("web: oidc: at least one group that may sign in is required")
	}
	cfg.Origin = strings.TrimSuffix(cfg.Origin, "/")
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 15 * time.Second}
	}
	return &oidcProvider{cfg: cfg}, nil
}

func (p *oidcProvider) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := p.cfg.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, oidcMaxBody)).Decode(v)
}

func (p *oidcProvider) discover(ctx context.Context) (*oidcDiscovery, error) {
	p.mu.Lock()
	d := p.disc
	p.mu.Unlock()
	if d != nil {
		return d, nil
	}
	d = &oidcDiscovery{}
	if err := p.getJSON(ctx, strings.TrimSuffix(p.cfg.Issuer, "/")+"/.well-known/openid-configuration", d); err != nil {
		return nil, err
	}
	if d.Issuer != p.cfg.Issuer {
		return nil, fmt.Errorf("the provider states issuer %q, expected %q", d.Issuer, p.cfg.Issuer)
	}
	p.mu.Lock()
	p.disc = d
	p.mu.Unlock()
	return d, nil
}

func (p *oidcProvider) redirectURL() string { return p.cfg.Origin + oidcCallback }

func (p *oidcProvider) authURL(d *oidcDiscovery, f oidcFlow) string {
	sum := sha256.Sum256([]byte(f.Verifier))
	v := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {p.redirectURL()},
		"scope":                 {"openid profile groups"},
		"state":                 {f.State},
		"nonce":                 {f.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(d.AuthURL, "?") {
		sep = "&"
	}
	return d.AuthURL + sep + v.Encode()
}

// exchange trades the code for an ID token and verifies it.
func (p *oidcProvider) exchange(ctx context.Context, f oidcFlow, code string, now time.Time) (*idToken, error) {
	d, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {p.redirectURL()}, "code_verifier": {f.Verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	resp, err := p.cfg.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, oidcMaxBody)).Decode(&tok); err != nil {
		return nil, fmt.Errorf("token exchange: %s: %w", resp.Status, err)
	}
	if resp.StatusCode != http.StatusOK || tok.IDToken == "" {
		return nil, fmt.Errorf("token exchange: %s %q", resp.Status, tok.Error)
	}
	t, err := p.verify(ctx, tok.IDToken, now)
	if err != nil {
		return nil, err
	}
	if t.Nonce != f.Nonce {
		return nil, errors.New("wrong nonce in the ID token")
	}
	return t, nil
}

// key returns the provider's signing key, fetching the keys again when the
// id is unknown, since the provider may have changed keys.
func (p *oidcProvider) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	p.mu.Lock()
	k := p.keys[kid]
	p.mu.Unlock()
	if k != nil {
		return k, nil
	}
	d, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct{ Kty, Kid, N, E string } `json:"keys"`
	}
	if err := p.getJSON(ctx, d.JWKSURL, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, j := range set.Keys {
		n, err1 := base64.RawURLEncoding.DecodeString(j.N)
		e, err2 := base64.RawURLEncoding.DecodeString(j.E)
		if j.Kty != "RSA" || err1 != nil || err2 != nil {
			continue
		}
		keys[j.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	p.mu.Lock()
	p.keys = keys
	p.mu.Unlock()
	if k := keys[kid]; k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("unknown signing key %q", kid)
}

func (p *oidcProvider) verify(ctx context.Context, token string, now time.Time) (*idToken, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed ID token")
	}
	var raw [3][]byte
	for i, s := range parts {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil, errors.New("malformed ID token")
		}
		raw[i] = b
	}
	var header struct{ Alg, Kid string }
	if json.Unmarshal(raw[0], &header) != nil || header.Alg != "RS256" {
		return nil, errors.New("the ID token must be signed with RS256")
	}
	key, err := p.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], raw[2]) != nil {
		return nil, errors.New("wrong signature on the ID token")
	}
	var t idToken
	if err := json.Unmarshal(raw[1], &t); err != nil {
		return nil, fmt.Errorf("malformed ID token: %w", err)
	}
	switch {
	case t.Issuer != p.cfg.Issuer:
		return nil, errors.New("wrong issuer in the ID token")
	case !slices.Contains(t.Audience, p.cfg.ClientID):
		return nil, errors.New("the ID token was issued to another client")
	case now.Add(-oidcLeeway).Unix() >= int64(t.Expires):
		return nil, errors.New("the ID token has expired")
	case t.Subject == "":
		return nil, errors.New("the ID token names no user")
	}
	return &t, nil
}

func (p *oidcProvider) allowed(groups []string) bool {
	return slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(p.cfg.Groups, g) })
}

// setFlow keeps f in a signed cookie. It is SameSite=Lax, since the browser
// comes back from another site.
func (s *Server) setFlow(w http.ResponseWriter, f oidcFlow) {
	b, _ := json.Marshal(f)
	http.SetCookie(w, &http.Cookie{
		Name: oidcCookie, Path: "/oidc/", MaxAge: int(oidcFlowTTL.Seconds()),
		Value:    base64.RawURLEncoding.EncodeToString(append(s.auth.sign(b), b...)),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) flow(r *http.Request, now time.Time) (oidcFlow, bool) {
	var f oidcFlow
	c, err := r.Cookie(oidcCookie)
	if err != nil {
		return f, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) <= sha256.Size {
		return f, false
	}
	mac, b := raw[:sha256.Size], raw[sha256.Size:]
	if !hmac.Equal(mac, s.auth.sign(b)) || json.Unmarshal(b, &f) != nil {
		return f, false
	}
	return f, f.State != "" && now.Unix() < f.Expires
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) loginError(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	s.render(w, "login", s.loginData(msg))
}

// oidcLogin sends the browser to the provider.
func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	d, err := s.oidc.discover(r.Context())
	if err != nil {
		s.cfg.Log.Error("oidc: provider", "err", err)
		s.loginError(w, http.StatusBadGateway, "The sign-in service is not responding.")
		return
	}
	f := oidcFlow{State: randomToken(), Nonce: randomToken(), Verifier: randomToken(), Expires: s.cfg.now().Add(oidcFlowTTL).Unix()}
	s.setFlow(w, f)
	http.Redirect(w, r, s.oidc.authURL(d, f), http.StatusSeeOther)
}

// oidcFinish handles the browser coming back from the provider.
func (s *Server) oidcFinish(w http.ResponseWriter, r *http.Request) {
	now := s.cfg.now()
	ip := s.clientIP(r)
	f, ok := s.flow(r, now)
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/oidc/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	q := r.URL.Query()
	if !ok || !hmac.Equal([]byte(q.Get("state")), []byte(f.State)) {
		s.loginError(w, http.StatusBadRequest, "The sign-in took too long or was started in another window. Try again.")
		return
	}
	if e := q.Get("error"); e != "" {
		s.cfg.Log.Warn("oidc: refused by the provider", "error", e, "remote", ip)
		s.auditLogin(ip, false, "oidc", "")
		s.loginError(w, http.StatusForbidden, "The sign-in service did not let you in.")
		return
	}
	t, err := s.oidc.exchange(r.Context(), f, q.Get("code"), now)
	if err != nil {
		s.cfg.Log.Warn("oidc: login rejected", "err", err, "remote", ip)
		s.auditLogin(ip, false, "oidc", "")
		s.loginError(w, http.StatusUnauthorized, "The sign-in could not be verified. Try again.")
		return
	}
	if !s.oidc.allowed(t.Groups) {
		s.auditLogin(ip, false, "oidc", t.user())
		s.loginError(w, http.StatusForbidden, "Your account may not use socd.")
		return
	}
	s.auditLogin(ip, true, "oidc", t.user())
	s.auth.newSession(w, now, t.user())
	// Not a redirect: the browser came from another site, so it would leave
	// out the SameSite=Strict session cookie when following one.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, `<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/"><title>socd</title><a href="/">Continue to socd</a></html>`)
}
