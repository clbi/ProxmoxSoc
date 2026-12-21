package web

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const oidcSecret = "client secret/+"

// fakeIdP is an OpenID Connect provider that signs in whoever comes.
type fakeIdP struct {
	ts     *httptest.Server
	key    *rsa.PrivateKey
	kid    string
	claims map[string]any // overrides
	alg    string
	badSig bool
	nonce  string
	pkce   string // challenge from the last authorization request
}

func newIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{key: key, kid: "k1", alg: "RS256", claims: map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"issuer": p.ts.URL, "authorization_endpoint": p.ts.URL + "/auth",
			"token_endpoint": p.ts.URL + "/token", "jwks_uri": p.ts.URL + "/jwks"})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": p.kid,
			"n": b64.EncodeToString(p.key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(p.key.E)).Bytes())}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, sec, _ := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if id != "socd" || sec != url.QueryEscape(oidcSecret) || r.PostFormValue("code") != "the-code" ||
			r.PostFormValue("redirect_uri") != testOrigin+"/oidc/callback" || b64.EncodeToString(sum[:]) != p.pkce {
			writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
			return
		}
		writeJSON(w, 200, map[string]string{"id_token": p.token()})
	})
	p.ts = httptest.NewTLSServer(mux)
	t.Cleanup(p.ts.Close)
	return p
}

func (p *fakeIdP) token() string {
	c := map[string]any{"iss": p.ts.URL, "aud": "socd", "sub": "u1", "preferred_username": "anna",
		"nonce": p.nonce, "groups": []string{"ekonomi", "admins"}, "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range p.claims {
		c[k] = v
	}
	hb, _ := json.Marshal(map[string]string{"alg": p.alg, "kid": p.kid})
	cb, _ := json.Marshal(c)
	msg := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	sum := sha256.Sum256([]byte(msg))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if p.badSig {
		sig[10] ^= 1
	}
	return msg + "." + b64.EncodeToString(sig)
}

func setupOIDC(t *testing.T, adjust func(*Config)) (*env, *fakeIdP) {
	t.Helper()
	p := newIdP(t)
	return setupWith(t, func(c *Config) {
		c.OIDC = &OIDC{Issuer: p.ts.URL, ClientID: "socd", ClientSecret: oidcSecret, Origin: testOrigin,
			Groups: []string{"admins"}, Client: p.ts.Client()}
		if adjust != nil {
			adjust(c)
		}
	}), p
}

// begin starts a sign-in and returns the state the provider would send back.
func (e *env) begin(t *testing.T, p *fakeIdP, c *http.Client) string {
	t.Helper()
	resp, err := c.Get(e.ts.URL + "/oidc/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	u, _ := url.Parse(resp.Header.Get("Location"))
	q := u.Query()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(u.String(), p.ts.URL+"/auth?") ||
		q.Get("redirect_uri") != testOrigin+"/oidc/callback" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("login: %d %s", resp.StatusCode, u)
	}
	p.nonce, p.pkce = q.Get("nonce"), q.Get("code_challenge")
	return q.Get("state")
}

func (e *env) lastAudit() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.audit) == 0 {
		return ""
	}
	return e.audit[len(e.audit)-1].Message
}

func TestOIDCLogin(t *testing.T) {
	e, p := setupOIDC(t, nil)
	c := e.client()
	if _, page := e.get(t, c, "/login"); !strings.Contains(page, `href="/oidc/login"`) || !strings.Contains(page, `name="password"`) {
		t.Error("the login page must offer both single sign-on and the password")
	}
	state := e.begin(t, p, c)
	callback := "/oidc/callback?code=the-code&state=" + state
	code, page := e.get(t, c, callback)
	if code != http.StatusOK || !hasSession(c) || !strings.Contains(page, `url=/"`) {
		t.Fatalf("callback: %d %s", code, page)
	}
	if code, _ := e.get(t, c, "/"); code != http.StatusOK {
		t.Errorf("dashboard: %d", code)
	}
	if m := e.lastAudit(); m != `login succeeded from 127.0.0.1 with single sign-on as "anna"` {
		t.Errorf("audit: %q", m)
	}
	if code, page := e.get(t, c, "/passkeys"); code != http.StatusOK || !strings.Contains(page, "handled by the sign-in service") {
		t.Errorf("sign-in page: %d", code)
	}
	// The flow cookie is gone, so the same address does not work twice.
	if code, _ := e.get(t, c, callback); code != http.StatusBadRequest {
		t.Errorf("replay: %d", code)
	}

	// The provider changes its key.
	p.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	p.kid = "k2"
	c = e.client()
	if code, _ := e.get(t, c, "/oidc/callback?code=the-code&state="+e.begin(t, p, c)); code != http.StatusOK || !hasSession(c) {
		t.Errorf("after key change: %d", code)
	}
}

func TestOIDCRejected(t *testing.T) {
	e, p := setupOIDC(t, nil)
	cases := map[string]struct {
		change func()
		query  string // replaces code and state when set
		want   int
	}{
		"not in the group": {func() { p.claims["groups"] = []string{"ekonomi"} }, "", 403},
		"no groups":        {func() { p.claims["groups"] = nil }, "", 403},
		"wrong issuer":     {func() { p.claims["iss"] = "https://annan.se" }, "", 401},
		"other client":     {func() { p.claims["aud"] = []string{"valv"} }, "", 401},
		"expired":          {func() { p.claims["exp"] = time.Now().Add(-time.Hour).Unix() }, "", 401},
		"wrong nonce":      {func() { p.claims["nonce"] = "x" }, "", 401},
		"no user":          {func() { p.claims["sub"] = "" }, "", 401},
		"bad signature":    {func() { p.badSig = true }, "", 401},
		"alg none":         {func() { p.alg = "none" }, "", 401},
		"wrong code":       {func() {}, "code=x&state=STATE", 401},
		"wrong state":      {func() {}, "code=the-code&state=x", 400},
		"no state":         {func() {}, "code=the-code", 400},
		"refused":          {func() {}, "error=access_denied&state=STATE", 403},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p.claims, p.alg, p.badSig = map[string]any{}, "RS256", false
			tc.change()
			c := e.client()
			state := e.begin(t, p, c)
			q := tc.query
			if q == "" {
				q = "code=the-code&state=STATE"
			}
			code, _ := e.get(t, c, "/oidc/callback?"+strings.ReplaceAll(q, "STATE", state))
			if code != tc.want || hasSession(c) {
				t.Errorf("got %d, session %v; want %d", code, hasSession(c), tc.want)
			}
			if tc.want != 400 && !strings.HasPrefix(e.lastAudit(), "login failed from 127.0.0.1 with single sign-on") {
				t.Errorf("audit: %q", e.lastAudit())
			}
		})
	}
	// A flow cookie from someone else, or a forged one, is not accepted.
	forged := base64.RawURLEncoding.EncodeToString(append(make([]byte, 32), []byte(`{"s":"x","e":99999999999}`)...))
	req, _ := http.NewRequest("GET", e.ts.URL+"/oidc/callback?code=the-code&state=x", nil)
	req.AddCookie(&http.Cookie{Name: oidcCookie, Value: forged})
	resp, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("forged flow: %d", resp.StatusCode)
	}
}

func TestOIDCProviderDown(t *testing.T) {
	e, p := setupOIDC(t, nil)
	p.ts.Close()
	code, page := e.get(t, e.client(), "/oidc/login")
	if code != http.StatusBadGateway || !strings.Contains(page, `name="password"`) {
		t.Errorf("provider down: %d", code)
	}
	e.login(t) // the password still works
}

func TestOIDCConfig(t *testing.T) {
	good := OIDC{Issuer: "https://id.example.com", ClientID: "socd", ClientSecret: "x", Origin: testOrigin, Groups: []string{"admins"}}
	if _, err := newOIDC(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*OIDC){
		"http issuer": func(o *OIDC) { o.Issuer = "http://id.example.com" },
		"no origin":   func(o *OIDC) { o.Origin = "" },
		"no secret":   func(o *OIDC) { o.ClientSecret = "" },
		"no groups":   func(o *OIDC) { o.Groups = nil },
	} {
		o := good
		change(&o)
		if _, err := newOIDC(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
