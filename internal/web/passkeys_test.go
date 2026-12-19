package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const (
	testHost   = "socd.test"
	testOrigin = "https://" + testHost
)

var b64 = base64.RawURLEncoding

// softKey is a software authenticator: enough of a passkey to register
// and sign in, so the server's verification can be tested end to end.
type softKey struct {
	priv       *ecdsa.PrivateKey
	id         []byte
	userHandle []byte
	count      uint32
	synced     bool
	origin     string // origin the "browser" reports; testOrigin by default
}

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &softKey{priv: priv, id: id, origin: testOrigin}
}

func (k *softKey) flags(extra byte) byte {
	f := byte(0x01 | 0x04) // UP, UV
	if k.synced {
		f |= 0x08 | 0x10 // BE, BS
	}
	return f | extra
}

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

// create answers registration options the way navigator.credentials.create
// and passkey.js would.
func (k *softKey) create(t *testing.T, options []byte) []byte {
	t.Helper()
	var opts struct {
		PublicKey struct {
			Challenge string
			RP        struct{ ID string }
			User      struct{ ID string }
		}
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		t.Fatalf("options: %v: %s", err, options)
	}
	k.userHandle, _ = b64.DecodeString(opts.PublicKey.User.ID)
	pub := k.priv.PublicKey
	x, y := make([]byte, 32), make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: 2, Algorithm: -7},
		Curve:         1, XCoord: x, YCoord: y,
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(opts.PublicKey.RP.ID))
	var ad bytes.Buffer
	ad.Write(rpHash[:])
	ad.WriteByte(k.flags(0x40)) // AT
	binary.Write(&ad, binary.BigEndian, k.count)
	ad.Write(make([]byte, 16)) // AAGUID
	binary.Write(&ad, binary.BigEndian, uint16(len(k.id)))
	ad.Write(k.id)
	ad.Write(cose)
	att, err := webauthncbor.Marshal(struct {
		Fmt      string         `cbor:"fmt"`
		AttStmt  map[string]any `cbor:"attStmt"`
		AuthData []byte         `cbor:"authData"`
	}{"none", map[string]any{}, ad.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(k.clientData("webauthn.create", opts.PublicKey.Challenge)),
			"attestationObject": b64.EncodeToString(att),
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

// get answers login options the way navigator.credentials.get would.
func (k *softKey) get(t *testing.T, options []byte) []byte {
	t.Helper()
	var opts struct {
		PublicKey struct {
			Challenge string
			RPID      string `json:"rpId"`
		}
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		t.Fatalf("options: %v: %s", err, options)
	}
	k.count++
	rpHash := sha256.Sum256([]byte(opts.PublicKey.RPID))
	var ad bytes.Buffer
	ad.Write(rpHash[:])
	ad.WriteByte(k.flags(0))
	binary.Write(&ad, binary.BigEndian, k.count)
	cd := k.clientData("webauthn.get", opts.PublicKey.Challenge)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(ad.Bytes(), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(ad.Bytes()),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(k.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

func setupPasskeys(t *testing.T, adjust func(*Config)) *env {
	t.Helper()
	return setupWith(t, func(c *Config) {
		c.Origin = testOrigin
		c.PasskeyFile = filepath.Join(t.TempDir(), "web-passkeys.json")
		if adjust != nil {
			adjust(c)
		}
	})
}

// postJSON posts as the browser at testOrigin would.
func (e *env) postJSON(t *testing.T, c *http.Client, path string, body []byte) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, bytes.NewReader(body))
	req.Host = testHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", testOrigin)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *env) register(t *testing.T, c *http.Client, k *softKey, name string) (int, []byte) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"name": name})
	code, opts := e.postJSON(t, c, "/passkeys/register/begin", body)
	if code != http.StatusOK {
		return code, opts
	}
	return e.postJSON(t, c, "/passkeys/register/finish", k.create(t, opts))
}

func (e *env) passkeyLogin(t *testing.T, k *softKey) (*http.Client, int, []byte) {
	t.Helper()
	c := e.client()
	code, opts := e.postJSON(t, c, "/passkeys/login/begin", nil)
	if code != http.StatusOK {
		t.Fatalf("login begin: %d %s", code, opts)
	}
	code, body := e.postJSON(t, c, "/passkeys/login/finish", k.get(t, opts))
	return c, code, body
}

func hasSession(c *http.Client) bool {
	for _, ck := range c.Jar.Cookies(nil) {
		if ck.Name == sessionCookie {
			return true
		}
	}
	return false
}

func TestPasskeyRegisterAndLogin(t *testing.T) {
	e := setupPasskeys(t, nil)
	k := newSoftKey(t)
	k.synced = true
	c := e.login(t)
	if code, body := e.register(t, c, k, "Telefon"); code != http.StatusOK {
		t.Fatalf("register: %d %s", code, body)
	}
	list, err := ListPasskeys(e.srv.passkeys.file)
	if err != nil || len(list) != 1 || list[0].Name != "Telefon" || !list[0].Synced {
		t.Fatalf("list = %+v, %v", list, err)
	}

	c2, code, body := e.passkeyLogin(t, k)
	if code != http.StatusOK || !strings.Contains(string(body), `"redirect":"/"`) || !hasSession(c2) {
		t.Fatalf("login: %d %s", code, body)
	}
	if code, _ := e.get(t, c2, "/"); code != http.StatusOK {
		t.Errorf("dashboard after passkey login: %d", code)
	}
	list, _ = ListPasskeys(e.srv.passkeys.file)
	if list[0].LastUsed.IsZero() {
		t.Error("last used not recorded")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	var msgs []string
	for _, ev := range e.audit {
		msgs = append(msgs, ev.Message)
	}
	all := strings.Join(msgs, "\n")
	for _, want := range []string{`passkey added "Telefon" from`, `with passkey "Telefon"`} {
		if !strings.Contains(all, want) {
			t.Errorf("audit missing %q:\n%s", want, all)
		}
	}
	if !strings.HasPrefix(msgs[len(msgs)-1], "login succeeded from ") {
		t.Errorf("passkey login must keep the rule-friendly prefix: %q", msgs[len(msgs)-1])
	}
}

func TestRegisterRequiresLogin(t *testing.T) {
	e := setupPasskeys(t, nil)
	code, _ := e.register(t, e.client(), newSoftKey(t), "x")
	if code != http.StatusSeeOther {
		t.Errorf("register without session: %d", code)
	}
}

func TestPasskeyLoginRejected(t *testing.T) {
	e := setupPasskeys(t, nil)
	k := newSoftKey(t)
	c := e.login(t)
	if code, body := e.register(t, c, k, "YubiKey"); code != http.StatusOK {
		t.Fatalf("register: %d %s", code, body)
	}

	t.Run("unknown key", func(t *testing.T) {
		other := newSoftKey(t)
		other.userHandle = k.userHandle
		if c, code, _ := e.passkeyLogin(t, other); code != http.StatusUnauthorized || hasSession(c) {
			t.Errorf("unknown key: %d", code)
		}
	})
	t.Run("wrong origin", func(t *testing.T) {
		k.origin = "https://evil.test"
		defer func() { k.origin = testOrigin }()
		if c, code, _ := e.passkeyLogin(t, k); code != http.StatusUnauthorized || hasSession(c) {
			t.Errorf("wrong origin: %d", code)
		}
	})
	t.Run("counter went backwards", func(t *testing.T) {
		k.count = 100
		if _, code, body := e.passkeyLogin(t, k); code != http.StatusOK {
			t.Fatalf("login: %d %s", code, body)
		}
		k.count = 10
		if c, code, _ := e.passkeyLogin(t, k); code != http.StatusUnauthorized || hasSession(c) {
			t.Errorf("cloned key: %d", code)
		}
		k.count = 200
	})
	t.Run("replayed challenge", func(t *testing.T) {
		c := e.client()
		_, opts := e.postJSON(t, c, "/passkeys/login/begin", nil)
		resp := k.get(t, opts)
		if code, _ := e.postJSON(t, c, "/passkeys/login/finish", resp); code != http.StatusOK {
			t.Fatalf("first: %d", code)
		}
		if code, _ := e.postJSON(t, c, "/passkeys/login/finish", resp); code != http.StatusBadRequest {
			t.Errorf("replay: %d", code)
		}
	})
	t.Run("no ceremony", func(t *testing.T) {
		if code, _ := e.postJSON(t, e.client(), "/passkeys/login/finish", []byte(`{}`)); code != http.StatusBadRequest {
			t.Errorf("finish without begin: %d", code)
		}
	})
}

func TestPasskeyNameRules(t *testing.T) {
	e := setupPasskeys(t, nil)
	c := e.login(t)
	if code, _ := e.register(t, c, newSoftKey(t), "Laptop"); code != http.StatusOK {
		t.Fatal(code)
	}
	for name, want := range map[string]int{
		"Laptop":                http.StatusConflict,
		"  ":                    http.StatusBadRequest,
		strings.Repeat("x", 65): http.StatusBadRequest,
		"bad\nname":             http.StatusBadRequest,
		"Ok namn <script>":      http.StatusOK,
	} {
		if code, body := e.register(t, c, newSoftKey(t), name); code != want {
			t.Errorf("%q: %d %s, want %d", name, code, body, want)
		}
	}
	_, page := e.get(t, c, "/passkeys")
	if strings.Contains(page, "<script>") && !strings.Contains(page, "&lt;script&gt;") {
		t.Error("passkey name not escaped")
	}
}

func TestPasswordLoginCanBeDisabled(t *testing.T) {
	e := setupPasskeys(t, func(c *Config) { c.DisablePasswordLogin = true })
	// With no passkey registered the password still works, so nobody is
	// locked out before the first passkey exists.
	c := e.login(t)
	if code, _ := e.register(t, c, newSoftKey(t), "Enda"); code != http.StatusOK {
		t.Fatal(code)
	}
	resp := e.post(t, e.client(), "/login", url.Values{"password": {testPassword}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("password login while disabled: %d", resp.StatusCode)
	}
	_, page := e.get(t, e.client(), "/login")
	if strings.Contains(page, `name="password"`) {
		t.Error("password form shown while disabled")
	}
	// The last passkey cannot be removed from the browser then.
	resp = e.post(t, c, "/passkeys/remove", url.Values{"name": {"Enda"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("remove last passkey: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// But it can on the server, which turns the password back on.
	if err := RemovePasskey(e.srv.passkeys.file, "Enda"); err != nil {
		t.Fatal(err)
	}
	e.login(t)
}

func TestRemovePasskey(t *testing.T) {
	e := setupPasskeys(t, nil)
	k := newSoftKey(t)
	c := e.login(t)
	e.register(t, c, k, "Gammal")
	resp := e.post(t, c, "/passkeys/remove", url.Values{"name": {"Gammal"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove: %d", resp.StatusCode)
	}
	if _, code, _ := e.passkeyLogin(t, k); code != http.StatusUnauthorized {
		t.Errorf("removed key still logs in: %d", code)
	}
}

func TestPasskeysNeedHostName(t *testing.T) {
	for _, origin := range []string{"https://192.168.200.14:8443", "http://socd.test", "socd.test", "https://socd.test/x"} {
		if _, err := newPasskeys(origin, "f"); err == nil {
			t.Errorf("%s accepted", origin)
		}
	}
	if _, err := newPasskeys("https://socd.example.com:8443", "f"); err != nil {
		t.Error(err)
	}
}

func TestPasskeysOffWithoutOrigin(t *testing.T) {
	e := setup(t)
	if code, _ := e.postJSON(t, e.client(), "/passkeys/login/begin", nil); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Errorf("begin without origin: %d", code)
	}
	_, page := e.get(t, e.client(), "/login")
	if strings.Contains(page, "passkey.js") {
		t.Error("login page loads passkey.js with passkeys off")
	}
}

func TestClientIPBehindProxy(t *testing.T) {
	s := &Server{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.168.200.20/32")}}}
	for _, tc := range []struct{ remote, xff, want string }{
		{"192.168.200.50:1234", "", "192.168.200.50"},
		{"192.168.200.50:1234", "10.0.0.1", "192.168.200.50"}, // not a proxy: header ignored
		{"192.168.200.20:1234", "192.168.200.31", "192.168.200.31"},
		{"192.168.200.20:1234", "6.6.6.6, 192.168.200.31", "192.168.200.31"}, // spoofed first hop ignored
		{"192.168.200.20:1234", "garbage", "192.168.200.20"},
		{"192.168.200.20:1234", "", "192.168.200.20"},
	} {
		r, _ := http.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := s.clientIP(r); got != tc.want {
			t.Errorf("%s %q: %s, want %s", tc.remote, tc.xff, got, tc.want)
		}
	}
}
