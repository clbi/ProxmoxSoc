package web

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	ceremonyCookie = "socd_passkey"
	ceremonyTTL    = 2 * time.Minute
	maxCeremonies  = 256
	maxPasskeyName = 64
	maxBody        = 64 << 10
)

// Passkey describes a registered passkey, for listing.
type Passkey struct {
	Name     string
	Created  time.Time
	LastUsed time.Time
	// Synced is true for passkeys that can be backed up or synced between
	// devices (a phone or password manager), false for hardware keys.
	Synced bool
}

type storedPasskey struct {
	Name       string              `json:"name"`
	Created    time.Time           `json:"created"`
	LastUsed   time.Time           `json:"last_used,omitzero"`
	Credential webauthn.Credential `json:"credential"`
}

// passkeyFile is the on-disk format. There is one user: the operator.
type passkeyFile struct {
	UserID []byte          `json:"user_id"`
	Keys   []storedPasskey `json:"keys"`
}

func (f *passkeyFile) WebAuthnID() []byte          { return f.UserID }
func (f *passkeyFile) WebAuthnName() string        { return "socd" }
func (f *passkeyFile) WebAuthnDisplayName() string { return "socd" }
func (f *passkeyFile) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, len(f.Keys))
	for i, k := range f.Keys {
		out[i] = k.Credential
	}
	return out
}

func (f *passkeyFile) find(id []byte) int {
	for i, k := range f.Keys {
		if bytes.Equal(k.Credential.ID, id) {
			return i
		}
	}
	return -1
}

func readPasskeys(file string) (*passkeyFile, error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return &passkeyFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f passkeyFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return &f, nil
}

func writePasskeys(file string, f *passkeyFile) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".web-passkeys-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := keepOwner(tmp, file); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

func (k storedPasskey) info() Passkey {
	return Passkey{Name: k.Name, Created: k.Created, LastUsed: k.LastUsed, Synced: k.Credential.Flags.BackupEligible}
}

// ListPasskeys returns the passkeys registered in file, oldest first.
func ListPasskeys(file string) ([]Passkey, error) {
	f, err := readPasskeys(file)
	if err != nil {
		return nil, err
	}
	out := make([]Passkey, len(f.Keys))
	for i, k := range f.Keys {
		out[i] = k.info()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// RemovePasskey removes the passkey with the given name. It takes effect at
// once, since socd reads the file on every login.
func RemovePasskey(file, name string) error {
	f, err := readPasskeys(file)
	if err != nil {
		return err
	}
	for i, k := range f.Keys {
		if k.Name == name {
			f.Keys = append(f.Keys[:i], f.Keys[i+1:]...)
			return writePasskeys(file, f)
		}
	}
	return fmt.Errorf("no passkey is named %q", name)
}

// ceremony is a registration or login in progress, between begin and
// finish. Each one can be finished once.
type ceremony struct {
	register bool
	name     string // registration only
	session  webauthn.SessionData
	expires  time.Time
}

type passkeys struct {
	file string
	wa   *webauthn.WebAuthn

	mu         sync.Mutex // serializes file updates and guards ceremonies
	ceremonies map[string]*ceremony
	order      []string // ceremony ids, oldest first
}

// newPasskeys configures WebAuthn for origin, such as
// https://socd.home.arpa:8443. A passkey is bound to the host name, so it
// must be a DNS name, not an IP address.
func newPasskeys(origin, file string) (*passkeys, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("web: origin %q: want https://<host>[:port]", origin)
	}
	if net.ParseIP(u.Hostname()) != nil {
		return nil, fmt.Errorf("web: origin %q: passkeys need a host name, not an IP address", origin)
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: "socd",
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
		Timeouts:      webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return nil, fmt.Errorf("web: passkeys: %w", err)
	}
	return &passkeys{file: file, wa: wa, ceremonies: map[string]*ceremony{}}, nil
}

func (p *passkeys) count() int {
	f, err := readPasskeys(p.file)
	if err != nil {
		return 0
	}
	return len(f.Keys)
}

// start stores a ceremony and returns its id. When the table is full the
// oldest ceremony is dropped, so unauthenticated begins cannot grow memory.
func (p *passkeys) start(c *ceremony, now time.Time) string {
	b := make([]byte, 24)
	rand.Read(b)
	id := base64.RawURLEncoding.EncodeToString(b)
	c.expires = now.Add(ceremonyTTL)

	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.order) > 0 {
		first := p.order[0]
		if old, ok := p.ceremonies[first]; ok && now.Before(old.expires) && len(p.order) < maxCeremonies {
			break
		}
		delete(p.ceremonies, first)
		p.order = p.order[1:]
	}
	p.ceremonies[id] = c
	p.order = append(p.order, id)
	return id
}

// take removes and returns the ceremony named by the request's cookie.
func (p *passkeys) take(r *http.Request, register bool, now time.Time) *ceremony {
	ck, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.ceremonies[ck.Value]
	if !ok {
		return nil
	}
	delete(p.ceremonies, ck.Value)
	if c.register != register || !now.Before(c.expires) {
		return nil
	}
	return c
}

func setCeremonyCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name: ceremonyCookie, Value: id, Path: "/passkeys/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(ceremonyTTL.Seconds()),
	})
}

func clearCeremonyCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: ceremonyCookie, Value: "", Path: "/passkeys/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func validName(name string) (string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", errors.New("Give the key a name.")
	case utf8.RuneCountInString(name) > maxPasskeyName:
		return "", fmt.Errorf("The name can be at most %d characters.", maxPasskeyName)
	case strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return "", errors.New("The name contains characters that are not allowed.")
	}
	return name, nil
}

// registerBegin starts adding a passkey. The caller is logged in.
func (s *Server) registerBegin(w http.ResponseWriter, r *http.Request) {
	p := s.passkeys
	var req struct{ Name string }
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "Bad request.")
		return
	}
	name, err := validName(req.Name)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}

	p.mu.Lock()
	f, err := readPasskeys(p.file)
	if err == nil && len(f.UserID) == 0 {
		f.UserID = make([]byte, 32)
		rand.Read(f.UserID)
		err = writePasskeys(p.file, f)
	}
	p.mu.Unlock()
	if err != nil {
		s.cfg.Log.Error("passkeys", "err", err)
		jsonError(w, http.StatusInternalServerError, "Could not read the key file.")
		return
	}
	for _, k := range f.Keys {
		if k.Name == name {
			jsonError(w, http.StatusConflict, "There is already a key with that name.")
			return
		}
	}

	creation, session, err := p.wa.BeginRegistration(f,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(webauthn.Credentials(f.WebAuthnCredentials()).CredentialDescriptors()),
	)
	if err != nil {
		s.cfg.Log.Error("passkeys: begin registration", "err", err)
		jsonError(w, http.StatusInternalServerError, "Could not start the registration.")
		return
	}
	setCeremonyCookie(w, p.start(&ceremony{register: true, name: name, session: *session}, s.cfg.now()))
	writeJSON(w, http.StatusOK, creation)
}

// registerFinish verifies the new passkey and stores it.
func (s *Server) registerFinish(w http.ResponseWriter, r *http.Request) {
	p := s.passkeys
	c := p.take(r, true, s.cfg.now())
	clearCeremonyCookie(w)
	if c == nil {
		jsonError(w, http.StatusBadRequest, "The registration took too long. Try again.")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(io.LimitReader(r.Body, maxBody))
	if err != nil {
		jsonError(w, http.StatusBadRequest, "Invalid response from the key.")
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	f, err := readPasskeys(p.file)
	if err != nil {
		s.fail(w, err)
		return
	}
	cred, err := p.wa.CreateCredential(f, c.session, parsed)
	if err != nil {
		s.cfg.Log.Warn("passkeys: registration rejected", "err", err)
		jsonError(w, http.StatusBadRequest, "The key could not be verified.")
		return
	}
	if f.find(cred.ID) >= 0 {
		jsonError(w, http.StatusConflict, "The key is already registered.")
		return
	}
	for _, k := range f.Keys {
		if k.Name == c.name {
			jsonError(w, http.StatusConflict, "There is already a key with that name.")
			return
		}
	}
	f.Keys = append(f.Keys, storedPasskey{Name: c.name, Created: s.cfg.now(), Credential: *cred})
	if err := writePasskeys(p.file, f); err != nil {
		s.fail(w, err)
		return
	}
	s.auditMessage(s.clientIP(r), fmt.Sprintf("passkey added %q from %s", c.name, s.clientIP(r)))
	writeJSON(w, http.StatusOK, map[string]string{"name": c.name})
}

// loginBegin returns a challenge for any passkey registered with socd. It
// needs no user name: the passkey identifies the user.
func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	p := s.passkeys
	assertion, session, err := p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.cfg.Log.Error("passkeys: begin login", "err", err)
		jsonError(w, http.StatusInternalServerError, "Could not start the sign-in.")
		return
	}
	setCeremonyCookie(w, p.start(&ceremony{session: *session}, s.cfg.now()))
	writeJSON(w, http.StatusOK, assertion)
}

// loginFinish verifies the signed challenge and starts a session.
func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	p := s.passkeys
	now := s.cfg.now()
	ip := s.clientIP(r)
	c := p.take(r, false, now)
	clearCeremonyCookie(w)
	if c == nil {
		jsonError(w, http.StatusBadRequest, "The sign-in took too long. Try again.")
		return
	}
	if !s.auth.lockedUntil(ip, now).IsZero() {
		jsonError(w, http.StatusTooManyRequests, "Too many failed attempts. Wait a few minutes.")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(io.LimitReader(r.Body, maxBody))
	if err != nil {
		jsonError(w, http.StatusBadRequest, "Invalid response from the key.")
		return
	}

	p.mu.Lock()
	name, err := p.verify(c, parsed, now)
	p.mu.Unlock()
	if err != nil {
		s.cfg.Log.Warn("passkeys: login rejected", "err", err, "remote", ip)
		s.auditLogin(ip, false, "passkey", name)
		locked := s.auth.failed(ip, now)
		time.Sleep(time.Second)
		msg := "The key was not accepted."
		if now.Before(locked) {
			msg = "Too many failed attempts. Wait a few minutes."
		}
		jsonError(w, http.StatusUnauthorized, msg)
		return
	}
	s.auditLogin(ip, true, "passkey", name)
	s.auth.newSession(w, now, name)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/"})
}

// verify checks an assertion against the stored passkeys and records its
// use. It returns the passkey's name when known, also on failure.
func (p *passkeys) verify(c *ceremony, parsed *protocol.ParsedCredentialAssertionData, now time.Time) (string, error) {
	f, err := readPasskeys(p.file)
	if err != nil {
		return "", err
	}
	name := ""
	if i := f.find(parsed.RawID); i >= 0 {
		name = f.Keys[i].Name
	}
	if len(f.UserID) == 0 || len(f.Keys) == 0 {
		return name, errors.New("no passkeys registered")
	}
	_, cred, err := p.wa.ValidatePasskeyLogin(func(_, userHandle []byte) (webauthn.User, error) {
		if !bytes.Equal(userHandle, f.UserID) {
			return nil, errors.New("unknown user handle")
		}
		return f, nil
	}, c.session, parsed)
	if err != nil {
		return name, err
	}
	i := f.find(cred.ID)
	if i < 0 {
		return name, errors.New("unknown credential")
	}
	if cred.Authenticator.CloneWarning {
		return name, errors.New("signature counter went backwards; the authenticator may be cloned")
	}
	f.Keys[i].Credential.Authenticator.SignCount = cred.Authenticator.SignCount
	f.Keys[i].Credential.Flags.BackupState = cred.Flags.BackupState
	f.Keys[i].LastUsed = now
	return name, writePasskeys(p.file, f)
}

// passkeysPage lists passkeys and lets the operator add or remove them.
func (s *Server) passkeysPage(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Enabled": s.passkeys != nil, "OIDC": s.oidc != nil, "PasswordLogin": s.passwordLogin()}
	if s.passkeys != nil {
		list, err := ListPasskeys(s.passkeys.file)
		if err != nil {
			s.fail(w, err)
			return
		}
		data["Passkeys"] = list
		data["Removed"] = r.URL.Query().Get("removed")
	}
	s.render(w, "passkeys", data)
}

func (s *Server) passkeyRemove(w http.ResponseWriter, r *http.Request) {
	p := s.passkeys
	name := r.PostFormValue("name")
	p.mu.Lock()
	n := p.count()
	if n <= 1 && s.cfg.DisablePasswordLogin {
		p.mu.Unlock()
		http.Error(w, "Password sign-in is turned off, so the last key cannot be removed here. Use socd web-passkey remove on the server.", http.StatusConflict)
		return
	}
	err := RemovePasskey(p.file, name)
	p.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	s.auditMessage(s.clientIP(r), fmt.Sprintf("passkey removed %q from %s", name, s.clientIP(r)))
	http.Redirect(w, r, "/passkeys?removed="+url.QueryEscape(name), http.StatusSeeOther)
}
