package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "socd_session"
	sessionTTL    = 12 * time.Hour
	maxFailures   = 5 // per client address
	failureWindow = 15 * time.Minute
	lockout       = 5 * time.Minute
	// maxPasswordFailures bounds password guesses from all addresses
	// together, against guessing spread over many addresses.
	maxPasswordFailures = 50
	maxTracked          = 10000 // client addresses kept in memory
)

// HashPassword returns a bcrypt hash for the password file.
func HashPassword(pw string) (string, error) {
	if len(pw) < 12 {
		return "", errors.New("use at least 12 characters")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(h), err
}

type auth struct {
	hashFile string
	key      []byte // signs session cookies; new on every start

	mu       sync.Mutex
	failures map[string][]time.Time // per client address
	locked   map[string]time.Time
	pwFails  []time.Time // password failures from all addresses
	pwLocked time.Time
}

func newAuth(hashFile string) (*auth, error) {
	if _, err := os.Stat(hashFile); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &auth{hashFile: hashFile, key: key, failures: map[string][]time.Time{}, locked: map[string]time.Time{}}, nil
}

// check verifies a password from ip, with lockout after repeated failures.
// The hash is read on every attempt so a new password applies without
// restart.
func (a *auth) check(pw, ip string, now time.Time) (ok bool, lockedUntil time.Time) {
	if until := a.lockedUntil(ip, now); !until.IsZero() {
		return false, until
	}
	a.mu.Lock()
	pwLocked := now.Before(a.pwLocked)
	a.mu.Unlock()
	if pwLocked {
		return false, a.pwLocked
	}
	hash, err := os.ReadFile(a.hashFile)
	if err == nil {
		err = bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(string(hash))), []byte(pw))
	}
	if err == nil {
		return true, time.Time{}
	}
	a.mu.Lock()
	a.pwFails = append(recent(a.pwFails, now), now)
	if len(a.pwFails) >= maxPasswordFailures {
		a.pwLocked = now.Add(lockout)
		a.pwFails = nil
	}
	a.mu.Unlock()
	return false, a.failed(ip, now)
}

// lockedUntil returns when the lockout for ip ends, or zero when it may try.
// Password and passkey logins share it.
func (a *auth) lockedUntil(ip string, now time.Time) time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.locked[ip]; now.Before(t) {
		return t
	}
	return time.Time{}
}

// failed records a failed login from ip and returns the lockout end, which
// is in the past unless this failure triggered a lockout.
func (a *auth) failed(ip string, now time.Time) time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.failures) >= maxTracked {
		a.prune(now)
	}
	fs := append(recent(a.failures[ip], now), now)
	if len(fs) >= maxFailures {
		a.locked[ip] = now.Add(lockout)
		delete(a.failures, ip)
		return a.locked[ip]
	}
	a.failures[ip] = fs
	return a.locked[ip]
}

// prune forgets addresses with no recent failures and no lockout. If that
// is not enough, it forgets them all rather than grow without bound.
func (a *auth) prune(now time.Time) {
	for ip, fs := range a.failures {
		if len(recent(fs, now)) == 0 {
			delete(a.failures, ip)
		}
	}
	for ip, t := range a.locked {
		if !now.Before(t) {
			delete(a.locked, ip)
		}
	}
	if len(a.failures) >= maxTracked {
		clear(a.failures)
	}
}

func recent(ts []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-failureWindow)
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	return kept
}

func (a *auth) sign(payload []byte) []byte {
	m := hmac.New(sha256.New, a.key)
	m.Write(payload)
	return m.Sum(nil)
}

// signSession marks what it signs as a session. The same key signs the cookie
// that anyone gets when starting an OpenID Connect sign-in, and that one must
// never pass as a session.
func (a *auth) signSession(payload []byte) []byte {
	return a.sign(append([]byte("session\x00"), payload...))
}

// newSession signs the visitor in. who is the passkey's name or the OpenID
// Connect user, and empty after a password.
func (a *auth) newSession(w http.ResponseWriter, now time.Time, who string) {
	payload := make([]byte, 8)
	binary.BigEndian.PutUint64(payload, uint64(now.Add(sessionTTL).Unix()))
	payload = append(payload, truncate(who, maxWho)...)
	val := base64.RawURLEncoding.EncodeToString(append(payload, a.signSession(payload)...))
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: val, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionTTL.Seconds()),
	})
}

// maxWho is the longest name, in characters, that a session keeps.
const maxWho = 100

func (a *auth) valid(r *http.Request, now time.Time) bool {
	_, ok := a.session(r, now)
	return ok
}

// session returns who is signed in, if the session is valid. A valid session
// has an empty name when socd does not know who it is.
func (a *auth) session(r *http.Request, now time.Time) (who string, ok bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) < 8+sha256.Size {
		return "", false
	}
	payload, mac := raw[:len(raw)-sha256.Size], raw[len(raw)-sha256.Size:]
	if !hmac.Equal(mac, a.signSession(payload)) {
		return "", false
	}
	return string(payload[8:]), now.Unix() < int64(binary.BigEndian.Uint64(payload))
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}
