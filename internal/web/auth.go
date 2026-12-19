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
	maxFailures   = 5
	failureWindow = 15 * time.Minute
	lockout       = 5 * time.Minute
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
	failures []time.Time
	locked   time.Time
}

func newAuth(hashFile string) (*auth, error) {
	if _, err := os.Stat(hashFile); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &auth{hashFile: hashFile, key: key}, nil
}

// check verifies a password, with lockout after repeated failures. The
// hash is read on every attempt so a new password applies without restart.
func (a *auth) check(pw string, now time.Time) (ok bool, lockedUntil time.Time) {
	if until := a.lockedUntil(now); !until.IsZero() {
		return false, until
	}
	hash, err := os.ReadFile(a.hashFile)
	if err == nil {
		err = bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(string(hash))), []byte(pw))
	}
	if err == nil {
		return true, time.Time{}
	}
	return false, a.failed(now)
}

// lockedUntil returns when the lockout ends, or zero when logins are open.
// Password and passkey logins share it.
func (a *auth) lockedUntil(now time.Time) time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Before(a.locked) {
		return a.locked
	}
	return time.Time{}
}

// failed records a failed login and returns the lockout end, which is in
// the past unless this failure triggered a lockout.
func (a *auth) failed(now time.Time) time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	cutoff := now.Add(-failureWindow)
	kept := a.failures[:0]
	for _, t := range a.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	a.failures = append(kept, now)
	if len(a.failures) >= maxFailures {
		a.locked = now.Add(lockout)
		a.failures = nil
	}
	return a.locked
}

func (a *auth) sign(payload []byte) []byte {
	m := hmac.New(sha256.New, a.key)
	m.Write(payload)
	return m.Sum(nil)
}

func (a *auth) newSession(w http.ResponseWriter, now time.Time) {
	payload := make([]byte, 8)
	binary.BigEndian.PutUint64(payload, uint64(now.Add(sessionTTL).Unix()))
	val := base64.RawURLEncoding.EncodeToString(append(payload, a.sign(payload)...))
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: val, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionTTL.Seconds()),
	})
}

func (a *auth) valid(r *http.Request, now time.Time) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 8+sha256.Size {
		return false
	}
	payload, mac := raw[:8], raw[8:]
	if !hmac.Equal(mac, a.sign(payload)) {
		return false
	}
	return now.Unix() < int64(binary.BigEndian.Uint64(payload))
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}
