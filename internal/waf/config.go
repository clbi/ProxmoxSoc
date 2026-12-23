// Package waf reads maps and rules from SelfImprovingWAF
// (https://github.com/clbi/SelfImprovingWAF) through its admin API, and passes
// on what the operator decides about the rules.
package waf

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Config says how to reach a WAF's admin API.
type Config struct {
	URL   string `json:"url"`          // such as https://waf.internal:9180
	Token string `json:"token"`        // needs the access level "operate"
	CA    string `json:"ca,omitempty"` // PEM; empty means the system's authorities
}

var bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{32,512}$`)

// Normalize trims what the operator typed and checks it.
func (c Config) Normalize() (Config, error) {
	c.URL = strings.TrimRight(strings.TrimSpace(c.URL), "/")
	c.Token = strings.TrimSpace(c.Token)
	c.CA = strings.TrimSpace(c.CA)
	u, err := url.Parse(c.URL)
	// The parse error is not shown, since it repeats what was typed.
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("the address must look like https://waf.internal:9180")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return c, errors.New("the address must start with https://, or the token could be read on the way")
	}
	if !bearerToken.MatchString(c.Token) {
		return c, errors.New("the token must be at least 32 characters, without spaces")
	}
	if c.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CA)) {
		return c, errors.New("the certificate must be in PEM format, starting with -----BEGIN CERTIFICATE-----")
	}
	if strings.Contains(c.CA, "PRIVATE KEY") {
		return c, errors.New("that includes a private key: paste only the certificate, admin-cert.pem")
	}
	return c, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// Host is the address without scheme, for showing.
func (c Config) Host() string {
	u, err := url.Parse(c.URL)
	if err != nil {
		return ""
	}
	if u.Port() == "" {
		return u.Hostname()
	}
	return net.JoinHostPort(u.Hostname(), u.Port())
}

// LoadConfig reads a file written by SaveConfig.
func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("waf: %s: %w", path, err)
	}
	if c, err = c.Normalize(); err != nil {
		return Config{}, fmt.Errorf("waf: %s: %w", path, err)
	}
	return c, nil
}

// SaveConfig replaces the file atomically. Only its owner can read it.
func SaveConfig(path string, c Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".waf-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(append(b, '\n')); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
