// Package cloudflare suggests Cloudflare rules from an alert and pushes the
// one the operator picks: IP Access rules (account-wide) for an address or
// range, and WAF custom rules for a path that scanners probe.
package cloudflare

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Kinds of rule.
const (
	KindAccessRule = "access_rule" // IP Access rule for the whole account
	KindCustomRule = "custom_rule" // WAF custom rule in one zone
)

// Suggestion is a rule socd can create in Cloudflare.
type Suggestion struct {
	Key    string // stable within an alert, e.g. "ip-block"
	Kind   string
	Title  string // short, for the button
	Detail string // what will be created, for the operator

	// Access rules.
	Mode   string // block or managed_challenge
	Target string // ip, ip6 or ip_range
	Value  string

	// Custom rules.
	Host       string // host name; its zone gets the rule
	Prefix     string // start of the path, in lower case
	Expression string
	Action     string // block or managed_challenge

	// Unsafe is set when the rule would hit the operator; the button is
	// then off and Unsafe says why.
	Unsafe string
}

// Address fields, in the order rules use them; c-ip is the Sigma
// webserver name.
var addrFields = []string{"src_ip", "client_ip", "c-ip", "rhost", "client"}

// Address returns the alert's remote address, if any.
func Address(fields map[string]string) (netip.Addr, bool) {
	for _, k := range addrFields {
		v := strings.TrimSpace(fields[k])
		if v == "" {
			continue
		}
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap(), true
		}
		if ap, err := netip.ParseAddrPort(v); err == nil {
			return ap.Addr().Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// Suggest returns the rules that fit an alert's fields. operator is the
// address the operator is browsing from; rules that would hit it are
// marked Unsafe.
func Suggest(fields map[string]string, operator string) []Suggestion {
	var out []Suggestion
	op, _ := netip.ParseAddr(operator)
	op = op.Unmap()

	if addr, ok := Address(fields); ok && Blockable(addr) {
		target := "ip"
		if addr.Is6() {
			target = "ip6"
		}
		unsafe := ""
		if op.IsValid() && op == addr {
			unsafe = "This is the address you are browsing from."
		}
		out = append(out,
			Suggestion{Key: "ip-block", Kind: KindAccessRule, Mode: "block", Target: target, Value: addr.String(),
				Title: "Block " + addr.String(), Unsafe: unsafe,
				Detail: "IP Access rule for the whole account: every zone blocks the address."},
			Suggestion{Key: "ip-challenge", Kind: KindAccessRule, Mode: "managed_challenge", Target: target, Value: addr.String(),
				Title: "Challenge " + addr.String(), Unsafe: unsafe,
				Detail: "IP Access rule for the whole account: the visitor must pass a Cloudflare challenge. Milder than blocking."},
		)
		pfx := Network(addr)
		rangeUnsafe := unsafe
		if rangeUnsafe == "" && op.IsValid() && pfx.Contains(op) {
			rangeUnsafe = "Your own address is in this network."
		}
		out = append(out, Suggestion{Key: "range-block", Kind: KindAccessRule, Mode: "block", Target: "ip_range", Value: pfx.String(),
			Title: "Block the network " + pfx.String(), Unsafe: rangeUnsafe,
			Detail: "IP Access rule for the whole account covering the whole network. Hits more than the attacker; use it when the attack comes from several neighbouring addresses."})
	}

	if host, prefix, ok := ProbedPath(fields); ok {
		out = append(out, Suggestion{Key: "path-block", Kind: KindCustomRule, Host: host, Prefix: strings.ToLower(prefix), Action: "block",
			Expression: fmt.Sprintf(`starts_with(lower(http.request.uri.path), %s)`, quote(strings.ToLower(prefix))),
			Title:      "Block " + prefix + " in the zone",
			Detail:     "WAF custom rule in the zone for " + host + ": every request whose path starts with " + prefix + " is blocked, whoever sends it. The free plan has room for 5 such rules."})
	}
	return out
}

// Network returns the network that is suggested around an address: /24 for
// IPv4 and /64 for IPv6.
func Network(a netip.Addr) netip.Prefix {
	bits := 24
	if a.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(a.WithZone(""), bits).Masked()
}

// Blockable reports whether an address is a public one that a Cloudflare
// rule can sensibly target: not private, local, or Cloudflare's own.
func Blockable(a netip.Addr) bool {
	if !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a.IsUnspecified() || !a.IsGlobalUnicast() {
		return false
	}
	if cgnat.Contains(a) {
		return false
	}
	for _, p := range cloudflareNets {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// cloudflareNets are Cloudflare's own ranges (cloudflare.com/ips). An alert
// naming one means the proxy did not pass on CF-Connecting-IP; blocking it
// would block everyone.
var cloudflareNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
		"2a06:98c0::/29", "2c0f:f248::/32",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// pathPrefix keeps the first segment of a path, and only when it is plain:
// letters, digits and . _ - (e.g. /.env, /wp-login.php).
var pathPrefix = regexp.MustCompile(`^/[A-Za-z0-9._-]{2,64}`)

// hostName is a DNS name with at least one dot.
var hostName = regexp.MustCompile(`^(?i)[a-z0-9-]+(\.[a-z0-9-]+)+$`)

// ProbedPath returns the host name in an alert and the first part of the path
// that was asked for, such as /.env.
func ProbedPath(fields map[string]string) (host, prefix string, ok bool) {
	host = strings.ToLower(strings.TrimSpace(first(fields, "vhost", "cs-host")))
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	if _, err := netip.ParseAddr(host); err == nil || !hostName.MatchString(host) {
		return "", "", false // an address has no zone
	}
	uri := first(fields, "uri", "c-uri", "path")
	prefix = pathPrefix.FindString(uri)
	if prefix == "" || prefix == "/index.html" {
		return "", "", false
	}
	return host, prefix, true
}

// quote makes a string literal for Cloudflare's rules language.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// first returns the first non-empty field of keys.
func first(fields map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := fields[k]; v != "" {
			return v
		}
	}
	return ""
}
