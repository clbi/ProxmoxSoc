package geo

import (
	"net/netip"
	"regexp"
	"strings"
)

var clientIPField = regexp.MustCompile(`"client_ip"\s*:\s*"([^"]+)"`)

// PublicAddrs returns the public addresses named in a log message. For a
// web server's JSON access log only the client address counts, so the
// proxy in front of it is not mistaken for a visitor.
//
// It runs over every log line on the map page, so it splits the message
// into tokens by hand rather than with regular expressions.
func PublicAddrs(msg string) []netip.Addr {
	if strings.Contains(msg, `"client_ip"`) {
		if m := clientIPField.FindStringSubmatch(msg); m != nil {
			if ip, err := netip.ParseAddr(m[1]); err == nil && Public(ip) {
				return []netip.Addr{ip.Unmap()}
			}
			return nil
		}
	}
	var out []netip.Addr
	for i := 0; i < len(msg); {
		if !addrByte(msg[i]) {
			i++
			continue
		}
		j := i
		for j < len(msg) && addrByte(msg[j]) {
			j++
		}
		if ip, ok := tokenAddr(msg[i:j]); ok && Public(ip) && !contains(out, ip) {
			out = append(out, ip)
		}
		i = j
	}
	return out
}

func addrByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
}

// tokenAddr parses a run of address characters: an IPv4 address (perhaps
// with a port), or an IPv6 address.
func tokenAddr(tok string) (netip.Addr, bool) {
	tok = strings.TrimRight(tok, ".:")
	tok = strings.TrimLeft(tok, ".")
	if len(tok) < 7 {
		return netip.Addr{}, false
	}
	switch strings.Count(tok, ":") {
	case 0:
	case 1:
		tok, _, _ = strings.Cut(tok, ":") // address:port
	default:
		ip, err := netip.ParseAddr(tok)
		if err != nil || !ip.Is6() {
			return netip.Addr{}, false
		}
		return ip.Unmap(), true
	}
	if strings.Count(tok, ".") != 3 { // version strings and the like
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(tok)
	if err != nil || !ip.Is4() {
		return netip.Addr{}, false
	}
	return ip, true
}

func contains(list []netip.Addr, ip netip.Addr) bool {
	for _, x := range list {
		if x == ip {
			return true
		}
	}
	return false
}
