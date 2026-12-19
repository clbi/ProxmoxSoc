package cloudflare

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Suggestion is a rule socd proposes for an alert. ID is stable for the
// same alert, so a click can be checked against a fresh list and never
// carries the rule itself.
type Suggestion struct {
	ID     string
	Title  string
	Detail string // what the rule does
	Action Action
}

// Advice is what Suggest found for one alert.
type Advice struct {
	Suggestions []Suggestion
	// Notes explain limits, such as an address that only reached a
	// service Cloudflare does not sit in front of.
	Notes []string
}

// Input describes an alert.
type Input struct {
	AlertID int64
	RuleID  string
	Fields  map[string]string
	Tags    []string
	// Self is the address of the person looking, never suggested for blocking.
	Self string
}

// webApps are programs whose traffic comes through Cloudflare.
var webApps = map[string]bool{"caddy": true, "socd-web": true, "nginx": true, "apache2": true, "httpd": true}

var (
	hostRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	segmentRE = regexp.MustCompile(`^/[a-z0-9._~-]{1,64}$`)
)

// Suggest proposes Cloudflare rules for an alert.
func Suggest(in Input) Advice {
	var adv Advice
	var self netip.Addr
	if a, err := netip.ParseAddr(in.Self); err == nil {
		self = a.Unmap()
	}
	web := webApps[in.Fields["app"]]
	for _, t := range in.Tags {
		if t == "web" || t == "caddy" {
			web = true
		}
	}

	keys := make([]string, 0, len(in.Fields))
	for k := range in.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	seen := map[netip.Addr]bool{}
	var ips []netip.Addr
	for _, k := range keys {
		addr, ok := parseIP(in.Fields[k])
		if !ok || seen[addr] {
			continue
		}
		seen[addr] = true
		switch {
		case !public(addr):
			continue
		case IsCloudflare(addr):
			adv.Notes = append(adv.Notes, fmt.Sprintf("%s är en av Cloudflares egna adresser, inte angriparens. "+
				"Låt Caddy läsa CF-Connecting-IP (trusted_proxies) så loggas den riktiga adressen.", addr))
			continue
		case addr == self:
			adv.Notes = append(adv.Notes, fmt.Sprintf("%s är adressen du själv är inloggad från, så den föreslås inte.", addr))
			continue
		}
		ips = append(ips, addr)
	}

	note := func(what string) string {
		if in.AlertID == 0 {
			return what
		}
		return fmt.Sprintf("%s (larm %d, %s)", what, in.AlertID, in.RuleID)
	}
	for _, ip := range ips {
		target := "ip"
		if ip.Is6() {
			target = "ip6"
		}
		s := ip.String()
		adv.Suggestions = append(adv.Suggestions,
			Suggestion{ID: "ip-block:" + s, Title: "Blockera " + s,
				Detail: "Cloudflare svarar 403 på alla anrop från adressen, till alla webbplatser i zonen.",
				Action: Action{Kind: KindIP, Mode: ModeBlock, Target: target, Value: s, Note: note("block " + s)}},
			Suggestion{ID: "ip-challenge:" + s, Title: "Utmana " + s,
				Detail: "Cloudflare visar en kontroll som människor klarar men de flesta skript fastnar på.",
				Action: Action{Kind: KindIP, Mode: ModeChallenge, Target: target, Value: s, Note: note("challenge " + s)}},
		)
		if ip.Is4() {
			n := netip.PrefixFrom(ip, 24).Masked()
			if !(self.IsValid() && n.Contains(self)) {
				adv.Suggestions = append(adv.Suggestions, Suggestion{ID: "net-block:" + n.String(), Title: "Blockera nätet " + n.String(),
					Detail: "Hela /24-nätet, för angripare som byter adress inom samma nät. Kan träffa oskyldiga.",
					Action: Action{Kind: KindIP, Mode: ModeBlock, Target: "ip_range", Value: n.String(), Note: note("block " + n.String())}})
			}
		}
	}
	if len(ips) > 0 && !web {
		app := in.Fields["app"]
		if app == "" {
			app = "en tjänst"
		}
		adv.Notes = append(adv.Notes, fmt.Sprintf("Adressen syntes i %s. Cloudflare stoppar bara trafik till webbplatserna "+
			"bakom Cloudflare, inte till exempel SSH direkt mot din publika adress.", app))
	}

	if vhost, seg, ok := pathTarget(in.Fields); ok {
		expr := fmt.Sprintf(`(http.host eq "%s" and starts_with(lower(http.request.uri.path), "%s"))`, vhost, seg)
		adv.Suggestions = append(adv.Suggestions, Suggestion{ID: "waf-path:" + vhost + seg,
			Title:  fmt.Sprintf("Blockera %s på %s för alla", seg, vhost),
			Detail: "En egen WAF-regel. Bra för sökvägar som sajten inte har men som skannrar letar efter. Gratisplanen tillåter fem egna regler.",
			Action: Action{Kind: KindWAF, Mode: ModeBlock, Expression: expr, Note: note("block " + seg + " on " + vhost)}})
	}
	return adv
}

// Find returns the suggestion with the given ID.
func (a Advice) Find(id string) (Suggestion, bool) {
	for _, s := range a.Suggestions {
		if s.ID == id {
			return s, true
		}
	}
	return Suggestion{}, false
}

// pathTarget returns a host and the first path segment of the request
// behind a web alert, when both are safe to put in an expression.
func pathTarget(f map[string]string) (host, segment string, ok bool) {
	host = strings.ToLower(f["vhost"])
	uri := f["uri"]
	if host == "" || uri == "" || !hostRE.MatchString(host) {
		return "", "", false
	}
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if !strings.HasPrefix(uri, "/") {
		return "", "", false
	}
	segment = "/" + strings.SplitN(uri[1:], "/", 2)[0]
	segment = strings.ToLower(segment)
	if !segmentRE.MatchString(segment) {
		return "", "", false
	}
	return host, segment, true
}

func parseIP(v string) (netip.Addr, bool) {
	v = strings.TrimSpace(v)
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

// cloudflareRanges are Cloudflare's edge networks, from
// https://www.cloudflare.com/ips/ (December 2026).
var cloudflareRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Fields(`
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
2a06:98c0::/29 2c0f:f248::/32`) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsCloudflare reports whether a is one of Cloudflare's edge addresses.
func IsCloudflare(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range cloudflareRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
