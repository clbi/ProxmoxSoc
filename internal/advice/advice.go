package advice

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Levels of advice. An empty level only states facts.
const (
	Recommended = "recommended"
	Careful     = "careful"
)

// Advice is what the log says about a proposal.
type Advice struct {
	Level string
	Text  string
	Hours int // how long to block; 0 if the log has no opinion
}

// Rank sorts recommended proposals first and doubtful ones last.
func (a *Advice) Rank() int {
	switch {
	case a == nil:
		return 1
	case a.Level == Recommended:
		return 0
	case a.Level == Careful:
		return 2
	}
	return 1
}

// Doubtful reports whether the log speaks against the proposal.
func (a *Advice) Doubtful() bool { return a != nil && a.Level == Careful }

// Periods that are suggested, in hours.
const (
	oneDay = 24
	week   = 7 * 24
)

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func join(parts []string) string {
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func (v *View) sinceText() string {
	return "since " + v.since.Local().Format("2006-01-02")
}

// recommend gives advice to go ahead, or only the facts if part of the log had
// to be left out: then something that speaks against it can be missing.
func (v *View) recommend(text string, hours int) *Advice {
	if v.full {
		return &Advice{Text: text + " The log is so large that socd has only read part of it.", Hours: hours}
	}
	return &Advice{Level: Recommended, Text: text, Hours: hours}
}

// Address advises on blocking one address. It returns nil if the WAF has not
// seen it.
func (v *View) Address(a netip.Addr) *Advice {
	who := v.visitors[a.Unmap()]
	if who == nil {
		return nil
	}
	var did []string
	if who.attacks > 0 {
		did = append(did, count(who.attacks, "attack attempt", "attack attempts"))
	}
	if n := len(who.probes); n > 0 {
		did = append(did, count(n, "page that only scanners ask for", "pages that only scanners ask for"))
	}
	if n := len(who.missing); n > 0 {
		did = append(did, count(n, "page that does not exist", "pages that do not exist"))
	}
	if who.answered > 0 || did == nil {
		did = append(did, count(who.answered, "ordinary answer", "ordinary answers"))
	}
	text := "In the WAF's log " + v.sinceText() + ": " + join(did) + "."
	hours := oneDay
	if n := len(who.badDays); n > 1 {
		text += fmt.Sprintf(" It has come back on %d days.", n)
		hours = week
	}
	switch {
	case who.hostile():
		return v.recommend(text, hours)
	case who.regular():
		return &Advice{Level: Careful, Text: text + " It looks like someone who uses the apps, so the alert may be a false alarm.", Hours: oneDay}
	}
	return &Advice{Text: text, Hours: hours}
}

// Network advises on blocking a whole network. It returns nil if the WAF has
// seen nobody from it.
func (v *View) Network(p netip.Prefix) *Advice {
	seen, hostile, ordinary, hours := 0, 0, 0, oneDay
	for a, who := range v.visitors {
		if !p.Contains(a) {
			continue
		}
		seen++
		switch {
		case who.hostile():
			hostile++
			if len(who.badDays) > 1 {
				hours = week
			}
		case who.ordinary():
			ordinary++
		}
	}
	if seen == 0 {
		return nil
	}
	text := fmt.Sprintf("The WAF has seen %s in the network %s, and %d of them only attack or scan.",
		count(seen, "address", "addresses"), v.sinceText(), hostile)
	switch {
	case ordinary > 0:
		return &Advice{Level: Careful, Text: text + " " + count(ordinary, "looks like an ordinary visitor", "look like ordinary visitors") + " and would be shut out too.", Hours: oneDay}
	case hostile >= 3:
		return v.recommend(text, hours)
	case seen == 1:
		return &Advice{Text: "The WAF has only seen one address in the network " + v.sinceText() + ", so blocking the address is enough.", Hours: oneDay}
	}
	return &Advice{Text: text, Hours: hours}
}

// Path advises on blocking everything that starts with prefix, in lower case,
// in one app or, if app is empty, in all of them. It returns nil if nobody has
// asked for it.
func (v *View) Path(app, prefix string) *Advice {
	asked, users := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	uses := 0
	for _, r := range v.requests {
		if app != "" && r.app != app || !strings.HasPrefix(strings.ToLower(r.path), prefix) {
			continue
		}
		asked[r.client] = true
		if r.answered && v.visitors[r.client].ordinary() {
			users[r.client] = true
			uses += r.n
		}
	}
	if len(asked) == 0 {
		return nil
	}
	text := fmt.Sprintf("%s asked for it %s", count(len(asked), "address has", "addresses have"), v.sinceText())
	switch {
	case len(users) > 0:
		return &Advice{Level: Careful, Hours: oneDay, Text: fmt.Sprintf("%s. %s and got an answer, %s.", text,
			count(len(users), "looks like an ordinary visitor", "look like ordinary visitors"), count(uses, "time", "times"))}
	case len(asked) >= 2:
		return v.recommend(text+", and none of them looks like a visitor who uses it.", week)
	}
	return &Advice{Text: text + ", and it does not look like a visitor who uses it.", Hours: week}
}

// enoughDays is how much log it takes to recommend a rule that is to stay.
const enoughDays = 3 * 24 * time.Hour

func (v *View) longEnough(now time.Time) bool { return now.Sub(v.since) >= enoughDays }
