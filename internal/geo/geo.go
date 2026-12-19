// Package geo places IP addresses on a world map.
//
// Lookups read a MaxMind-format database (DB-IP Lite or GeoLite2, city or
// country). A city database gives coordinates; with a country database an
// address is drawn at its country's label point.
package geo

import (
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Country is a country on the map. Path is its outline in map coordinates
// (empty for countries too small for the outline data).
type Country struct {
	Code, Name, NameSV string
	Lon, Lat           float64
	Path               string
}

// CountryByCode returns a country by its ISO 3166-1 alpha-2 code.
func CountryByCode(code string) (Country, bool) {
	c, ok := countries[code]
	return c, ok
}

// Countries returns all countries that have an outline, by code.
func Countries() []Country {
	var out []Country
	for _, c := range countries {
		if c.Path != "" {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

// Map size and projection: equirectangular, cropped to 84°N–58°S. Must match
// internal/geo/gen.
const (
	Width  = 1000.0
	top    = 84.0
	bottom = -58.0
	scale  = Width / 360
	Height = (top - bottom) * scale
)

// Project returns the map position of a longitude and latitude.
func Project(lon, lat float64) (x, y float64) {
	if lat > top {
		lat = top
	}
	if lat < bottom {
		lat = bottom
	}
	return (lon + 180) * scale, (top - lat) * scale
}

// Location is where an address is.
type Location struct {
	Country  string // ISO code, "" if unknown
	City     string
	Lon, Lat float64
	Point    bool // Lon and Lat are set
	Exact    bool // coordinates from the database, not the country's label point
}

// Locator looks up addresses.
type Locator interface {
	Locate(ip netip.Addr) (Location, bool)
}

// Public reports whether an address is routed on the internet: not private,
// loopback, link-local, CGNAT, multicast or documentation space.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// DB is a Locator backed by an mmdb file. It reopens the file when it
// changes, so a monthly download needs no restart. A missing file locates
// nothing.
type DB struct {
	path string

	mu      sync.Mutex
	r       *maxminddb.Reader
	mod     time.Time
	checked time.Time
	err     error
}

// Open returns a DB for path. The file is opened on first use.
func Open(path string) *DB { return &DB{path: path} }

// Status reports whether the database is loaded, and its build date.
func (d *DB) Status() (ok bool, built time.Time, err error) {
	r := d.reader()
	d.mu.Lock()
	defer d.mu.Unlock()
	if r == nil {
		return false, time.Time{}, d.err
	}
	return true, r.Metadata.BuildTime(), nil
}

func (d *DB) reader() *maxminddb.Reader {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if now.Sub(d.checked) < time.Minute && !d.checked.IsZero() {
		return d.r
	}
	d.checked = now
	st, err := os.Stat(d.path)
	if err != nil {
		if d.r != nil {
			d.r.Close()
			d.r = nil
		}
		d.err = err
		return nil
	}
	if d.r != nil && st.ModTime().Equal(d.mod) {
		return d.r
	}
	r, err := maxminddb.Open(d.path)
	if err != nil {
		d.err = err
		return d.r // keep the previous file if the new one is broken
	}
	if d.r != nil {
		d.r.Close()
	}
	d.r, d.mod, d.err = r, st.ModTime(), nil
	return d.r
}

type record struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Latitude  *float64 `maxminddb:"latitude"`
		Longitude *float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

// Locate looks up an address.
func (d *DB) Locate(ip netip.Addr) (Location, bool) {
	r := d.reader()
	if r == nil {
		return Location{}, false
	}
	var rec record
	res := r.Lookup(ip.Unmap())
	if !res.Found() || res.Decode(&rec) != nil {
		return Location{}, false
	}
	loc := Location{Country: rec.Country.ISOCode, City: rec.City.Names["en"]}
	if la, lo := rec.Location.Latitude, rec.Location.Longitude; la != nil && lo != nil && !(*la == 0 && *lo == 0) {
		loc.Lat, loc.Lon, loc.Exact, loc.Point = *la, *lo, true, true
	} else if c, ok := countries[loc.Country]; ok {
		loc.Lat, loc.Lon, loc.Point = c.Lat, c.Lon, true
	}
	return loc, loc.Point || loc.Country != ""
}
