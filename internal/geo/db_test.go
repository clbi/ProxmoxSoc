package geo

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func writeDB(t *testing.T, path string, recs map[string]mmdbtype.Map) {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: "test-city", IPVersion: 6, RecordSize: 28})
	if err != nil {
		t.Fatal(err)
	}
	for cidr, rec := range recs {
		_, n, _ := net.ParseCIDR(cidr)
		if err := tree.Insert(n, rec); err != nil {
			t.Fatal(err)
		}
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tree.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func city(cc, name string, lat, lon float64) mmdbtype.Map {
	return mmdbtype.Map{
		"country":  mmdbtype.Map{"iso_code": mmdbtype.String(cc)},
		"city":     mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(name)}},
		"location": mmdbtype.Map{"latitude": mmdbtype.Float64(lat), "longitude": mmdbtype.Float64(lon)},
	}
}

func TestDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geoip.mmdb")
	writeDB(t, path, map[string]mmdbtype.Map{
		"81.2.69.0/24":    city("GB", "London", 51.5, -0.12),
		"2a00:1450::/32":  {"country": mmdbtype.Map{"iso_code": mmdbtype.String("DE")}},
		"175.16.199.0/24": {"country": mmdbtype.Map{"iso_code": mmdbtype.String("XX")}},
	})
	d := Open(path)
	if ok, _, err := d.Status(); !ok || err != nil {
		t.Fatalf("Status = %v, %v", ok, err)
	}
	l, ok := d.Locate(netip.MustParseAddr("81.2.69.142"))
	if !ok || l.Country != "GB" || l.City != "London" || !l.Exact || !l.Point || l.Lat != 51.5 {
		t.Errorf("city: %+v %v", l, ok)
	}
	l, ok = d.Locate(netip.MustParseAddr("::ffff:81.2.69.1"))
	if !ok || l.Country != "GB" {
		t.Errorf("mapped: %+v %v", l, ok)
	}
	de, _ := CountryByCode("DE")
	l, ok = d.Locate(netip.MustParseAddr("2a00:1450::1"))
	if !ok || l.Exact || !l.Point || l.Lat != de.Lat {
		t.Errorf("country only: %+v %v", l, ok)
	}
	l, ok = d.Locate(netip.MustParseAddr("175.16.199.1"))
	if !ok || l.Point || l.Country != "XX" {
		t.Errorf("unknown country: %+v %v", l, ok)
	}
	if _, ok := d.Locate(netip.MustParseAddr("8.8.8.8")); ok {
		t.Error("located an address not in the database")
	}

	// A new file is picked up without a restart.
	writeDB(t, path, map[string]mmdbtype.Map{"8.8.8.0/24": city("US", "", 37.75, -97.8)})
	future := time.Now().Add(time.Hour)
	os.Chtimes(path, future, future)
	d.checked = time.Time{}
	if l, ok := d.Locate(netip.MustParseAddr("8.8.8.8")); !ok || l.Country != "US" {
		t.Errorf("after update: %+v %v", l, ok)
	}
}
