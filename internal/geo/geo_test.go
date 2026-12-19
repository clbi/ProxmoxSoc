package geo

import (
	"fmt"
	"math"
	"net/netip"
	"testing"
)

func TestPublicAddrs(t *testing.T) {
	cases := []struct {
		msg  string
		want string
	}{
		{"Failed password for root from 203.0.114.9 port 22 ssh2", "[203.0.114.9]"},
		{"Accepted publickey for claes from 192.168.1.10 port 51000", "[]"},
		{"1.2.3.4 8.8.8.8,9.9.9.9", "[1.2.3.4 8.8.8.8 9.9.9.9]"},
		{"kernel 5.15.0.1.2 and 10.0.0.1", "[]"},
		{`{"request":{"remote_ip":"172.70.1.1","client_ip":"81.2.69.142"}}`, "[81.2.69.142]"},
		{`{"request":{"remote_ip":"104.16.1.1","client_ip":"10.1.1.1"}}`, "[]"},
		{"connect from 2a00:1450:4001:82b::200e at 11:02:03", "[2a00:1450:4001:82b::200e]"},
		{"mac aa:bb:cc:dd:ee:ff fe80::1 ::1 ::ffff:81.2.69.160", "[81.2.69.160]"},
	}
	for _, c := range cases {
		if got := fmt.Sprint(PublicAddrs(c.msg)); got != c.want {
			t.Errorf("PublicAddrs(%q) = %s, want %s", c.msg, got, c.want)
		}
	}
}

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"8.8.8.8": true, "100.64.1.1": false, "192.0.2.5": false, "127.0.0.1": false,
		"2001:db8::1": false, "2a00:1450::1": true, "::ffff:10.0.0.1": false,
	} {
		if got := Public(netip.MustParseAddr(s)); got != want {
			t.Errorf("Public(%s) = %v", s, got)
		}
	}
}

func TestProjectAndCountries(t *testing.T) {
	x, y := Project(0, 0)
	if math.Abs(x-Width/2) > 1e-9 || math.Abs(y-84*scale) > 1e-9 {
		t.Errorf("Project(0,0) = %v,%v", x, y)
	}
	se, ok := CountryByCode("SE")
	if !ok || se.NameSV != "Sverige" || se.Path == "" {
		t.Errorf("SE = %+v", se)
	}
	if sg, ok := CountryByCode("SG"); !ok || sg.Lat == 0 {
		t.Errorf("SG = %+v", sg)
	}
	if n := len(Countries()); n < 150 {
		t.Errorf("only %d countries with outlines", n)
	}
}

func TestMissingDB(t *testing.T) {
	d := Open(t.TempDir() + "/none.mmdb")
	if _, ok := d.Locate(netip.MustParseAddr("8.8.8.8")); ok {
		t.Error("located without a database")
	}
	if ok, _, err := d.Status(); ok || err == nil {
		t.Errorf("Status = %v, %v", ok, err)
	}
}
