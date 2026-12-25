package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ranges = `# comment
1.0.0.0,1.0.0.255,AU
1.0.2.0,1.255.255.255,NO
2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,SE
`

func TestCountry(t *testing.T) {
	table, err := readGeoTable(strings.NewReader(ranges))
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"0.255.255.255":  unknownCountry,
		"1.0.0.0":        "AU",
		"1.0.0.255":      "AU",
		"1.0.1.0":        unknownCountry,
		"1.0.2.0":        "NO",
		"1.255.255.255":  "NO",
		"2.0.0.0":        unknownCountry,
		"2001:db7::":     unknownCountry,
		"2001:db8::":     "SE",
		"2001:db8:ff::1": "SE",
		"2001:db9::":     unknownCountry,
	} {
		if got := table.country(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: got %s, want %s", addr, got, want)
		}
	}
	if got := table.country(netip.Addr{}); got != unknownCountry {
		t.Errorf("invalid address: got %s", got)
	}
}

func TestReadGeoTableRejects(t *testing.T) {
	for name, data := range map[string]string{
		"empty":             "",
		"text":              "a,b,NO\n",
		"two fields":        "1.0.0.0,1.0.0.1\n",
		"mixed families":    "1.0.0.0,::1,NO\n",
		"reversed":          "1.0.0.1,1.0.0.0,NO\n",
		"overlap":           "1.0.0.0,1.0.0.9,NO\n1.0.0.9,1.0.0.10,SE\n",
		"long country":      "1.0.0.0,1.0.0.1,NOR\n",
		"IPv6 not in order": "2::,2::1,NO\n1::,1::1,NO\n",
	} {
		if _, err := readGeoTable(strings.NewReader(data)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ranges.csv")
	g := newGeoFile(path)
	addr := netip.MustParseAddr("1.0.0.1")
	replace := func(data string, modified time.Time) error {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, modified, modified); err != nil {
			t.Fatal(err)
		}
		return g.refresh()
	}

	if err := g.refresh(); err == nil || g.country(addr) != unknownCountry {
		t.Errorf("missing file: err %v, country %s", err, g.country(addr))
	}
	if err := replace(ranges, start); err != nil || g.country(addr) != "AU" {
		t.Errorf("first file: err %v, country %s", err, g.country(addr))
	}
	if err := replace("broken", start.Add(time.Hour)); err == nil || g.country(addr) != "AU" {
		t.Errorf("broken file: err %v, country %s", err, g.country(addr))
	}
	if err := replace("1.0.0.0,1.0.0.9,SE\n", start.Add(2*time.Hour)); err != nil || g.country(addr) != "SE" {
		t.Errorf("new file: err %v, country %s", err, g.country(addr))
	}
}
