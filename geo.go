package main

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"sync/atomic"
	"time"
)

// unknownCountry is the country of an address that is in no range.
const unknownCountry = "unknown"

// geoTable maps addresses to countries. The ranges of each family are sorted and
// do not overlap. They hold plain integers and no pointers, so that the garbage
// collector does not have to scan them.
type geoTable struct {
	v4        []range4
	v6        []range6
	countries []string
}

type range4 struct {
	start, end uint32
	country    uint16 // index in countries
}

type range6 struct {
	start, end [16]byte
	country    uint16
}

// country finds the last range that starts at or before the address. The address
// can still be in the gap after that range.
func (t *geoTable) country(addr netip.Addr) string {
	switch {
	case addr.Is4():
		b := addr.As4()
		a := binary.BigEndian.Uint32(b[:])
		i := sort.Search(len(t.v4), func(i int) bool { return t.v4[i].start > a }) - 1
		if i >= 0 && a <= t.v4[i].end {
			return t.countries[t.v4[i].country]
		}
	case addr.Is6():
		a := addr.As16()
		i := sort.Search(len(t.v6), func(i int) bool { return bytes.Compare(t.v6[i].start[:], a[:]) > 0 }) - 1
		if i >= 0 && bytes.Compare(a[:], t.v6[i].end[:]) <= 0 {
			return t.countries[t.v6[i].country]
		}
	}
	return unknownCountry
}

func (t *geoTable) size() int { return len(t.v4) + len(t.v6) }

// readGeoTable reads records of "start,end,country". The format is that of
// geoip-nft and of the DB-IP Lite country database.
func readGeoTable(r io.Reader) (*geoTable, error) {
	records := csv.NewReader(r)
	records.Comment = '#'
	records.FieldsPerRecord = 3
	records.ReuseRecord = true

	t := &geoTable{}
	indexes := make(map[string]uint16)
	for {
		fields, err := records.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		line, _ := records.FieldPos(0)

		start, err1 := netip.ParseAddr(fields[0])
		end, err2 := netip.ParseAddr(fields[1])
		if err := errors.Join(err1, err2); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if start.Is4() != end.Is4() || end.Less(start) {
			return nil, fmt.Errorf("line %d: %s-%s is not a valid range", line, start, end)
		}
		code := fields[2]
		if len(code) != 2 {
			return nil, fmt.Errorf("line %d: country code %q does not have two letters", line, code)
		}
		country, ok := indexes[code]
		if !ok {
			country = uint16(len(t.countries))
			code = string([]byte(code)) // detach from the line that it is part of
			indexes[code] = country
			t.countries = append(t.countries, code)
		}

		if !t.append(start, end, country) {
			return nil, fmt.Errorf("line %d: range overlaps the previous one or is out of order", line)
		}
	}
	if t.size() == 0 {
		return nil, errors.New("no address ranges")
	}
	return t, nil
}

// append adds a range and reports false if it does not follow the previous range
// of its family, because the binary search needs sorted ranges.
func (t *geoTable) append(start, end netip.Addr, country uint16) bool {
	if start.Is4() {
		s, e := start.As4(), end.As4()
		r := range4{binary.BigEndian.Uint32(s[:]), binary.BigEndian.Uint32(e[:]), country}
		if n := len(t.v4); n > 0 && t.v4[n-1].end >= r.start {
			return false
		}
		t.v4 = append(t.v4, r)
		return true
	}
	r := range6{start.As16(), end.As16(), country}
	if n := len(t.v6); n > 0 && bytes.Compare(t.v6[n-1].end[:], r.start[:]) >= 0 {
		return false
	}
	t.v6 = append(t.v6, r)
	return true
}

// geoFile is a geoTable that follows a file. Without usable data, every country
// is unknown.
type geoFile struct {
	path     string
	table    atomic.Pointer[geoTable]
	modified time.Time
}

func newGeoFile(path string) *geoFile {
	g := &geoFile{path: path}
	g.table.Store(&geoTable{})
	return g
}

func (g *geoFile) country(addr netip.Addr) string { return g.table.Load().country(addr) }

// refresh loads the file if it has changed. After an error, the previous data
// stays in use. It must not be called concurrently.
func (g *geoFile) refresh() error {
	if g.path == "" {
		return nil
	}
	f, err := os.Open(g.path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.ModTime().Equal(g.modified) {
		return nil
	}
	table, err := readGeoTable(f)
	if err != nil {
		return fmt.Errorf("%s: %w", g.path, err)
	}
	g.table.Store(table)
	g.modified = info.ModTime()
	return nil
}
