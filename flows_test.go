package main

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"strings"
)

var start = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

func newTestTable(max int) *flowTable {
	country := func(a netip.Addr) string {
		if a.IsValid() {
			return "NO"
		}
		return unknownCountry
	}
	return newFlowTable(time.Minute, max, country, newStats("test", []uint16{8080}))
}

func drop(reason string, at time.Duration, source int, dport uint16) *record {
	src := netip.AddrFrom4([4]byte{192, 0, byte(source >> 8), byte(source)})
	return &record{
		Reason:    reason,
		Interface: "wan0",
		MAC:       []byte{2, 0, 0, 0, 0, 1},
		Time:      start.Add(at),
		Packet:    packet{Src: src, Dst: dst4, Proto: protoTCP, Length: 60, HasPorts: true, SPort: 1234, DPort: dport, TCPFlags: 2},
	}
}

func totalPackets(flows []*flow) (n uint64) {
	for _, f := range flows {
		n += f.Packets
	}
	return n
}

func TestPacketsShareAFlow(t *testing.T) {
	table := newTestTable(10)
	table.add(drop("geoip", 5*time.Second, 1, 443))
	second := drop("geoip", 20*time.Second, 1, 443)
	second.Packet.SPort = 9999
	second.Packet.TCPFlags = 0x10
	table.add(second)
	table.add(drop("geoip", 61*time.Second, 1, 443))
	table.add(drop("geoip", 5*time.Second, 1, 80))
	table.add(drop("crowdsec", 5*time.Second, 1, 443))

	flows := table.take()
	if len(flows) != 4 {
		t.Fatalf("got %d flows, want 4", len(flows))
	}
	for _, f := range flows {
		if f.Packets != 2 {
			continue
		}
		if f.Bytes != 120 || f.SPort != 1234 || f.TCPFlags != 0x12 || f.Country != "NO" || f.MAC != "02:00:00:00:00:01" ||
			!f.First.Equal(start.Add(5*time.Second)) || !f.Last.Equal(start.Add(20*time.Second)) {
			t.Errorf("got %+v", f)
		}
	}
	if n := totalPackets(flows); n != 5 {
		t.Errorf("got %d packets, want 5", n)
	}
	if n := len(table.take()); n != 0 {
		t.Errorf("%d flows left after take", n)
	}
}

func TestFloodDoesNotHideOtherReasons(t *testing.T) {
	const max = 100
	table := newTestTable(max)
	for i := range 10000 {
		table.add(drop("flood", 0, i, 443))
	}
	table.add(drop("geoip", 0, 1, 443))

	var combined, other uint64
	flows := table.take()
	for _, f := range flows {
		if f.Combined {
			combined += f.Packets
			if f.Src.IsValid() || f.HasPorts || f.Country != "NO" {
				t.Errorf("got combined flow %+v", f)
			}
		}
		if f.Reason == "geoip" && !f.Combined {
			other++
		}
	}
	if len(flows) != max/2+2 {
		t.Errorf("got %d flows, want %d", len(flows), max/2+2)
	}
	if combined != 10000-max/2 || combined != table.combinedPackets {
		t.Errorf("got %d combined packets, and %d in the metric", combined, table.combinedPackets)
	}
	if other != 1 {
		t.Error("the flood hid a packet with another reason")
	}
	if n := totalPackets(flows); n != 10001 {
		t.Errorf("got %d packets, want 10001", n)
	}
}

func TestRestoreKeepsEveryPacketWithinTheLimit(t *testing.T) {
	const max = 10
	table := newTestTable(max)
	for minute := range 50 {
		for i := range 20 {
			table.add(drop(fmt.Sprint("reason", i%4), time.Duration(minute)*time.Minute, i, 443))
		}
		table.restore(table.take())
		if n := len(table.flows); n > 2*max {
			t.Fatalf("table has %d flows", n)
		}
	}
	stored := totalPackets(table.take())
	if table.discardedPackets == 0 || stored+table.discardedPackets != 1000 {
		t.Errorf("got %d stored and %d discarded packets, want a total of 1000", stored, table.discardedPackets)
	}
}

func TestMetrics(t *testing.T) {
	table := newTestTable(1)
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(table.stats)
	for i := range 3 {
		table.add(drop("geoip", 0, i, 443))
	}
	table.add(drop("geoip", 0, 1, 8080))
	table.add(drop("geoip", 0, 1, 50000))

	const format = `
# HELP test_packets_total Dropped packets by log prefix, interface and source country.
# TYPE test_packets_total counter
test_packets_total{country="NO",country_name="Norway",family="ipv4",interface="wan0",proto="tcp",reason="geoip"} %d
# HELP test_port_packets_total Dropped packets by destination port. Ports from 1024 up that are not configured share the port "other".
# TYPE test_port_packets_total counter
test_port_packets_total{interface="wan0",port="443",proto="tcp"} %d
test_port_packets_total{interface="wan0",port="8080",proto="tcp"} %d
test_port_packets_total{interface="wan0",port="other",proto="tcp"} %d
`
	for _, want := range []string{fmt.Sprintf(format, 0, 0, 0, 0), fmt.Sprintf(format, 5, 3, 1, 1)} {
		if err := testutil.GatherAndCompare(registry, strings.NewReader(want), "test_packets_total", "test_port_packets_total"); err != nil {
			t.Error(err)
		}
	}
}
