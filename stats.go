package main

import (
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// stats counts packets and bytes for Prometheus. The number of series is
// bounded: every label has a fixed set of values, or one that the ruleset, the
// interfaces of the host or the country data determine.
type stats struct {
	ports map[uint16]bool // from 1024 up, published under their own number

	mu     sync.Mutex
	drops  map[dropLabels]*counter
	byPort map[portLabels]*counter

	dropPackets, dropBytes, portPackets *prometheus.Desc
}

type dropLabels struct{ reason, iface, country, proto, family string }

type portLabels struct{ iface, proto, port string }

type counter struct {
	packets, bytes atomic.Uint64
	published      bool // guarded by stats.mu
}

// counters are the counters that a packet belongs to. port is nil for protocols
// without ports.
type counters struct{ drop, port *counter }

func (c counters) add(length uint32) {
	c.drop.packets.Add(1)
	c.drop.bytes.Add(uint64(length))
	if c.port != nil {
		c.port.packets.Add(1)
	}
}

func newStats(prefix string, ports []uint16) *stats {
	s := &stats{
		ports:  make(map[uint16]bool),
		drops:  make(map[dropLabels]*counter),
		byPort: make(map[portLabels]*counter),
		dropPackets: prometheus.NewDesc(prefix+"_packets_total",
			"Dropped packets by log prefix, interface and source country.",
			[]string{"reason", "interface", "country", "country_name", "proto", "family"}, nil),
		dropBytes: prometheus.NewDesc(prefix+"_bytes_total",
			"Dropped bytes, from the length field of the IP header.",
			[]string{"reason", "interface", "country", "country_name", "proto", "family"}, nil),
		portPackets: prometheus.NewDesc(prefix+"_port_packets_total",
			"Dropped packets by destination port. Ports from 1024 up that are not configured share the port \"other\".",
			[]string{"interface", "proto", "port"}, nil),
	}
	for _, port := range ports {
		s.ports[port] = true
	}
	return s
}

func (s *stats) counters(r *record, country string) counters {
	proto := protoLabel(r.Packet.Proto)
	drop := dropLabels{r.Reason, r.Interface, country, proto, familyLabel(r.Packet.Src)}

	s.mu.Lock()
	defer s.mu.Unlock()
	c := counters{drop: getCounter(s.drops, drop)}
	if r.Packet.HasPorts {
		c.port = getCounter(s.byPort, portLabels{r.Interface, proto, s.portLabel(r.Packet.DPort)})
	}
	return c
}

func getCounter[K comparable](m map[K]*counter, key K) *counter {
	c, ok := m[key]
	if !ok {
		c = new(counter)
		m[key] = c
	}
	return c
}

func (s *stats) portLabel(port uint16) string {
	if port < 1024 || s.ports[port] {
		return strconv.Itoa(int(port))
	}
	return "other"
}

func protoLabel(proto uint8) string {
	switch proto {
	case protoICMP, protoIGMP, protoTCP, protoUDP, protoGRE, protoICMPv6:
		return protoName(proto)
	}
	return "other"
}

func familyLabel(src netip.Addr) string {
	switch {
	case src.Is4():
		return "ipv4"
	case src.Is6():
		return "ipv6"
	}
	return "other"
}

func (s *stats) Describe(ch chan<- *prometheus.Desc) {
	ch <- s.dropPackets
	ch <- s.dropBytes
	ch <- s.portPackets
}

func (s *stats) Collect(ch chan<- prometheus.Metric) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for l, c := range s.drops {
		packets, bytes := c.publish()
		labels := []string{l.reason, l.iface, l.country, countryName(l.country), l.proto, l.family}
		ch <- prometheus.MustNewConstMetric(s.dropPackets, prometheus.CounterValue, packets, labels...)
		ch <- prometheus.MustNewConstMetric(s.dropBytes, prometheus.CounterValue, bytes, labels...)
	}
	for l, c := range s.byPort {
		packets, _ := c.publish()
		ch <- prometheus.MustNewConstMetric(s.portPackets, prometheus.CounterValue, packets, l.iface, l.proto, l.port)
	}
}

// publish returns zero the first time, and the actual values from then on.
// rate() and increase() only see changes between two samples, so a series that
// started at its first value would hide the packets up to that point.
func (c *counter) publish() (packets, bytes float64) {
	if !c.published {
		c.published = true
		return 0, 0
	}
	return float64(c.packets.Load()), float64(c.bytes.Load())
}
