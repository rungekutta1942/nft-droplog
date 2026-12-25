package main

import (
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
)

// stats counts packets and bytes for Prometheus. The number of series is
// bounded: every label has a fixed set of values, or one that the ruleset, the
// interfaces of the host or the country data determine.
type stats struct {
	ports map[uint16]bool // from 1024 up, published under their own number

	mu     sync.Mutex
	drops  map[dropLabels]*counter
	byPort map[portLabels]*counter
}

// dropLabels identifies a counter of packets and bytes.
type dropLabels struct{ reason, iface, country, proto, family string }

// portLabels identifies a counter by port. It has neither reason nor country,
// because every combination with a port would be a separate time series.
type portLabels struct{ iface, proto, port string }

type counter struct {
	packets, bytes atomic.Uint64
	published      bool // whether a scrape has included it; guarded by stats.mu
}

// counters are the counters that a packet belongs to. port is nil if the packet
// has no ports.
type counters struct{ drop, port *counter }

func (c counters) add(length uint32) {
	c.drop.packets.Add(1)
	c.drop.bytes.Add(uint64(length))
	if c.port != nil {
		c.port.packets.Add(1)
	}
}

func newStats(ports []uint16) *stats {
	s := &stats{
		ports:  make(map[uint16]bool),
		drops:  make(map[dropLabels]*counter),
		byPort: make(map[portLabels]*counter),
	}
	for _, port := range ports {
		s.ports[port] = true
	}
	return s
}

// counters returns the counters for a packet and creates those that do not exist.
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

// portLabel limits the number of time series that a port scan can create.
func (s *stats) portLabel(port uint16) string {
	if port < 1024 || s.ports[port] {
		return strconv.Itoa(int(port))
	}
	return "other"
}

// protoLabel combines the less common protocols. A flood with random protocol
// numbers would otherwise create 256 time series for each country.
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

// metrics returns the counters as metrics whose names start with prefix.
func (s *stats) metrics(prefix string) []*metric {
	packets := &metric{name: prefix + "_packets_total", kind: counterType,
		help: "Dropped packets by log prefix, interface and source country."}
	bytes := &metric{name: prefix + "_bytes_total", kind: counterType,
		help: "Dropped bytes, from the length field of the IP header."}
	portPackets := &metric{name: prefix + "_port_packets_total", kind: counterType,
		help: "Dropped packets by destination port. Ports from 1024 up that are not configured share the port \"other\"."}

	s.mu.Lock()
	defer s.mu.Unlock()
	for l, c := range s.drops {
		labels := []string{
			"country", l.country, "country_name", countryName(l.country), "family", l.family,
			"interface", l.iface, "proto", l.proto, "reason", l.reason,
		}
		p, b := c.publish()
		packets.add(p, labels...)
		bytes.add(b, labels...)
	}
	for l, c := range s.byPort {
		p, _ := c.publish()
		portPackets.add(p, "interface", l.iface, "port", l.port, "proto", l.proto)
	}
	return []*metric{packets, bytes, portPackets}
}

// publish returns zero the first time, and the actual values from then on.
// rate() and increase() only see changes between two samples, so a series that
// started at its first value would hide the packets up to that point.
func (c *counter) publish() (packets, bytes uint64) {
	if !c.published {
		c.published = true
		return 0, 0
	}
	return c.packets.Load(), c.bytes.Load()
}
