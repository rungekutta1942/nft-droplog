package main

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// flowKey identifies packets that share a flow. A combined flow has only
// Interval, Reason, Interface, Proto and Country. It takes the packets that do
// not fit in the table, so that a flood from forged addresses cannot grow the
// table without bound.
type flowKey struct {
	Interval  int64 // number of the interval since the Unix epoch
	Reason    string
	Interface string
	Proto     uint8

	Src, Dst           netip.Addr
	HasPorts, HasICMP  bool
	DPort              uint16
	ICMPType, ICMPCode uint8

	Combined bool
	Country  string // only in the key of a combined flow
}

// flow counts the packets with the same key. It becomes one row in the database.
type flow struct {
	flowKey
	Country     string
	First, Last time.Time
	Packets     uint64
	Bytes       uint64
	TCPFlags    uint8  // of all packets
	SPort       uint16 // of the first packet
	MAC         string // of the first packet

	// Kept here so that a further packet of the flow is counted without a lookup.
	// Not set in a combined flow, whose packets differ in port.
	counters counters
}

// merge adds the packets of g to f. The fields that describe the first packet keep
// the values of f.
func (f *flow) merge(g *flow) {
	if g.First.Before(f.First) {
		f.First = g.First
	}
	if g.Last.After(f.Last) {
		f.Last = g.Last
	}
	f.Packets += g.Packets
	f.Bytes += g.Bytes
	f.TCPFlags |= g.TCPFlags
}

// flowTable collects flows between two commits. All captures share it.
type flowTable struct {
	interval time.Duration
	max      int // applies separately to flows that are combined and to those that are not
	country  func(netip.Addr) string
	stats    *stats

	mu        sync.Mutex
	flows     map[flowKey]*flow
	combined  int            // flows that are combined
	perReason map[string]int // flows that are not combined

	combinedPackets, discardedPackets uint64
}

func newFlowTable(interval time.Duration, maxFlows int, country func(netip.Addr) string, s *stats) *flowTable {
	return &flowTable{
		interval:  interval,
		max:       maxFlows,
		country:   country,
		stats:     s,
		flows:     make(map[flowKey]*flow),
		perReason: make(map[string]int),
	}
}

// add counts one packet, in the metrics and in its flow.
func (t *flowTable) add(r *record) {
	p := &r.Packet
	key := flowKey{
		Interval:  r.Time.UnixNano() / int64(t.interval),
		Reason:    r.Reason,
		Interface: r.Interface,
		Proto:     p.Proto,
		Src:       p.Src,
		Dst:       p.Dst,
		HasPorts:  p.HasPorts,
		DPort:     p.DPort,
		HasICMP:   p.HasICMP,
		ICMPType:  p.ICMPType,
		ICMPCode:  p.ICMPCode,
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if f, ok := t.flows[key]; ok {
		f.counters.add(p.Length)
		f.Packets++
		f.Bytes += uint64(p.Length)
		f.TCPFlags |= p.TCPFlags
		if r.Time.After(f.Last) {
			f.Last = r.Time
		}
		return
	}

	country := t.country(p.Src)
	f := flow{
		flowKey:  key,
		Country:  country,
		First:    r.Time,
		Last:     r.Time,
		Packets:  1,
		Bytes:    uint64(p.Length),
		TCPFlags: p.TCPFlags,
		SPort:    p.SPort,
		counters: t.stats.counters(r, country),
	}
	f.counters.add(p.Length)
	// A flow without room is combined and loses its address. Not formatting it
	// saves an allocation for each packet of a flood.
	if t.hasRoom(r.Reason) {
		f.MAC = net.HardwareAddr(r.MAC).String()
	}
	t.place(f)
}

// hasRoom reports whether the table takes another flow for this reason. No
// reason can use more than half of the table, so a flood that matches one rule
// does not hide the packets that other rules drop.
func (t *flowTable) hasRoom(reason string) bool {
	return len(t.flows)-t.combined < t.max && t.perReason[reason] < (t.max+1)/2
}

// place puts a flow in the table. It merges the flow with an existing one that has
// the same key, and combines it if there is no room.
func (t *flowTable) place(f flow) {
	if old, ok := t.flows[f.flowKey]; ok {
		old.merge(&f)
		return
	}
	if !f.Combined && t.hasRoom(f.Reason) {
		t.perReason[f.Reason]++
		t.flows[f.flowKey] = &f
		return
	}

	if !f.Combined {
		t.combinedPackets += f.Packets
		f = f.combine()
	}
	if old, ok := t.flows[f.flowKey]; ok {
		old.merge(&f)
		return
	}
	// The number of combined flows is small, but it grows for as long as commits
	// fail.
	if t.combined >= t.max {
		t.discardedPackets += f.Packets
		return
	}
	t.combined++
	t.flows[f.flowKey] = &f
}

// combine returns the flow without the details that a combined flow does not have.
func (f *flow) combine() flow {
	return flow{
		flowKey: flowKey{
			Interval:  f.Interval,
			Reason:    f.Reason,
			Interface: f.Interface,
			Proto:     f.Proto,
			Combined:  true,
			Country:   f.Country,
		},
		Country:  f.Country,
		First:    f.First,
		Last:     f.Last,
		Packets:  f.Packets,
		Bytes:    f.Bytes,
		TCPFlags: f.TCPFlags,
	}
}

// take empties the table and returns its flows.
func (t *flowTable) take() []*flow {
	t.mu.Lock()
	defer t.mu.Unlock()
	flows := make([]*flow, 0, len(t.flows))
	for _, f := range t.flows {
		flows = append(flows, f)
	}
	clear(t.flows)
	clear(t.perReason)
	t.combined = 0
	return flows
}

// restore puts flows back that could not be stored. Their packets are already in
// the metrics.
func (t *flowTable) restore(flows []*flow) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range flows {
		t.place(*f)
	}
}

type flowTableState struct {
	flows                             int
	combinedPackets, discardedPackets uint64
}

// state returns the values for the metrics.
func (t *flowTable) state() flowTableState {
	t.mu.Lock()
	defer t.mu.Unlock()
	return flowTableState{len(t.flows), t.combinedPackets, t.discardedPackets}
}
