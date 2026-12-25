package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

var (
	src4 = netip.MustParseAddr("192.0.2.1")
	dst4 = netip.MustParseAddr("198.51.100.2")
	src6 = netip.MustParseAddr("2001:db8::1")
	dst6 = netip.MustParseAddr("2001:db8::2")
)

func ipv4(proto uint8, fragmentOffset uint16, transport []byte) []byte {
	b := make([]byte, 20)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], 1400)
	binary.BigEndian.PutUint16(b[6:], fragmentOffset)
	b[9] = proto
	copy(b[12:], src4.AsSlice())
	copy(b[16:], dst4.AsSlice())
	return append(b, transport...)
}

func ipv6(next uint8, payload []byte) []byte {
	b := make([]byte, 40)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], 1400)
	b[6] = next
	copy(b[8:], src6.AsSlice())
	copy(b[24:], dst6.AsSlice())
	return append(b, payload...)
}

func tcp(sport, dport uint16, flags uint8) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	b[13] = flags
	return b
}

func TestParsePacket(t *testing.T) {
	const synAck = 0x12
	tcp4 := packet{Src: src4, Dst: dst4, Proto: protoTCP, Length: 1400, HasPorts: true, SPort: 1234, DPort: 443, TCPFlags: synAck}
	tcp6 := packet{Src: src6, Dst: dst6, Proto: protoTCP, Length: 1440, HasPorts: true, SPort: 1234, DPort: 443, TCPFlags: synAck}
	segment := tcp(1234, 443, synAck)

	withOptions := ipv4(protoTCP, 0, append(make([]byte, 4), segment...))
	withOptions[0] = 0x46

	hopByHop := append([]byte{protoDestOpts, 0, 0, 0, 0, 0, 0, 0}, protoTCP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	authentication := append([]byte{protoTCP, 4}, make([]byte, 22)...)
	firstFragment := []byte{protoTCP, 0, 0, 1, 0, 0, 0, 9}
	laterFragment := []byte{protoTCP, 0, 0, 8, 0, 0, 0, 9}

	tests := map[string]struct {
		data []byte
		want packet
	}{
		"empty":           {nil, packet{}},
		"not IP":          {[]byte{0x10, 1, 2, 3}, packet{}},
		"IPv4 TCP":        {ipv4(protoTCP, 0, segment), tcp4},
		"IPv4 options":    {withOptions, tcp4},
		"IPv4 cut header": {ipv4(protoTCP, 0, nil)[:19], packet{}},
		"IPv4 fragment":   {ipv4(protoTCP, 8, segment), packet{Src: src4, Dst: dst4, Proto: protoTCP, Length: 1400}},
		"IPv4 ICMP": {ipv4(protoICMP, 0, []byte{3, 13}),
			packet{Src: src4, Dst: dst4, Proto: protoICMP, Length: 1400, HasICMP: true, ICMPType: 3, ICMPCode: 13}},
		"IPv6 TCP":            {ipv6(protoTCP, segment), tcp6},
		"IPv6 extensions":     {ipv6(protoHopByHop, append(hopByHop, segment...)), tcp6},
		"IPv6 authentication": {ipv6(protoAH, append(authentication, segment...)), tcp6},
		"IPv6 first fragment": {ipv6(protoFragment, append(firstFragment, segment...)), tcp6},
		"IPv6 later fragment": {ipv6(protoFragment, append(laterFragment, segment...)),
			packet{Src: src6, Dst: dst6, Proto: protoTCP, Length: 1440}},
		"IPv6 cut extension": {ipv6(protoHopByHop, []byte{protoTCP, 200, 0, 0, 0, 0, 0, 0}),
			packet{Src: src6, Dst: dst6, Proto: protoTCP, Length: 1440}},
		"IPv6 no next header": {ipv6(59, nil), packet{Src: src6, Dst: dst6, Proto: 59, Length: 1440}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if got := parsePacket(test.data); got != test.want {
				t.Errorf("got  %+v\nwant %+v", got, test.want)
			}
		})
	}
}

func FuzzParsePacket(f *testing.F) {
	f.Add(ipv4(protoTCP, 0, tcp(1, 2, 3)))
	f.Add(ipv6(protoHopByHop, append([]byte{protoAH, 0, 0, 0, 0, 0, 0, 0, protoTCP, 1, 0, 0, 0, 0, 0, 0}, tcp(1, 2, 3)...)))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := parsePacket(b)
		if p.HasPorts && p.HasICMP {
			t.Errorf("both ports and ICMP fields: %+v", p)
		}
	})
}

func TestTCPFlagString(t *testing.T) {
	if got := tcpFlagString(0x12); got != "SYN,ACK" {
		t.Errorf("got %q", got)
	}
}
