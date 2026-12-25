package main

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
)

// Protocol numbers assigned by IANA. IPv6 uses the same numbers for its extension
// headers.
const (
	protoHopByHop = 0
	protoICMP     = 1
	protoIGMP     = 2
	protoTCP      = 6
	protoUDP      = 17
	protoRouting  = 43
	protoFragment = 44
	protoGRE      = 47
	protoAH       = 51
	protoICMPv6   = 58
	protoDestOpts = 60
	protoDCCP     = 33
	protoSCTP     = 132
	protoUDPLite  = 136
)

// packet holds the header fields of a logged packet. Src and Dst are invalid if
// the header could not be parsed. The transport fields are only set if the
// captured bytes contain them, which is never the case for the second and later
// fragments of a datagram.
type packet struct {
	Src, Dst netip.Addr
	Proto    uint8
	Length   uint32 // of the IP datagram, from its header

	HasPorts     bool
	SPort, DPort uint16
	TCPFlags     uint8

	HasICMP            bool
	ICMPType, ICMPCode uint8
}

// parsePacket reads the headers of a packet that starts with its IP header. The
// data comes from the network and can be truncated at any byte.
func parsePacket(b []byte) packet {
	if len(b) == 0 {
		return packet{}
	}
	switch b[0] >> 4 {
	case 4:
		return parseIPv4(b)
	case 6:
		return parseIPv6(b)
	}
	return packet{}
}

func parseIPv4(b []byte) packet {
	const minHeader = 20
	if len(b) < minHeader {
		return packet{}
	}
	p := packet{
		Src:    netip.AddrFrom4([4]byte(b[12:16])),
		Dst:    netip.AddrFrom4([4]byte(b[16:20])),
		Proto:  b[9],
		Length: uint32(binary.BigEndian.Uint16(b[2:])),
	}
	headerLen := int(b[0]&0x0f) * 4
	fragmentOffset := binary.BigEndian.Uint16(b[6:]) & 0x1fff
	if headerLen >= minHeader && headerLen <= len(b) && fragmentOffset == 0 {
		p.parseTransport(b[headerLen:])
	}
	return p
}

// parseIPv6 follows the extension headers to the transport header. If the data ends
// before the transport header, Proto is the last type found.
func parseIPv6(b []byte) packet {
	const header = 40
	if len(b) < header {
		return packet{}
	}
	p := packet{
		Src:    netip.AddrFrom16([16]byte(b[8:24])),
		Dst:    netip.AddrFrom16([16]byte(b[24:40])),
		Proto:  b[6],
		Length: header + uint32(binary.BigEndian.Uint16(b[4:])),
	}

	rest := b[header:]
	for isIPv6Extension(p.Proto) {
		if len(rest) < 8 {
			return p
		}
		// RFC 8200, section 4: the length is in 8-byte units, minus 1.
		size := (int(rest[1]) + 1) * 8
		switch p.Proto {
		case protoFragment:
			// RFC 8200, section 4.5: the fragment header has a fixed size. Only the
			// first fragment, at offset 0, contains the transport header.
			size = 8
			if binary.BigEndian.Uint16(rest[2:])&0xfff8 != 0 {
				p.Proto = rest[0]
				return p
			}
		case protoAH:
			// RFC 4302, section 2.2: the length is in 4-byte units, minus 2.
			size = (int(rest[1]) + 2) * 4
		}
		p.Proto = rest[0]
		if size > len(rest) {
			return p
		}
		rest = rest[size:]
	}
	p.parseTransport(rest)
	return p
}

func isIPv6Extension(proto uint8) bool {
	switch proto {
	case protoHopByHop, protoRouting, protoFragment, protoAH, protoDestOpts:
		return true
	}
	return false
}

// parseTransport reads the ports, or the type and code of an ICMP message. All
// protocols with ports have them in the first 4 bytes.
func (p *packet) parseTransport(b []byte) {
	switch p.Proto {
	case protoTCP, protoUDP, protoDCCP, protoSCTP, protoUDPLite:
		if len(b) < 4 {
			return
		}
		p.HasPorts = true
		p.SPort = binary.BigEndian.Uint16(b)
		p.DPort = binary.BigEndian.Uint16(b[2:])
		if p.Proto == protoTCP && len(b) > 13 {
			p.TCPFlags = b[13]
		}
	case protoICMP, protoICMPv6:
		if len(b) < 2 {
			return
		}
		p.HasICMP = true
		p.ICMPType, p.ICMPCode = b[0], b[1]
	}
}

// protoName returns the number itself for a protocol that is not listed.
func protoName(proto uint8) string {
	switch proto {
	case protoICMP:
		return "icmp"
	case protoIGMP:
		return "igmp"
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	case protoGRE:
		return "gre"
	case protoICMPv6:
		return "icmpv6"
	}
	return strconv.Itoa(int(proto))
}

// tcpFlagNames is indexed by the position of the bit, from the lowest.
var tcpFlagNames = [...]string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}

func tcpFlagString(flags uint8) string {
	var names []string
	for bit, name := range tcpFlagNames {
		if flags&(1<<bit) != 0 {
			names = append(names, name)
		}
	}
	return strings.Join(names, ",")
}
