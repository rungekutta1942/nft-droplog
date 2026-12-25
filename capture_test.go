package main

import (
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type logged struct {
	prefix   string
	sequence uint32
	payload  []byte
}

// logMessage builds the message that the kernel sends for one record.
func logMessage(l logged) []byte {
	be32 := binary.BigEndian.AppendUint32
	b := make([]byte, nlmsgHeaderLen)
	b = append(b, unix.AF_INET, unix.NFNETLINK_V0, 0, 100)
	b = appendAttr(b, attrPrefix, append([]byte(l.prefix), 0))
	b = appendAttr(b, attrInDev, be32(nil, 1<<30))
	b = appendAttr(b, attrHWAddr, []byte{0, 6, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0})
	timestamp := binary.BigEndian.AppendUint64(nil, 1700000000)
	b = appendAttr(b, attrTimestamp, binary.BigEndian.AppendUint64(timestamp, 250000))
	b = appendAttr(b, attrSequence, be32(nil, l.sequence))
	b = appendAttr(b, attrPayload, l.payload)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], unix.NFNL_SUBSYS_ULOG<<8|msgPacket)
	return b
}

func newTestCapture() *capture {
	return &capture{group: 100, reasons: make(map[string]string), interfaces: make(map[uint32]string)}
}

func TestHandleMessages(t *testing.T) {
	c := newTestCapture()
	payload := ipv4(protoTCP, 0, tcp(1234, 443, 2))
	batch := logMessage(logged{"geoip", 0, payload})
	batch = append(batch, logMessage(logged{"", 5, payload})...)

	var got []record
	c.handleMessages(batch, func(r *record) { got = append(got, *r) })

	if len(got) != 2 {
		t.Fatalf("got %d records, want 2", len(got))
	}
	r := got[0]
	if r.Reason != "geoip" || r.Interface != "if1073741824" || r.Packet.DPort != 443 {
		t.Errorf("got %+v", r)
	}
	if string(r.MAC) != "\x02\x00\x00\x00\x00\x01" {
		t.Errorf("got MAC %x", r.MAC)
	}
	if want := time.Unix(1700000000, 250000000); !r.Time.Equal(want) {
		t.Errorf("got time %v, want %v", r.Time, want)
	}
	if got[1].Reason != "unknown" {
		t.Errorf("got reason %q for a rule without a prefix", got[1].Reason)
	}
	if c.records.Load() != 2 || c.lost.Load() != 4 {
		t.Errorf("got %d records and %d lost, want 2 and 4", c.records.Load(), c.lost.Load())
	}
}

func TestSequenceWrapsAround(t *testing.T) {
	c := newTestCapture()
	c.sequence = 1<<32 - 1
	c.handleMessages(logMessage(logged{"a", 1<<32 - 1, nil}), func(*record) {})
	c.handleMessages(logMessage(logged{"a", 0, nil}), func(*record) {})
	if lost := c.lost.Load(); lost != 0 {
		t.Errorf("got %d lost, want 0", lost)
	}
}

func FuzzHandleMessages(f *testing.F) {
	f.Add(logMessage(logged{"geoip", 0, ipv4(protoTCP, 0, tcp(1, 2, 3))}))
	f.Fuzz(func(t *testing.T, b []byte) {
		newTestCapture().handleMessages(b, func(*record) {})
	})
}

func BenchmarkRepeatedFlow(b *testing.B) { benchmark(b, false) }

func BenchmarkForgedSources(b *testing.B) { benchmark(b, true) }

func benchmark(b *testing.B, forged bool) {
	c := newTestCapture()
	table := newFlowTable(time.Minute, 100000, (&geoTable{}).country, newStats("test", nil))
	payload := ipv4(protoTCP, 0, tcp(1234, 443, 2))
	message := logMessage(logged{"geoip", 0, payload})
	source := message[len(message)-len(payload)+12:]
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if forged {
			binary.BigEndian.PutUint32(source, uint32(i))
		}
		c.handleMessages(message, table.add)
	}
}
