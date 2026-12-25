package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// From linux/netfilter/nfnetlink_log.h. The unix package does not have them.
const (
	// Message types
	msgPacket = 0 // NFULNL_MSG_PACKET
	msgConfig = 1 // NFULNL_MSG_CONFIG

	// Attributes of a configuration message, and their values
	cfgCmd       = 1 // NFULA_CFG_CMD
	cfgMode      = 2 // NFULA_CFG_MODE
	cfgFlags     = 6 // NFULA_CFG_FLAGS
	cmdBind      = 1 // NFULNL_CFG_CMD_BIND
	copyPacket   = 2 // NFULNL_COPY_PACKET
	flagSequence = 1 // NFULNL_CFG_F_SEQ: number the records of the group

	// Attributes of a packet message
	attrTimestamp = 3  // NFULA_TIMESTAMP
	attrInDev     = 4  // NFULA_IFINDEX_INDEV
	attrHWAddr    = 8  // NFULA_HWADDR
	attrPayload   = 9  // NFULA_PAYLOAD
	attrPrefix    = 10 // NFULA_PREFIX
	attrSequence  = 12 // NFULA_SEQ
)

const (
	nlmsgHeaderLen = 16
	nfgenHeaderLen = 4
	attrHeaderLen  = 4
	attrTypeMask   = 0x3fff // without the flags NLA_F_NESTED and NLA_F_NET_BYTEORDER

	// The kernel queues records here while the daemon is busy, for example with
	// garbage collection.
	socketBufferSize = 8 << 20

	// The kernel sends records in batches of at most one memory page, or one
	// record if it is larger.
	readBufferSize = 64 << 10

	// Enough for an IPv6 header, some extension headers and a TCP header. It
	// applies to log rules that have no snaplen of their own.
	copyRange = 128
)

// record is one logged packet.
type record struct {
	Reason    string // the log prefix of the rule
	Interface string // where the packet arrived; empty for local output
	MAC       []byte // of the previous hop, if the link has addresses; valid until the next record
	Time      time.Time
	Packet    packet
}

// capture receives the records of one NFLOG group. The kernel never waits for
// it: if the socket buffer is full, records are lost and packets are not
// affected.
type capture struct {
	group      uint16
	socket     *os.File
	reasons    map[string]string
	interfaces map[uint32]string
	sequence   uint32 // expected in the next record
	record     record // reused to avoid an allocation for each record

	records, lost atomic.Uint64
}

// openCapture binds to an NFLOG group, which needs CAP_NET_ADMIN. Only one
// process can be bound to a group.
func openCapture(group uint16) (*capture, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("open netlink socket: %w", err)
	}
	c := &capture{
		group:      group,
		socket:     os.NewFile(uintptr(fd), "nflog"),
		reasons:    make(map[string]string),
		interfaces: make(map[uint32]string),
	}
	if err := c.bind(fd); err != nil {
		c.socket.Close()
		return nil, fmt.Errorf("bind to NFLOG group %d: %w", group, err)
	}
	return c, nil
}

// bind prepares the socket and binds it to the group.
func (c *capture) bind(fd int) error {
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	// SO_RCVBUF would be limited by net.core.rmem_max.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBufferSize); err != nil {
		return fmt.Errorf("set the socket buffer size, which needs CAP_NET_ADMIN: %w", err)
	}
	// The sequence numbers reveal lost records, so the error that the socket
	// would report for them is redundant.
	if err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_NO_ENOBUFS, 1); err != nil {
		return err
	}

	const requestSequence = 1
	if _, err := c.socket.Write(configRequest(c.group, requestSequence)); err != nil {
		return err
	}
	err := c.awaitReply(requestSequence)
	// Setting the buffer size has already failed if CAP_NET_ADMIN is missing.
	if errors.Is(err, unix.EPERM) {
		return errors.New("the group is in use by another process")
	}
	return err
}

// configRequest returns one message with the complete configuration, so that the
// group never delivers records with only part of it applied.
func configRequest(group uint16, sequence uint32) []byte {
	be16 := binary.BigEndian.AppendUint16
	be32 := binary.BigEndian.AppendUint32

	b := make([]byte, nlmsgHeaderLen, 128)
	b = append(b, unix.AF_UNSPEC, unix.NFNETLINK_V0)
	b = be16(b, group)
	b = appendAttr(b, cfgCmd, []byte{cmdBind})
	// struct nfulnl_msg_config_mode: range, mode, padding
	b = appendAttr(b, cfgMode, append(be32(nil, copyRange), copyPacket, 0))
	b = appendAttr(b, cfgFlags, be16(nil, flagSequence))

	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], unix.NFNL_SUBSYS_ULOG<<8|msgConfig)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(b[8:], sequence)
	return b
}

// appendAttr appends a netlink attribute, padded to a multiple of 4 bytes. The
// padding is not part of the length in its header.
func appendAttr(b []byte, kind uint16, value []byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(attrHeaderLen+len(value)))
	b = binary.NativeEndian.AppendUint16(b, kind)
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// awaitReply waits for the result of a request. During a flood, records arrive
// ahead of the reply. They are skipped here and counted as lost by the first
// call of handleMessages.
func (c *capture) awaitReply(sequence uint32) error {
	if err := c.socket.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	defer c.socket.SetReadDeadline(time.Time{})

	buf := make([]byte, readBufferSize)
	for {
		n, err := c.socket.Read(buf)
		if err != nil {
			return err
		}
		for kind, body := range messages(buf[:n]) {
			if kind != unix.NLMSG_ERROR || len(body) < 4+nlmsgHeaderLen {
				continue
			}
			// The reply quotes the header of the request after the error code.
			if binary.NativeEndian.Uint32(body[4+8:]) != sequence {
				continue
			}
			if code := int32(binary.NativeEndian.Uint32(body)); code != 0 {
				return unix.Errno(-code)
			}
			return nil
		}
	}
}

// run calls handle for every record until the context is cancelled. The record
// is reused, so handle must not keep a reference to it.
func (c *capture) run(ctx context.Context, handle func(*record)) error {
	stop := context.AfterFunc(ctx, func() { c.socket.Close() })
	defer stop()

	buf := make([]byte, readBufferSize)
	for {
		n, err := c.socket.Read(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("receive from NFLOG group %d: %w", c.group, err)
		}
		c.handleMessages(buf[:n], handle)
	}
}

// handleMessages handles one read from the socket, which can contain several
// records. A gap in the sequence numbers is the number of lost records.
func (c *capture) handleMessages(b []byte, handle func(*record)) {
	for kind, body := range messages(b) {
		if kind != unix.NFNL_SUBSYS_ULOG<<8|msgPacket || len(body) < nfgenHeaderLen {
			continue
		}
		sequence := c.decode(body[nfgenHeaderLen:])
		// The sequence number wraps around, and so does the subtraction.
		c.lost.Add(uint64(sequence - c.sequence))
		c.sequence = sequence + 1
		c.records.Add(1)
		handle(&c.record)
	}
}

// decode fills c.record and returns the sequence number.
func (c *capture) decode(b []byte) (sequence uint32) {
	sequence = c.sequence
	r := &c.record
	*r = record{}
	for kind, value := range attributes(b) {
		switch {
		case kind == attrPrefix:
			r.Reason = c.reason(value)
		case kind == attrPayload:
			r.Packet = parsePacket(value)
		case kind == attrInDev && len(value) >= 4:
			r.Interface = c.interfaceName(binary.BigEndian.Uint32(value))
		case kind == attrSequence && len(value) >= 4:
			sequence = binary.BigEndian.Uint32(value)
		case kind == attrTimestamp && len(value) >= 16:
			seconds := binary.BigEndian.Uint64(value)
			micros := binary.BigEndian.Uint64(value[8:])
			r.Time = time.Unix(int64(seconds), int64(micros)*1000)
		case kind == attrHWAddr && len(value) >= 4:
			// struct nfulnl_msg_packet_hw: length, padding, address
			if n := int(binary.BigEndian.Uint16(value)); n <= len(value)-4 {
				r.MAC = value[4 : 4+n]
			}
		}
	}
	if r.Reason == "" {
		r.Reason = "unknown"
	}
	// The kernel adds a timestamp up to and including the forward hook.
	if r.Time.IsZero() {
		r.Time = time.Now()
	}
	return sequence
}

// reason returns the prefix as a string without a new allocation for each
// record. The ruleset bounds the number of prefixes.
func (c *capture) reason(prefix []byte) string {
	if n := len(prefix); n > 0 && prefix[n-1] == 0 {
		prefix = prefix[:n-1]
	}
	reason, ok := c.reasons[string(prefix)]
	if !ok {
		reason = string(prefix)
		c.reasons[reason] = reason
	}
	return reason
}

// interfaceName returns the name that the interface had when it first occurred.
// Looking it up for each record would need a system call.
func (c *capture) interfaceName(index uint32) string {
	name, ok := c.interfaces[index]
	if !ok {
		name = "if" + strconv.FormatUint(uint64(index), 10)
		if i, err := net.InterfaceByIndex(int(index)); err == nil {
			name = i.Name
		}
		c.interfaces[index] = name
	}
	return name
}

// messages iterates over the netlink messages in b, as type and body.
func messages(b []byte) func(yield func(uint16, []byte) bool) {
	return func(yield func(uint16, []byte) bool) {
		for len(b) >= nlmsgHeaderLen {
			size := int(binary.NativeEndian.Uint32(b))
			if size < nlmsgHeaderLen || size > len(b) {
				return
			}
			if !yield(binary.NativeEndian.Uint16(b[4:]), b[nlmsgHeaderLen:size]) {
				return
			}
			b = b[min(align4(size), len(b)):]
		}
	}
}

// attributes iterates over the netlink attributes in b, as type and value.
func attributes(b []byte) func(yield func(uint16, []byte) bool) {
	return func(yield func(uint16, []byte) bool) {
		for len(b) >= attrHeaderLen {
			size := int(binary.NativeEndian.Uint16(b))
			if size < attrHeaderLen || size > len(b) {
				return
			}
			kind := binary.NativeEndian.Uint16(b[2:]) & attrTypeMask
			if !yield(kind, b[attrHeaderLen:size]) {
				return
			}
			b = b[min(align4(size), len(b)):]
		}
	}
}

// align4 rounds up to a multiple of 4, the alignment of netlink messages and
// attributes.
func align4(n int) int { return (n + 3) &^ 3 }
