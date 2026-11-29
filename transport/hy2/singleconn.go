package hy2

import (
	"encoding/binary"
	"net"
	"sync"
)

// QUIC versions whose long headers singleConn reads.
const (
	quicV1 = 0x00000001
	quicV2 = 0x6b3343cf
)

// Long-header packet kinds, which RFC 9000 and RFC 9369 number differently.
const (
	pktInitial = iota
	pkt0RTT
	pktHandshake
	pktRetry
	pktOther // a version singleConn doesn't read, or version negotiation
)

// singleConn passes quic-go only the first QUIC connection on a socket,
// by filtering client Initials, the only packets that start one:
//   - The first Initial fixes the connection. Until the handshake ends,
//     later ones pass only when they name its IDs (the client's first
//     destination ID, or a source ID the server gave in its own
//     long-header packets): retransmits, not new connections.
//   - Once a Handshake packet to one of its IDs arrives, none pass: a
//     client discards its Initial keys when it first sends a Handshake
//     packet (RFC 9001, 4.9.1), so any Initial after could only start
//     another connection. The client must send one to finish its
//     handshake, so this comes before quic-go retires the first
//     destination ID (three PTOs after the handshake), which could
//     otherwise be reused to start one.
//
// Datagrams are walked packet by packet as quic-go splits coalesced ones,
// by their Length fields, so a Handshake packet behind an Initial is seen.
// It reads plaintext QUIC, so it sits beneath any shaper and can't be used
// with Salamander, which hysteria2 applies itself above it.
type singleConn struct {
	net.PacketConn
	mu     sync.Mutex
	ids    map[string]bool // the connection's IDs
	first  bool            // a client Initial has been seen
	closed bool            // the client has sent a Handshake packet: no Initial passes
}

func newSingleConn(pc net.PacketConn) *singleConn {
	return &singleConn{PacketConn: pc, ids: map[string]bool{}}
}

func (c *singleConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil || c.allow(p[:n]) {
			return n, addr, err
		}
	}
}

func (c *singleConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	walk(p, func(_ int, _, scid []byte) { c.ids[string(scid)] = true })
	c.mu.Unlock()
	return c.PacketConn.WriteTo(p, addr)
}

// allow reports whether datagram b may reach quic-go: anything but an
// Initial naming another connection, or any Initial once the handshake
// has moved past them.
func (c *singleConn) allow(b []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	ok, handshake := true, false
	n := 0
	walk(b, func(kind int, dcid, _ []byte) {
		switch {
		case kind == pktHandshake && c.ids[string(dcid)]:
			handshake = true
		case kind != pktInitial:
		case c.closed:
			ok = false
		case !c.first:
			c.first = true
			c.ids[string(dcid)] = true
		case n == 0 && !c.ids[string(dcid)]:
			ok = false
		}
		n++
	})
	if handshake {
		c.closed = true // after this datagram, which may carry the client's last Initial
	}
	return ok
}

// walk calls f with each long-header packet in datagram b, in order: its
// kind and connection IDs. It stops at a short header, a Retry or version
// negotiation (each runs to the datagram's end), or anything malformed,
// which quic-go drops too.
func walk(b []byte, f func(kind int, dcid, scid []byte)) {
	for len(b) >= 7 && b[0]&0x80 != 0 {
		v := binary.BigEndian.Uint32(b[1:5])
		kind := pktOther
		typ := (b[0] & 0x30) >> 4
		switch v {
		case quicV1:
			kind = int(typ) // Initial 0, 0-RTT 1, Handshake 2, Retry 3
		case quicV2:
			kind = int((typ + 3) % 4) // Retry 0, Initial 1, 0-RTT 2, Handshake 3
		}
		dl := int(b[5])
		if len(b) < 7+dl {
			return
		}
		sl := int(b[6+dl])
		if len(b) < 7+dl+sl {
			return
		}
		dcid, scid := b[6:6+dl], b[7+dl:7+dl+sl]
		f(kind, dcid, scid)
		rest := b[7+dl+sl:]
		switch kind {
		case pktInitial:
			tl, n := varint(rest)
			if n == 0 || uint64(len(rest)-n) < tl {
				return
			}
			rest = rest[n+int(tl):]
		case pkt0RTT, pktHandshake:
		default:
			return
		}
		length, n := varint(rest)
		if n == 0 || uint64(len(rest)-n) < length {
			return
		}
		b = rest[n+int(length):]
	}
}

// varint decodes a QUIC variable-length integer, and how many bytes it
// took (zero if b is too short).
func varint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for _, x := range b[1:n] {
		v = v<<8 | uint64(x)
	}
	return v, n
}
