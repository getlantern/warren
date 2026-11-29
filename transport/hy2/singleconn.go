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
//     destination ID, or a source ID the server gave in its own Initial,
//     Handshake or Retry packets, which it sends only in answer to
//     Initials that passed): retransmits, not new connections. A Version
//     Negotiation reply echoes the sender's ID, so it teaches nothing.
//   - Once a Handshake packet to a server-given ID arrives, none pass: a
//     client discards its Initial keys when it first sends a Handshake
//     packet (RFC 9001, 4.9.1), so any Initial after could only start
//     another connection. The client must send one to finish its
//     handshake, so this comes before quic-go retires the first
//     destination ID (three PTOs after the handshake), which could
//     otherwise be reused to start one.
//
// Datagrams are walked packet by packet as quic-go splits coalesced ones,
// by their Length fields, so a Handshake packet behind an Initial is seen.
// It reads plaintext QUIC, so it sits between any shaper and quic-go (over
// the socket the shaper unwraps), and can't be used with Salamander, which
// hysteria2 applies itself, above it.
type singleConn struct {
	net.PacketConn
	mu     sync.Mutex
	ids    map[string]bool // the connection's IDs: the first Initial's, and the server's
	server map[string]bool // the IDs the server gave
	first  bool            // a client Initial has been seen
	closed bool            // the client has sent a Handshake packet: no Initial passes
}

func newSingleConn(pc net.PacketConn) *singleConn {
	return &singleConn{PacketConn: pc, ids: map[string]bool{}, server: map[string]bool{}}
}

func (c *singleConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if n = c.filter(p[:n]); n > 0 {
			return n, addr, nil
		}
	}
}

func (c *singleConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	walk(p, func(kind int, _, scid []byte, _ int) {
		if kind == pktInitial || kind == pktHandshake || kind == pktRetry {
			c.ids[string(scid)] = true
			c.server[string(scid)] = true
		}
	})
	c.mu.Unlock()
	return c.PacketConn.WriteTo(p, addr)
}

// filter is how much of datagram b, moved to its front, may reach quic-go
// (zero for none): all of it but an Initial naming another connection, and
// once the handshake has moved past Initials, all but the Initials it
// leads with. Those are cut rather than the datagram dropped: a client's
// last Initial can carry Handshake data behind it, and reordering can
// bring it after the cut-off.
func (c *singleConn) filter(b []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	ok, handshake, leading := true, false, true
	skip, i := 0, 0
	walk(b, func(kind int, dcid, _ []byte, end int) {
		initial := kind == pktInitial
		switch {
		case kind == pktHandshake && c.server[string(dcid)]:
			handshake = true
		case !initial:
		case c.closed && leading:
			skip = end
		case c.closed:
			ok = false // an Initial behind other packets: quic-go routes by the first anyway
		case !c.first:
			c.first = true
			c.ids[string(dcid)] = true
		case i == 0 && !c.ids[string(dcid)]:
			ok = false
		}
		leading = leading && initial && c.closed
		i++
	})
	if handshake {
		c.closed = true // after this datagram, which may carry the client's last Initial
	}
	if !ok {
		return 0
	}
	return copy(b, b[skip:])
}

// walk calls f with each long-header packet in datagram b, in order: its
// kind, connection IDs, and where in b it ends. It stops at a short header,
// a Retry or version negotiation (each runs to the datagram's end), or
// anything malformed, which quic-go drops too.
func walk(b []byte, f func(kind int, dcid, scid []byte, end int)) {
	total := len(b)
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
		rest := b[7+dl+sl:]
		switch kind {
		case pktInitial:
			tl, n := varint(rest)
			if n == 0 || uint64(len(rest)-n) < tl {
				f(kind, dcid, scid, total)
				return
			}
			rest = rest[n+int(tl):]
		case pkt0RTT, pktHandshake:
		default:
			f(kind, dcid, scid, total)
			return
		}
		length, n := varint(rest)
		if n == 0 || uint64(len(rest)-n) < length {
			f(kind, dcid, scid, total)
			return
		}
		b = rest[n+int(length):]
		f(kind, dcid, scid, total-len(b))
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
