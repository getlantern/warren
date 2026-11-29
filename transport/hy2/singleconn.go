package hy2

import (
	"encoding/binary"
	"net"
	"sync"
)

// QUIC versions whose Initial packets singleConn recognizes.
const (
	quicV1 = 0x00000001
	quicV2 = 0x6b3343cf
)

// singleConn passes quic-go only the first QUIC connection on a socket,
// by filtering client Initials, the only packets that start one:
//   - Before the server's handshake completes, the first Initial fixes the
//     connection, and later ones pass only when they name its IDs (the
//     client's first destination ID, or a source ID the server gave in its
//     own long-header packets): retransmits, not new connections.
//   - From the server's first short-header (1-RTT) packet on, its handshake
//     is complete, so the client has sent its Handshake Finished and
//     discarded its Initial keys (RFC 9001, 4.9.1): any Initial then could
//     only start another connection, and none pass. This keys off what the
//     server sends, which a client can't steer, and comes before quic-go
//     retires the client's first destination ID (three PTOs after the
//     handshake), which could otherwise be reused to start one.
//
// It reads plaintext QUIC, so it sits beneath any shaper and can't be used
// with Salamander, which hysteria2 applies itself above it.
type singleConn struct {
	net.PacketConn
	mu     sync.Mutex
	ids    map[string]bool // the connection's IDs
	first  bool            // a client Initial has been seen
	closed bool            // the server has sent 1-RTT: no Initial passes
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
	if len(p) > 0 {
		c.mu.Lock()
		if p[0]&0x80 == 0 { // a short header: the server's handshake is done
			c.closed = true
		} else if _, scid, ok := longHeaderIDs(p); ok {
			c.ids[string(scid)] = true
		}
		c.mu.Unlock()
	}
	return c.PacketConn.WriteTo(p, addr)
}

// allow reports whether datagram b may reach quic-go: anything but an
// Initial naming another connection.
func (c *singleConn) allow(b []byte) bool {
	dcid, ok := initialDCID(b)
	if !ok {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	if !c.first {
		c.first = true
		c.ids[string(dcid)] = true
		return true
	}
	return c.ids[string(dcid)]
}

// initialDCID is the destination connection ID of b's first packet, if it's
// an Initial of a version singleConn knows.
func initialDCID(b []byte) ([]byte, bool) {
	if len(b) < 5 || b[0]&0x80 == 0 {
		return nil, false
	}
	typ := (b[0] & 0x30) >> 4
	switch binary.BigEndian.Uint32(b[1:5]) {
	case quicV1:
		if typ != 0 {
			return nil, false
		}
	case quicV2:
		if typ != 1 {
			return nil, false
		}
	default: // version negotiation or unknown: no connection comes of it
		return nil, false
	}
	dcid, _, ok := longHeaderIDs(b)
	return dcid, ok
}

// longHeaderIDs is the destination and source connection IDs of b's first
// packet, if it has a long header of a version singleConn knows.
func longHeaderIDs(b []byte) (dcid, scid []byte, ok bool) {
	if len(b) < 6 || b[0]&0x80 == 0 {
		return nil, nil, false
	}
	if v := binary.BigEndian.Uint32(b[1:5]); v != quicV1 && v != quicV2 {
		return nil, nil, false
	}
	dl := int(b[5])
	if len(b) < 7+dl {
		return nil, nil, false
	}
	sl := int(b[6+dl])
	if len(b) < 7+dl+sl {
		return nil, nil, false
	}
	return b[6 : 6+dl], b[7+dl : 7+dl+sl], true
}
