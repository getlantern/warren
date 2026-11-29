package hy2

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

// packet is a QUIC long-header packet of version v and wire type typ, with
// a payload of 20 bytes and the Length (and, for an Initial, token) fields
// a coalesced datagram needs.
func packet(v uint32, typ byte, dcid, scid string) []byte {
	b := []byte{0xc0 | typ<<4, byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v), byte(len(dcid))}
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	if (v == quicV1 && typ == 0) || (v == quicV2 && typ == 1) {
		b = append(b, 0) // no token
	}
	b = append(b, 0x40, 20) // Length, as a 2-byte varint
	return append(b, make([]byte, 20)...)
}

// allows reports whether c passes datagram b whole.
func allows(c *singleConn, b []byte) bool {
	b = append([]byte(nil), b...)
	return c.filter(b) == len(b)
}

// Wire types of version 1 packets.
const (
	v1Initial   = 0
	v1Handshake = 2
)

// TestSingleConnFilter: the first client Initial fixes the connection;
// later Initials pass only with its IDs (its first destination ID, or an ID
// the server sent), and none once the client has sent a Handshake packet,
// even behind an Initial in the same datagram. Nothing else is filtered.
func TestSingleConnFilter(t *testing.T) {
	c := newSingleConn(discard{})
	if !allows(c, packet(quicV1, v1Initial, "first", "")) {
		t.Fatal("the first Initial was dropped")
	}
	if !allows(c, packet(quicV1, v1Initial, "first", "")) {
		t.Fatal("a retransmitted first Initial was dropped")
	}
	if allows(c, packet(quicV1, v1Initial, "second", "")) {
		t.Fatal("another connection's Initial passed")
	}
	if allows(c, packet(quicV2, 1, "second", "")) {
		t.Fatal("another connection's v2 Initial passed")
	}
	// The server's Initial gives the ID the client then addresses.
	_, _ = c.WriteTo(packet(quicV1, v1Initial, "", "server"), nil)
	if !allows(c, packet(quicV1, v1Initial, "server", "")) {
		t.Fatal("an Initial to the server's ID was dropped")
	}
	if !allows(c, []byte{0x40, 1, 2, 3, 4, 5, 6}) || !allows(c, packet(0, 0, "vn", "x")) {
		t.Fatal("a short-header or version negotiation packet was dropped")
	}
	// A Handshake packet to an ID the server didn't give (a stranger's, or
	// the client's own first destination ID) closes nothing.
	if !allows(c, packet(quicV1, v1Handshake, "stranger", "")) || !allows(c, packet(quicV1, v1Handshake, "first", "")) ||
		!allows(c, packet(quicV1, v1Initial, "first", "")) {
		t.Fatal("a stray Handshake packet cut the connection's Initials off")
	}
	// A Version Negotiation reply echoes the sender's ID as its source: it
	// neither admits Initials to it nor lets a Handshake to it close.
	_, _ = c.WriteTo(packet(0, 0, "", "seeded"), nil)
	if allows(c, packet(quicV1, v1Initial, "seeded", "")) {
		t.Fatal("an Initial to an ID echoed by Version Negotiation passed")
	}
	if !allows(c, packet(quicV1, v1Handshake, "seeded", "")) || !allows(c, packet(quicV1, v1Initial, "first", "")) {
		t.Fatal("a Handshake to an echoed ID cut the connection's Initials off")
	}
	// The client's last flight: an Initial with its Handshake packet behind
	// it. It passes; from then on, no Initial does, not even one reusing the
	// first connection's ID (which quic-go retires, and could be reused).
	last := append(packet(quicV1, v1Initial, "server", ""), packet(quicV1, v1Handshake, "server", "")...)
	if !allows(c, last) {
		t.Fatal("the client's last handshake flight was dropped")
	}
	if allows(c, packet(quicV1, v1Initial, "first", "fresh")) {
		t.Fatal("an Initial reusing the first connection's ID passed after the handshake")
	}
	if allows(c, packet(quicV1, v1Initial, "server", "")) {
		t.Fatal("an Initial passed after the handshake")
	}
	if !allows(c, []byte{0x40, 1, 2, 3, 4, 5, 6}) || !allows(c, packet(quicV1, v1Handshake, "server", "")) {
		t.Fatal("other packets were dropped after the handshake")
	}
	// The client's last flight, reordered after the cut-off: its Initial is
	// cut, and the Handshake data behind it still arrives.
	hs := packet(quicV1, v1Handshake, "server", "")
	late := append(packet(quicV1, v1Initial, "server", ""), hs...)
	if n := c.filter(late); n != len(hs) || !bytes.Equal(late[:n], hs) {
		t.Fatalf("a late Initial with Handshake data behind it passed %d bytes, want the Handshake packet's %d", n, len(hs))
	}
}

// TestSingleConnV2Kinds: version 2's packet types are read as RFC 9369
// numbers them.
func TestSingleConnV2Kinds(t *testing.T) {
	for typ, want := range map[byte]int{0: pktRetry, 1: pktInitial, 2: pkt0RTT, 3: pktHandshake} {
		got := -1
		walk(packet(quicV2, typ, "d", "s"), func(kind int, _, _ []byte, _ int) {
			if got < 0 {
				got = kind
			}
		})
		if got != want {
			t.Fatalf("v2 type %d read as kind %d, want %d", typ, got, want)
		}
	}
}

// TestSingleConnServer: a SingleConn server serves its first client and
// takes no second connection on its socket.
func TestSingleConnServer(t *testing.T) {
	for _, m := range []struct {
		name string
		obfs Obfs
	}{{"none", ObfsNone}, {"utp", ObfsUTP}} {
		t.Run(m.name, func(t *testing.T) {
			sc := udp(t)
			opts := Options{Obfs: m.obfs, ObfsKey: []byte("shared obfs"), Password: "pw", SingleConn: true}
			srv, err := Serve(context.Background(), sc, key("server"), opts, echoOrCount)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			dial := func() (*Client, error) {
				return Dial(context.Background(), udp(t), sc.LocalAddr().(*net.UDPAddr).AddrPort(), serverKey(), opts)
			}
			echo := func(cl *Client, wait time.Duration) error {
				ctx, cancel := context.WithTimeout(context.Background(), wait)
				defer cancel()
				conn, err := cl.DialConn(ctx, "echo:1")
				if err != nil {
					return err
				}
				defer conn.Close()
				if _, err := conn.Write([]byte("hi")); err != nil {
					return err
				}
				_ = conn.SetReadDeadline(time.Now().Add(wait))
				_, err = conn.Read(make([]byte, 2))
				return err
			}
			// A short-header datagram before any client (quic-go answers it
			// with a stateless reset) doesn't shut the first connection out.
			junk := udp(t)
			if _, err := junk.WriteTo(append([]byte{0x40}, make([]byte, 42)...), sc.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			first, err := dial()
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			if err := echo(first, 10*time.Second); err != nil {
				t.Fatalf("the first client: %v", err)
			}
			second, err := dial()
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			if err := echo(second, 3*time.Second); err == nil {
				t.Fatal("a second connection was served")
			}
			if err := echo(first, 10*time.Second); err != nil {
				t.Fatalf("the first client, after the second tried: %v", err)
			}
		})
	}
}

// TestSingleConnRefusesSalamander: a SingleConn server refuses Salamander,
// whose packets it can't read; a client, which SingleConn doesn't concern,
// isn't refused.
func TestSingleConnRefusesSalamander(t *testing.T) {
	opts := Options{Obfs: ObfsSalamander, ObfsKey: []byte("k"), Password: "pw", SingleConn: true}
	if srv, err := Serve(context.Background(), udp(t), key("server"), opts, echoOrCount); err == nil {
		srv.Close()
		t.Fatal("a SingleConn server with Salamander was started")
	}
	cl, err := Dial(context.Background(), udp(t), udp(t).LocalAddr().(*net.UDPAddr).AddrPort(), serverKey(), opts)
	if err != nil {
		t.Fatalf("a client with SingleConn set: %v", err)
	}
	cl.Close()
}

// discard is a PacketConn that drops what's written.
type discard struct{ net.PacketConn }

func (discard) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
