package hy2

import (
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
	if !c.allow(packet(quicV1, v1Initial, "first", "")) {
		t.Fatal("the first Initial was dropped")
	}
	if !c.allow(packet(quicV1, v1Initial, "first", "")) {
		t.Fatal("a retransmitted first Initial was dropped")
	}
	if c.allow(packet(quicV1, v1Initial, "second", "")) {
		t.Fatal("another connection's Initial passed")
	}
	if c.allow(packet(quicV2, 1, "second", "")) {
		t.Fatal("another connection's v2 Initial passed")
	}
	// The server's Initial gives the ID the client then addresses.
	_, _ = c.WriteTo(packet(quicV1, v1Initial, "", "server"), nil)
	if !c.allow(packet(quicV1, v1Initial, "server", "")) {
		t.Fatal("an Initial to the server's ID was dropped")
	}
	if !c.allow([]byte{0x40, 1, 2, 3, 4, 5, 6}) || !c.allow(packet(0, 0, "vn", "x")) {
		t.Fatal("a short-header or version negotiation packet was dropped")
	}
	// A Handshake packet to an ID the server didn't give (a stranger's, or
	// the client's own first destination ID) closes nothing.
	if !c.allow(packet(quicV1, v1Handshake, "stranger", "")) || !c.allow(packet(quicV1, v1Handshake, "first", "")) ||
		!c.allow(packet(quicV1, v1Initial, "first", "")) {
		t.Fatal("a stray Handshake packet cut the connection's Initials off")
	}
	// A Version Negotiation reply echoes the sender's ID as its source: it
	// neither admits Initials to it nor lets a Handshake to it close.
	_, _ = c.WriteTo(packet(0, 0, "", "seeded"), nil)
	if c.allow(packet(quicV1, v1Initial, "seeded", "")) {
		t.Fatal("an Initial to an ID echoed by Version Negotiation passed")
	}
	if !c.allow(packet(quicV1, v1Handshake, "seeded", "")) || !c.allow(packet(quicV1, v1Initial, "first", "")) {
		t.Fatal("a Handshake to an echoed ID cut the connection's Initials off")
	}
	// The client's last flight: an Initial with its Handshake packet behind
	// it. It passes; from then on, no Initial does, not even one reusing the
	// first connection's ID (which quic-go retires, and could be reused).
	last := append(packet(quicV1, v1Initial, "server", ""), packet(quicV1, v1Handshake, "server", "")...)
	if !c.allow(last) {
		t.Fatal("the client's last handshake flight was dropped")
	}
	if c.allow(packet(quicV1, v1Initial, "first", "fresh")) {
		t.Fatal("an Initial reusing the first connection's ID passed after the handshake")
	}
	if c.allow(packet(quicV1, v1Initial, "server", "")) {
		t.Fatal("an Initial passed after the handshake")
	}
	if !c.allow([]byte{0x40, 1, 2, 3, 4, 5, 6}) || !c.allow(packet(quicV1, v1Handshake, "server", "")) {
		t.Fatal("other packets were dropped after the handshake")
	}
}

// TestSingleConnV2Kinds: version 2's packet types are read as RFC 9369
// numbers them.
func TestSingleConnV2Kinds(t *testing.T) {
	for typ, want := range map[byte]int{0: pktRetry, 1: pktInitial, 2: pkt0RTT, 3: pktHandshake} {
		got := -1
		walk(packet(quicV2, typ, "d", "s"), func(kind int, _, _ []byte) {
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

func TestSingleConnRefusesSalamander(t *testing.T) {
	if err := (&Options{Obfs: ObfsSalamander, SingleConn: true}).validate(); err == nil {
		t.Fatal("SingleConn with Salamander was accepted")
	}
}

// discard is a PacketConn that drops what's written.
type discard struct{ net.PacketConn }

func (discard) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
