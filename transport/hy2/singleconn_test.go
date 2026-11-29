package hy2

import (
	"context"
	"net"
	"testing"
	"time"
)

// longHeader is a QUIC long-header packet of version v and type typ.
func longHeader(v uint32, typ byte, dcid, scid string) []byte {
	b := []byte{0xc0 | typ<<4, byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v), byte(len(dcid))}
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	return append(b, make([]byte, 20)...)
}

// TestSingleConnFilter: the first client Initial fixes the connection;
// later Initials pass only with its IDs (its first destination ID, or an ID
// the server sent), and none once the server has sent 1-RTT. Nothing else
// is filtered.
func TestSingleConnFilter(t *testing.T) {
	c := newSingleConn(discard{})
	if !c.allow(longHeader(quicV1, 0, "first", "client")) {
		t.Fatal("the first Initial was dropped")
	}
	if !c.allow(longHeader(quicV1, 0, "first", "client")) {
		t.Fatal("a retransmitted first Initial was dropped")
	}
	if c.allow(longHeader(quicV1, 0, "second", "other")) {
		t.Fatal("another connection's Initial passed")
	}
	if c.allow(longHeader(quicV2, 1, "second", "other")) {
		t.Fatal("another connection's v2 Initial passed")
	}
	// The server's Initial gives the ID the client then addresses.
	_, _ = c.WriteTo(longHeader(quicV1, 0, "client", "server"), nil)
	if !c.allow(longHeader(quicV1, 0, "server", "client")) {
		t.Fatal("an Initial to the server's ID was dropped")
	}
	if !c.allow(longHeader(quicV1, 2, "anything", "x")) {
		t.Fatal("a Handshake packet was dropped")
	}
	if !c.allow([]byte{0x40, 1, 2, 3, 4, 5, 6}) {
		t.Fatal("a short-header packet was dropped")
	}
	if !c.allow(longHeader(0, 0, "vn", "x")) {
		t.Fatal("a version negotiation packet was dropped")
	}
	// The server's first 1-RTT packet: its handshake is done, and the
	// client has no use for Initials. Even the first connection's original
	// ID (which quic-go retires, and could be reused) no longer passes.
	_, _ = c.WriteTo([]byte{0x40, 's', 'e', 'r', 'v', 'e', 'r', 1, 2, 3}, nil)
	if c.allow(longHeader(quicV1, 0, "first", "fresh")) {
		t.Fatal("an Initial reusing the first connection's ID passed after the handshake")
	}
	if c.allow(longHeader(quicV1, 0, "server", "client")) {
		t.Fatal("an Initial passed after the handshake")
	}
	if !c.allow([]byte{0x40, 1, 2, 3, 4, 5, 6}) || !c.allow(longHeader(quicV1, 2, "server", "client")) {
		t.Fatal("other packets were dropped after the handshake")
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
