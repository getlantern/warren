package dht

import (
	"net/netip"
	"testing"
	"time"

	"github.com/getlantern/warren/krpc"
)

// pingFrom is a ping query, raw, from a peer whose ID starts with id.
func pingFrom(t *testing.T, id byte) []byte {
	t.Helper()
	var nid krpc.NodeID
	nid[0] = id
	return krpc.AppendMarshal(nil, &krpc.Msg{T: []byte{0, id}, Y: krpc.Query, Q: "ping", A: krpc.Args{ID: nid}})
}

// A query from an address we sent to isn't unsolicited; one from elsewhere
// is, read-only or not; and a new network starts the count over.
func TestReachabilityUnsolicited(t *testing.T) {
	for _, ro := range []bool{false, true} {
		n := New(Config{ID: outsiderID(rng(80)), Rand: rng(81), ReadOnly: ro})
		n.send(t0, addr(1), "ping", krpc.Args{}, &txn{kind: txPing})
		n.HandlePacket(t0, addr(1), pingFrom(t, 1))
		if got := n.Reachability().Unsolicited; got != 0 {
			t.Fatalf("ro=%v: a query from a destination counted unsolicited (%d)", ro, got)
		}
		at := t0.Add(time.Second)
		n.HandlePacket(at, addr(2), pingFrom(t, 2))
		r := n.Reachability()
		if r.Unsolicited != 1 || !r.LastUnsolicited.Equal(at) {
			t.Fatalf("ro=%v: after a query from elsewhere, %d at %v; want 1 at %v", ro, r.Unsolicited, r.LastUnsolicited, at)
		}
		n.Rebound(at)
		if got := n.Reachability().Unsolicited; got != 0 {
			t.Fatalf("ro=%v: a new network kept the old count (%d)", ro, got)
		}
	}
}

// The destinations remembered are bounded, oldest forgotten first.
func TestReachabilityContactedBounded(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(82)), Rand: rng(83)})
	for i := 0; i < maxContacted+1; i++ {
		n.noteContacted(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 1))
	}
	if len(n.contacted) != maxContacted || n.contactedOrder.Len() != maxContacted {
		t.Fatalf("%d remembered (%d in order), want %d", len(n.contacted), n.contactedOrder.Len(), maxContacted)
	}
	if n.contacted[netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 1)] != nil {
		t.Fatal("the least recently sent to wasn't forgotten")
	}
}

// One sent to again is the most recent, however long ago it was first:
// it outlives a thousand newer destinations.
func TestReachabilityContactedRecency(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(86)), Rand: rng(87)})
	keep := netip.MustParseAddrPort("192.0.2.1:1")
	n.noteContacted(keep)
	for i := 0; i < maxContacted; i++ {
		if i == maxContacted/2 {
			n.noteContacted(keep) // sent to again
		}
		n.noteContacted(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 1))
	}
	if n.contacted[keep] == nil {
		t.Fatal("a destination sent to recently was forgotten")
	}
}

// Reflections keep the newest: they follow a device that moved networks
// with nothing telling it so.
func TestReflectionsRolling(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(88)), Rand: rng(89)})
	old, cur := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.9")
	for i := 1; i <= maxReflections; i++ {
		n.reflect(addr(i), netip.AddrPortFrom(old, 4000), t0)
	}
	for i := maxReflections + 1; i <= 2*maxReflections; i++ {
		n.reflect(addr(i), netip.AddrPortFrom(cur, 4000), t0)
	}
	if got := n.Reachability().External; got != cur {
		t.Fatalf("after moving: external %v, want %v", got, cur)
	}
}

// External is the address a quorum agrees on: not with too few reflections,
// not when they split, and the majority's when one dissents.
func TestReachabilityExternal(t *testing.T) {
	ext := netip.MustParseAddr("203.0.113.7")
	other := netip.MustParseAddr("198.51.100.9")
	reflect := func(n *Node, from int, a netip.Addr) {
		n.reflect(addr(from), netip.AddrPortFrom(a, 4000), t0)
	}
	n := New(Config{ID: outsiderID(rng(84)), Rand: rng(85)})
	reflect(n, 1, ext)
	reflect(n, 2, ext)
	if got := n.Reachability().External; got.IsValid() {
		t.Fatalf("two votes made %v external; want no quorum", got)
	}
	reflect(n, 3, ext)
	if r := n.Reachability(); r.External != ext || r.Votes != 3 || r.Reflections != 3 {
		t.Fatalf("three agreeing: %v (%d of %d); want %v (3 of 3)", r.External, r.Votes, r.Reflections, ext)
	}
	reflect(n, 4, other)
	if got := n.Reachability().External; got != ext {
		t.Fatalf("3 of 4 agreeing: %v, want %v", got, ext)
	}
	reflect(n, 5, other)
	reflect(n, 6, other)
	if got := n.Reachability().External; got.IsValid() {
		t.Fatalf("a 3-3 split made %v external; want none", got)
	}
}
