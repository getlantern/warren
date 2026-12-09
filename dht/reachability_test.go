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
	if n.contacted[n.peerKey(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 1))] != nil {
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
	if n.contacted[n.peerKey(keep)] == nil {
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

// By IP, not address: after a send to A:6881, an address-dependent filter
// admits A on any port, which says nothing of strangers. Distinct sources
// are counted.
func TestReachabilityByIP(t *testing.T) {
	// Read-only: a router would ping a new querier back to verify it, and
	// then it's contacted.
	n := New(Config{ID: outsiderID(rng(76)), Rand: rng(77), ReadOnly: true})
	a := netip.MustParseAddrPort("192.0.2.1:6881")
	n.send(t0, a, "ping", krpc.Args{}, &txn{kind: txPing})
	n.HandlePacket(t0, netip.AddrPortFrom(a.Addr(), 7000), pingFrom(t, 1))
	if got := n.Reachability().Unsolicited; got != 0 {
		t.Fatalf("a contacted IP on another port counted unsolicited (%d)", got)
	}
	n.HandlePacket(t0, netip.MustParseAddrPort("198.51.100.1:1"), pingFrom(t, 2))
	n.HandlePacket(t0, netip.MustParseAddrPort("198.51.100.1:2"), pingFrom(t, 3))
	n.HandlePacket(t0, netip.MustParseAddrPort("198.51.100.2:1"), pingFrom(t, 4))
	if r := n.Reachability(); r.Unsolicited != 3 || r.UnsolicitedSources != 2 {
		t.Fatalf("%d unsolicited from %d sources, want 3 from 2", r.Unsolicited, r.UnsolicitedSources)
	}
}

// A peer that sees us elsewhere now replaces its old word: a device that
// moves under the same routers follows them.
func TestReflectionsRefreshed(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(78)), Rand: rng(79)})
	old, cur := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.9")
	for i := 1; i <= 4; i++ {
		n.reflect(addr(i), netip.AddrPortFrom(old, 4000), t0)
	}
	for i := 1; i <= 4; i++ {
		n.reflect(addr(i), netip.AddrPortFrom(cur, 4000), t0)
	}
	if r := n.Reachability(); r.External != cur || r.Reflections != 4 {
		t.Fatalf("the same peers seeing us moved: external %v of %d reflections; want %v of 4", r.External, r.Reflections, cur)
	}
	for _, ref := range n.Reflections() {
		if ref.Order != -1 {
			t.Fatalf("a refreshed reflection kept order %d, want -1 (not a new allocation)", ref.Order)
		}
	}
}

// One host answering on three ports is one vote: it can't make a quorum
// alone.
func TestReachabilityOneVotePerHost(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(70)), Rand: rng(71)})
	liar := netip.MustParseAddr("192.0.2.66")
	for port := uint16(1); port <= 3; port++ {
		n.reflect(netip.AddrPortFrom(liar, port), netip.MustParseAddrPort("203.0.113.7:4000"), t0)
	}
	if r := n.Reachability(); r.External.IsValid() || r.Reflections != 1 {
		t.Fatalf("one host on three ports: external %v of %d reflectors; want none of 1", r.External, r.Reflections)
	}
}

// Destinations are numbered on past the bound, so reflections keep their
// allocation order as they roll.
func TestDestinationOrderRolls(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(72)), Rand: rng(73)})
	last := netip.AddrPort{}
	for i := 0; i < 5*maxReflections; i++ {
		last = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 1)
		n.noteDestination(last)
	}
	if got := n.destOrder[last]; got != 5*maxReflections-1 {
		t.Fatalf("the newest destination is number %d, want %d", got, 5*maxReflections-1)
	}
	if len(n.destOrder) > 4*maxReflections {
		t.Fatalf("%d destinations numbered, want at most %d", len(n.destOrder), 4*maxReflections)
	}
}
