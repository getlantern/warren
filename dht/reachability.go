package dht

import (
	"container/list"
	"net/netip"
	"time"
)

// Reachability is what a node can tell of whether others can reach it
// unasked: the address peers see it at, and whether anyone it never
// contacted has queried it. A node that's reachable (no NAT filtering
// unsolicited traffic, a stable address) can route and hold records for the
// overlay rather than only use it, as HyperDHT promotes its persistent
// nodes; this is the evidence such a decision rests on.
type Reachability struct {
	// External is the address a quorum of distinct peers saw us at (BEP 42
	// reflections): at least minExternalVotes of them, and two thirds of
	// all reflections, so a lone liar or a dual-homed host's mix doesn't
	// decide it. Invalid without a quorum.
	External netip.Addr
	// Votes is how many reflections named External; Reflections how many
	// there are in all.
	Votes, Reflections int
	// Unsolicited counts queries from addresses we never sent to, and
	// LastUnsolicited is when the last arrived: an inbound path through any
	// NAT. A read-only node, never referred, gets none; a node trying out
	// routing that gets some is reachable.
	Unsolicited     int
	LastUnsolicited time.Time
}

const (
	minExternalVotes = 3
	maxContacted     = 1024 // destinations remembered, to tell a query unsolicited
)

// Reachability reports the node's reachability evidence (Reachability).
func (n *Node) Reachability() Reachability {
	r := Reachability{Reflections: len(n.reflections), Unsolicited: n.unsolicited, LastUnsolicited: n.lastUnsolicited}
	votes := map[netip.Addr]int{}
	for _, ref := range n.reflections {
		votes[ref.Mapped.Addr().Unmap()]++
	}
	for a, v := range votes {
		if v >= minExternalVotes && 3*v >= 2*len(n.reflections) && v > r.Votes {
			r.External, r.Votes = a, v
		}
	}
	return r
}

// noteContacted remembers a destination, the maxContacted most recently
// sent to: a peer contacted often stays, however long ago it was first, so
// its queries (through a pinhole our sends keep open) aren't unsolicited.
func (n *Node) noteContacted(to netip.AddrPort) {
	if n.contacted == nil {
		n.contacted = map[netip.AddrPort]*list.Element{}
		n.contactedOrder = list.New()
	}
	if e := n.contacted[to]; e != nil {
		n.contactedOrder.MoveToBack(e)
		return
	}
	if n.contactedOrder.Len() >= maxContacted {
		oldest := n.contactedOrder.Front()
		delete(n.contacted, oldest.Value.(netip.AddrPort))
		n.contactedOrder.Remove(oldest)
	}
	n.contacted[to] = n.contactedOrder.PushBack(to)
}

// noteQuery counts a query from an address we never sent to.
func (n *Node) noteQuery(now time.Time, from netip.AddrPort) {
	if n.contacted[netip.AddrPortFrom(from.Addr().Unmap(), from.Port())] == nil {
		n.unsolicited++
		n.lastUnsolicited = now
	}
}
