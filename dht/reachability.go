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
	// Votes is how many reflectors (by IP, or address when Unrestricted)
	// named External; Reflections how many reflectors there are in all.
	Votes, Reflections int
	// Unsolicited counts queries from IPs we haven't sent to recently, and
	// UnsolicitedSources the distinct IPs they came from (to maxContacted),
	// LastUnsolicited when the last arrived: an inbound path. By IP, not
	// address: after a send to A:6881 an address-dependent filter admits
	// A:7000 too, which proves nothing about strangers. A read-only node,
	// never referred, gets none; a node trying out routing that gets them
	// from several sources is reachable (one source, any sender's choice,
	// isn't enough to say so).
	Unsolicited, UnsolicitedSources int
	LastUnsolicited                 time.Time
}

const (
	minExternalVotes = 3
	maxContacted     = 1024 // destinations remembered, to tell a query unsolicited
)

// Reachability reports the node's reachability evidence (Reachability).
func (n *Node) Reachability() Reachability {
	r := Reachability{Unsolicited: n.unsolicited, UnsolicitedSources: len(n.unsolicitedFrom), LastUnsolicited: n.lastUnsolicited}
	// One vote per reflector (its newest word): one host answering on many
	// ports mustn't make a quorum alone.
	word := map[netip.AddrPort]netip.Addr{}
	for _, ref := range n.reflections {
		word[n.peerKey(ref.From)] = ref.Mapped.Addr().Unmap()
	}
	r.Reflections = len(word)
	votes := map[netip.Addr]int{}
	for _, a := range word {
		votes[a]++
	}
	for a, v := range votes {
		if v >= minExternalVotes && 3*v >= 2*r.Reflections && v > r.Votes {
			r.External, r.Votes = a, v
		}
	}
	return r
}

// noteContacted remembers a destination's IP, the maxContacted most
// recently sent to: a peer contacted often stays, however long ago it was
// first, so its queries (through a pinhole our sends keep open, on any of
// its ports under address-dependent filtering) aren't unsolicited.
func (n *Node) noteContacted(dest netip.AddrPort) {
	to := n.peerKey(dest)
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

// noteQuery counts a query from an IP we haven't sent to recently, and
// its source among the distinct ones (to maxContacted).
func (n *Node) noteQuery(now time.Time, from netip.AddrPort) {
	ip := n.peerKey(from)
	if n.contacted[ip] != nil {
		return
	}
	n.unsolicited++
	n.lastUnsolicited = now
	if n.unsolicitedFrom == nil {
		n.unsolicitedFrom = map[netip.AddrPort]bool{}
	}
	if len(n.unsolicitedFrom) < maxContacted {
		n.unsolicitedFrom[ip] = true
	}
}

// peerKey is how a peer is told apart for reachability: by IP, or by full
// address when Unrestricted (many nodes on one loopback IP, as the routing
// table counts them then).
func (n *Node) peerKey(a netip.AddrPort) netip.AddrPort {
	ip := a.Addr().Unmap()
	if n.cfg.Unrestricted {
		return netip.AddrPortFrom(ip, a.Port())
	}
	return netip.AddrPortFrom(ip, 0)
}

// resetUnsolicited starts the unsolicited evidence over: a role change asks
// whether strangers reach the node now.
func (n *Node) resetUnsolicited() {
	n.unsolicited, n.unsolicitedFrom, n.lastUnsolicited = 0, nil, time.Time{}
}
