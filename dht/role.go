package dht

import (
	"errors"
	"time"

	"github.com/getlantern/warren/krpc"
)

// ErrNotMember means a community node was given an ID without the
// community's tag: its peers' community tables would never admit it.
var ErrNotMember = errors.New("dht: the ID doesn't carry the community's tag")

// SetRole changes the node's ID and whether it's read-only, in place: a
// reachable node promoted to route and hold records for the overlay, or one
// demoted back (Reachability). Its routing contacts are refiled under the
// new ID, its listeners kept, re-signed and republished, as after a network
// change, and its unsolicited evidence (Reachability) starts over, a trial
// counting only what comes after. Queries in flight go on: the socket and
// address are the same, so
// their replies and tokens still hold. Demoted, it drops the records it
// held, which a read-only node doesn't; their owners republish them
// elsewhere.
//
// A node that's to answer queries needs an ID valid under BEP 42 for its
// external address (krpc.SecureID, or the community key's NewID), or its
// peers won't keep it; that's the caller's to choose.
func (n *Node) SetRole(now time.Time, id krpc.NodeID, readOnly bool) error {
	if n.cfg.Community != nil && !n.cfg.Community.IsMember(id) {
		return ErrNotMember
	}
	n.cfg.ID, n.cfg.ReadOnly = id, readOnly
	n.resetUnsolicited() // evidence for this role, from here
	n.main = refile(n.main, id)
	n.primary = n.main
	if n.comm != nil {
		n.comm = refile(n.comm, id)
		n.primary = n.comm
	}
	if readOnly {
		clear(n.items)
	}
	n.refreshListeners(now)
	n.maintain(now)
	return nil
}

// refile is t's contacts in a table built around id: their buckets follow
// from the distance to us, which changed with our ID. The live ones first,
// then the cached, each keeping its failures; up to what each bucket and
// its cache hold (k each), so under a new ID, where half of everyone falls
// in the farthest bucket, a full table keeps its nearest and freshest.
func refile(t *table, id krpc.NodeID) *table {
	nt := newTable(id, t.k, t.unrestricted, t.accept)
	add := func(e *entry) {
		nt.heard(e.id, e.addr, e.lastResp)
		if ne := nt.get(e.id); ne != nil && ne.addr == e.addr {
			ne.fails = e.fails // heard clears them: a failing contact stays failing
		}
	}
	t.each(add)
	for i := range t.buckets {
		for _, e := range t.buckets[i].cache {
			add(e)
		}
	}
	return nt
}
