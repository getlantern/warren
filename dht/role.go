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
// change. Queries in flight are abandoned: a reply would be to who it was.
// Demoted, it drops the records it held, which a read-only node doesn't;
// their owners republish them elsewhere.
//
// A node that's to answer queries needs an ID valid under BEP 42 for its
// external address (krpc.SecureID, or the community key's NewID), or its
// peers won't keep it; that's the caller's to choose.
func (n *Node) SetRole(now time.Time, id krpc.NodeID, readOnly bool) error {
	if n.cfg.Community != nil && !n.cfg.Community.IsMember(id) {
		return ErrNotMember
	}
	n.abandonInflight(now)
	n.cfg.ID, n.cfg.ReadOnly = id, readOnly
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
// then the cached; a bucket that overflows now caches the rest, as any
// would (only k fit), so none is forgotten for the move.
func refile(t *table, id krpc.NodeID) *table {
	nt := newTable(id, t.k, t.unrestricted, t.accept)
	t.each(func(e *entry) { nt.heard(e.id, e.addr, e.lastResp) })
	for i := range t.buckets {
		for _, e := range t.buckets[i].cache {
			nt.heard(e.id, e.addr, e.lastResp)
		}
	}
	return nt
}
