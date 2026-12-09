package dht

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/getlantern/warren/krpc"
)

// A read-only node promoted answers queries under its new ID, its routing
// contacts kept; demoted, it stops answering and lets go of what it held.
func TestSetRolePromoteDemote(t *testing.T) {
	r := rng(90)
	n := New(Config{ID: outsiderID(r), Rand: rng(91), ReadOnly: true, Unrestricted: true})
	for i := 1; i <= 20; i++ {
		n.main.heard(outsiderID(r), addr(i), t0)
	}
	before := known(n.main)
	ping := krpc.Msg{Q: "ping", A: krpc.Args{ID: outsiderID(r)}}
	if query(t, n, addr(100), ping) != nil {
		t.Fatal("a read-only node answered")
	}

	id := outsiderID(r)
	if err := n.SetRole(t0, id, false); err != nil {
		t.Fatal(err)
	}
	// Its buckets follow from the new ID, so some overflow into their
	// caches; with this few, none is dropped.
	if after := known(n.main); after != before {
		t.Fatalf("%d contacts known after promotion, %d before", after, before)
	}
	resp := query(t, n, addr(101), ping)
	if resp == nil || resp.R.ID != id {
		t.Fatalf("promoted: answered %v; want an answer from %x", resp, id[:4])
	}

	n.items[krpc.NodeID{1}] = &item{expires: t0.Add(time.Hour)}
	if err := n.SetRole(t0, outsiderID(r), true); err != nil {
		t.Fatal(err)
	}
	if query(t, n, addr(102), ping) != nil {
		t.Fatal("a demoted node still answers")
	}
	if len(n.items) != 0 {
		t.Fatalf("a demoted node holds %d records", len(n.items))
	}
}

// Queries in flight go on: the socket and address are the same.
func TestSetRoleKeepsInflight(t *testing.T) {
	r := rng(92)
	n := New(Config{ID: outsiderID(r), Rand: rng(93)})
	for i := 1; i <= 3; i++ {
		n.send(t0, addr(i), "ping", krpc.Args{}, &txn{kind: txPing})
	}
	if err := n.SetRole(t0, outsiderID(r), false); err != nil {
		t.Fatal(err)
	}
	if len(n.txns) != 3 {
		t.Fatalf("%d queries in flight after a role change, want 3", len(n.txns))
	}
}

// A failing contact stays failing when refiled.
func TestSetRoleKeepsFailures(t *testing.T) {
	r := rng(98)
	n := New(Config{ID: outsiderID(r), Rand: rng(99), Unrestricted: true})
	id := outsiderID(r)
	n.main.heard(id, addr(1), t0)
	n.main.get(id).fails = 2
	if err := n.SetRole(t0, outsiderID(r), false); err != nil {
		t.Fatal(err)
	}
	if e := n.main.get(id); e == nil || e.fails != 2 {
		t.Fatalf("refiled contact: %+v, want 2 failures", e)
	}
}

// A community node takes only an ID carrying the community's tag.
func TestSetRoleCommunityTag(t *testing.T) {
	r := rng(94)
	n := New(Config{ID: memberID(r, addr(0).Addr()), Community: &key, Rand: rng(95), ReadOnly: true})
	if err := n.SetRole(t0, outsiderID(r), false); !errors.Is(err, ErrNotMember) {
		t.Fatalf("an untagged ID: %v, want ErrNotMember", err)
	}
	if err := n.SetRole(t0, memberID(r, addr(0).Addr()), false); err != nil {
		t.Fatalf("a tagged ID: %v", err)
	}
}

// known counts a table's contacts, live and cached.
func known(t *table) int {
	c := 0
	for i := range t.buckets {
		c += len(t.buckets[i].nodes) + len(t.buckets[i].cache)
	}
	return c
}

// A listener's records are re-signed (a newer seq) and republished at once
// under the new role, as after a network change: its holders would
// otherwise keep forwarding to who it was.
func TestSetRoleRepublishesListeners(t *testing.T) {
	r := rng(96)
	n := New(Config{ID: outsiderID(r), Rand: rng(97), ReadOnly: true})
	priv := ed25519.NewKeyFromSeed(make([]byte, 32))
	if err := n.Listen(t0, priv); err != nil {
		t.Fatal(err)
	}
	seqs := func() map[krpc.NodeID]int64 {
		out := map[krpc.NodeID]int64{}
		for _, l := range n.lsts {
			for _, tg := range l.records {
				if o := n.owned[tg]; o != nil && o.rec.mut != nil {
					out[tg] = o.rec.mut.Seq
				}
			}
		}
		return out
	}
	before := seqs()
	if len(before) == 0 {
		t.Fatal("listening published no records")
	}
	if err := n.SetRole(t0.Add(time.Second), outsiderID(r), false); err != nil { // well before their republishing is due
		t.Fatal(err)
	}
	for tg, seq := range seqs() {
		if old, ok := before[tg]; ok && seq <= old {
			t.Fatalf("record %x still at seq %d after the role change (was %d)", tg[:4], seq, old)
		}
	}
}

// A role change starts the unsolicited evidence over: a trial counts only
// what comes after it.
func TestSetRoleResetsUnsolicited(t *testing.T) {
	r := rng(100)
	n := New(Config{ID: outsiderID(r), Rand: rng(101), ReadOnly: true})
	n.HandlePacket(t0, netip.MustParseAddrPort("198.51.100.1:1"), pingFrom(t, 1))
	if n.Reachability().UnsolicitedSources != 1 {
		t.Fatal("setup: no unsolicited source counted")
	}
	if err := n.SetRole(t0, outsiderID(r), false); err != nil {
		t.Fatal(err)
	}
	if got := n.Reachability(); got.Unsolicited != 0 || got.UnsolicitedSources != 0 {
		t.Fatalf("after a role change: %d from %d sources, want none", got.Unsolicited, got.UnsolicitedSources)
	}
}
