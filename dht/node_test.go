package dht

import (
	"crypto/sha1"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/overlay"
)

var (
	t0  = time.Unix(1_800_000_000, 0)
	key = overlay.NewKey("fa")
)

func rng(seed uint64) *rand.Rand { return rand.New(rand.NewPCG(seed, seed)) }

func addr(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{5, byte(i >> 8), byte(i), 1}), 6881)
}

func memberID(r *rand.Rand, ip netip.Addr) krpc.NodeID {
	var id krpc.NodeID
	for i := range id {
		id[i] = byte(r.Uint32())
	}
	return key.Tag(krpc.SecureID(ip, id))
}

func outsiderID(r *rand.Rand) krpc.NodeID {
	var id krpc.NodeID
	for i := range id {
		id[i] = byte(r.Uint32())
	}
	return id
}

func query(t *testing.T, n *Node, from netip.AddrPort, m krpc.Msg) *krpc.Msg {
	t.Helper()
	m.T, m.Y = []byte("aa"), krpc.Query
	n.HandlePacket(t0, from, krpc.AppendMarshal(nil, &m))
	sends, _ := n.Drain()
	for _, s := range sends {
		var r krpc.Msg
		if s.To == from && krpc.Unmarshal(s.Data, &r) == nil && r.Y != krpc.Query {
			return &r
		}
	}
	return nil
}

// Members get community referrals; everyone else gets Mainline referrals, so
// the community is never revealed to an outsider.
func TestTwoPersonalities(t *testing.T) {
	r := rng(1)
	hub := New(Config{ID: memberID(r, addr(0).Addr()), Community: &key, Rand: rng(2)})
	members, outsiders := map[krpc.NodeID]bool{}, map[krpc.NodeID]bool{}
	for i := 1; i <= 20; i++ {
		a := addr(i)
		if i%2 == 0 {
			id := memberID(r, a.Addr())
			members[id] = true
			hub.comm.heard(id, a, t0)
		} else {
			id := outsiderID(r)
			outsiders[id] = true
			hub.main.heard(id, a, t0)
		}
	}
	target := outsiderID(r)

	asMember := query(t, hub, addr(100), krpc.Msg{Q: "find_node", A: krpc.Args{ID: memberID(r, addr(100).Addr()), Target: &target}})
	asOutsider := query(t, hub, addr(101), krpc.Msg{Q: "find_node", A: krpc.Args{ID: outsiderID(r), Target: &target}})
	if asMember == nil || asOutsider == nil {
		t.Fatal("no response")
	}
	if len(asMember.R.Nodes) == 0 || len(asOutsider.R.Nodes) == 0 {
		t.Fatalf("empty referrals: member %d outsider %d", len(asMember.R.Nodes), len(asOutsider.R.Nodes))
	}
	for _, ni := range asMember.R.Nodes {
		if !members[ni.ID] {
			t.Errorf("member was referred a non-member %s", ni.ID)
		}
	}
	for _, ni := range asOutsider.R.Nodes {
		if !outsiders[ni.ID] {
			t.Errorf("outsider was referred community node %s", ni.ID)
		}
	}
	if !asOutsider.IP.IsValid() || asOutsider.IP != addr(101) {
		t.Errorf("response ip field = %v", asOutsider.IP)
	}
}

func TestReadOnlyNeverAnswers(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(3)), ReadOnly: true, Rand: rng(4)})
	if r := query(t, n, addr(1), krpc.Msg{Q: "ping", A: krpc.Args{ID: outsiderID(rng(5))}}); r != nil {
		t.Fatalf("read-only node answered: %+v", r)
	}
}

func TestPutRequiresToken(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(6)), Rand: rng(7)})
	from := addr(9)
	v := ImmutableValue([]byte("hello"))
	bad := query(t, n, from, krpc.Msg{Q: "put", A: krpc.Args{ID: outsiderID(rng(8)), Token: []byte("nope"), V: v}})
	if bad == nil || bad.E == nil || bad.E.Code != krpc.ErrProtocol {
		t.Fatalf("bad token: %+v", bad)
	}
	target := outsiderID(rng(9))
	got := query(t, n, from, krpc.Msg{Q: "get", A: krpc.Args{ID: outsiderID(rng(8)), Target: &target}})
	if len(got.R.Token) != 4 {
		t.Fatalf("token length %d, want 4", len(got.R.Token))
	}
	ok := query(t, n, from, krpc.Msg{Q: "put", A: krpc.Args{ID: outsiderID(rng(8)), Token: got.R.Token, V: v}})
	if ok == nil || ok.Y != krpc.Response {
		t.Fatalf("valid put rejected: %+v", ok)
	}
	stored := krpc.NodeID(sha1.Sum(v))
	back := query(t, n, from, krpc.Msg{Q: "get", A: krpc.Args{ID: outsiderID(rng(8)), Target: &stored}})
	if string(back.R.V) != string(v) {
		t.Fatalf("get returned %q", back.R.V)
	}
}

func TestUnknownMethod(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(10)), Rand: rng(11)})
	r := query(t, n, addr(1), krpc.Msg{Q: "vote", A: krpc.Args{ID: outsiderID(rng(12))}})
	if r == nil || r.E == nil || r.E.Code != krpc.ErrMethodUnknown {
		t.Fatalf("got %+v", r)
	}
}

func TestPrefixDiversity(t *testing.T) {
	r := rng(13)
	self := outsiderID(r)
	tb := newTable(self, 8, false, func(krpc.NodeID, netip.Addr) bool { return true })
	// Ten nodes from one /24, all in the same (farthest) bucket.
	for i := range 10 {
		id := outsiderID(r)
		id[0] = ^self[0]
		tb.heard(id, netip.AddrPortFrom(netip.AddrFrom4([4]byte{9, 9, 9, byte(i + 1)}), 6881), t0)
	}
	if got := len(tb.buckets[0].nodes); got != maxPerIPPrefixBucket {
		t.Fatalf("bucket holds %d from one /24, want %d", got, maxPerIPPrefixBucket)
	}
	// A second identity on an occupied IP is refused.
	id := outsiderID(r)
	tb.heard(id, netip.AddrPortFrom(netip.AddrFrom4([4]byte{9, 9, 9, 1}), 7000), t0)
	if tb.get(id) != nil {
		t.Fatal("second identity admitted on the same IP")
	}
}

// spread is the nth address in its own /24, so prefix limits don't bind.
func spread(n int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(n >> 8), byte(n), 1}), 6881)
}

// TestClosestMatchesSort: closest's running selection returns what
// sorting the whole table by distance would, for any n.
func TestClosestMatchesSort(t *testing.T) {
	r := rng(47)
	tb := newTable(outsiderID(r), 8, false, func(krpc.NodeID, netip.Addr) bool { return true })
	for i := range 400 {
		tb.heard(tb.randomIDInBucket(i%24, r), spread(i), t0)
	}
	var all []krpc.NodeInfo
	tb.each(func(e *entry) { all = append(all, krpc.NodeInfo{ID: e.id, Addr: e.addr}) })
	for range 20 {
		target := outsiderID(r)
		sorted := slices.Clone(all)
		slices.SortFunc(sorted, func(a, b krpc.NodeInfo) int { return compareID(distance(a.ID, target), distance(b.ID, target)) })
		for _, n := range []int{0, 1, 8, 32, len(all) - 1, len(all), len(all) + 5} {
			got := tb.closest(target, n)
			want := sorted[:min(n, len(sorted))]
			if !slices.Equal(got, want) {
				t.Fatalf("closest(%d) differs from a full sort", n)
			}
		}
	}
}

func TestCommunityTableRequiresBEP42(t *testing.T) {
	r := rng(14)
	n := New(Config{ID: memberID(r, addr(0).Addr()), Community: &key, Rand: rng(15)})
	a := addr(5)
	wrongIP := memberID(r, netip.MustParseAddr("8.8.8.8"))
	n.comm.heard(wrongIP, a, t0)
	if n.comm.len() != 0 {
		t.Fatal("member ID not bound to its address was admitted")
	}
	n.comm.heard(memberID(r, a.Addr()), a, t0)
	if n.comm.len() != 1 {
		t.Fatal("valid member rejected")
	}
}

// Wire habits verified against libtorrent 2.1.1 by cmd/ltfingerprint.
func TestLibtorrentWireHabits(t *testing.T) {
	n := New(Config{ID: outsiderID(rng(40)), Rand: rng(41)})
	n.Bootstrap(t0, []netip.AddrPort{addr(1), addr(2)})
	sends, _ := n.Drain()
	if len(sends) == 0 {
		t.Fatal("bootstrap sent nothing")
	}
	for _, s := range sends {
		var m krpc.Msg
		if err := krpc.Unmarshal(s.Data, &m); err != nil {
			t.Fatal(err)
		}
		if m.Q != "get_peers" {
			t.Errorf("bootstrap sent %q; libtorrent bootstraps with get_peers", m.Q)
		}
		// Pin the literal bytes, not the constant: libtorrent 2.1.1 is LT\x02\x11.
		if string(m.V) != "LT\x02\x11" || len(m.T) != 2 {
			t.Errorf("query v=%q t=%dB; want libtorrent's v and 2-byte t", m.V, len(m.T))
		}
	}
	r := query(t, n, addr(7), krpc.Msg{Q: "ping", A: krpc.Args{ID: outsiderID(rng(42))}})
	if r.R.P != int(addr(7).Port()) || !r.IP.IsValid() || string(r.V) != "LT\x02\x11" {
		t.Errorf("ping response p=%d ip=%v v=%q", r.R.P, r.IP, r.V)
	}
}

// A failing entry that answers from a new address moves only if a newcomer
// could take that address: never onto an IP another entry holds.
func TestFailingEntryMoveRevalidated(t *testing.T) {
	r := rng(16)
	self := outsiderID(r)
	tb := newTable(self, 8, false, func(krpc.NodeID, netip.Addr) bool { return true })
	at := func(b byte) netip.AddrPort { return netip.AddrPortFrom(netip.AddrFrom4([4]byte{9, b, 0, 1}), 6881) }
	a, b := outsiderID(r), outsiderID(r)
	tb.heard(a, at(1), t0)
	tb.heard(b, at(2), t0)
	tb.failed(at(2), 5)
	tb.heard(b, at(1), t0) // b claims a's address
	if e := tb.byIP[tb.key(at(1))]; e == nil || e.id != a {
		t.Fatalf("a's index entry was overwritten by a move: %+v", e)
	}
	if e := tb.get(b); e == nil || e.addr != at(2) {
		t.Fatalf("b moved onto an occupied IP: %+v", e)
	}
	tb.heard(b, at(3), t0) // a free address is fine
	if e := tb.get(b); e == nil || e.addr != at(3) || tb.byIP[tb.key(at(3))] != e {
		t.Fatalf("legitimate move refused: %+v", e)
	}
	if tb.byIP[tb.key(at(2))] != nil {
		t.Fatal("old address still indexed after the move")
	}
}

// TestWideLookupTakesNearer: by default a lookup that has queried as
// widely as one at Alpha 12 does (some 300 candidates, all asked) still
// has room for a nearer referral.
func TestWideLookupTakesNearer(t *testing.T) {
	r := rng(66)
	n := New(Config{ID: outsiderID(r), Rand: rng(67), Unrestricted: true})
	target := outsiderID(r)
	l := &lookup{t: n.main, target: target, ips: map[netip.AddrPort]bool{}, pfx: map[ipPrefix]int{}}
	for i := range 300 {
		id := target
		id[0] ^= 0x80
		id[1], id[2] = byte(i>>8), byte(i)
		l.add(n, id, true, addr(i+1))
		c := l.byAddr(addr(i + 1))
		if c == nil {
			t.Fatalf("candidate %d refused with %d held", i+1, len(l.cands))
		}
		c.state = responded
	}
	near := target
	near[19] ^= 1
	l.add(n, near, true, addr(1000))
	if l.byAddr(addr(1000)) == nil {
		t.Fatalf("a nearer referral was refused by a lookup holding %d candidates", len(l.cands))
	}
}

// TestFullListGivesUpFailed: a full list gives a newcomer the farthest
// failed candidate's place (its own state no matter), so failures can't
// fill it; that one stays known, not added back; and a list with none
// failed and an answered farthest still refuses.
func TestFullListGivesUpFailed(t *testing.T) {
	r := rng(68)
	n := New(Config{ID: outsiderID(r), Rand: rng(69), MaxCandidates: 4, Unrestricted: true})
	target := outsiderID(r)
	at := func(b byte) krpc.NodeID {
		id := target
		id[0] ^= 0x80
		id[1] = target[1] ^ b
		return id
	}
	l := &lookup{t: n.main, target: target, ips: map[netip.AddrPort]bool{}, pfx: map[ipPrefix]int{}}
	for i, st := range []candState{responded, failed, responded, responded} {
		l.add(n, at(byte(i+1)), true, addr(i+1))
		l.byAddr(addr(i + 1)).state = st
	}
	l.add(n, at(0x40), true, addr(10)) // farther than all
	if l.byAddr(addr(10)) == nil || l.byAddr(addr(2)) != nil || len(l.cands) != 4 {
		t.Fatal("a full list didn't give the failed candidate's place to a newcomer")
	}
	l.add(n, at(0x30), true, addr(2))
	if l.byAddr(addr(2)) != nil {
		t.Fatal("an evicted failed candidate came back")
	}
	// A failed candidate goes before an unqueried farthest, a nearer
	// newcomer notwithstanding.
	l.byAddr(addr(3)).state = failed
	l.byAddr(addr(10)).state = unqueried
	l.add(n, at(0x05), true, addr(12))
	if l.byAddr(addr(3)) != nil || l.byAddr(addr(10)) == nil || l.byAddr(addr(12)) == nil || len(l.cands) != 4 {
		t.Fatal("an unqueried candidate went before a failed one, or the newcomer wasn't taken")
	}
	l.byAddr(addr(10)).state = responded
	l.add(n, at(0x20), true, addr(11))
	if l.byAddr(addr(11)) != nil || len(l.cands) != 4 {
		t.Fatal("a full list with none failed took a newcomer")
	}
}

// TestRefreshDepth: maintenance refreshes up to where a libtorrent table's
// last bucket would be, the first holding, with every deeper one, k or
// fewer nodes; a lone node far deeper (an ID sharing many bits with ours)
// doesn't make every empty bucket down to it one to refresh.
func TestRefreshDepth(t *testing.T) {
	r := rng(70)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	n := 0
	for b := range 20 { // buckets 0-19 full
		for range 8 {
			tb.heard(tb.randomIDInBucket(b, r), addr(n+1), t0)
			n++
		}
	}
	for range 3 { // a few in bucket 20
		tb.heard(tb.randomIDInBucket(20, r), addr(n+1), t0)
		n++
	}
	if d := tb.refreshDepth(); d != 21 {
		t.Fatalf("refresh depth %d, want 21 (buckets 0-20: 19 and 20 together hold more than k, so 20, with three, is the last)", d)
	}
	tb.heard(tb.randomIDInBucket(121, r), addr(n+1), t0) // one node 121 bits like ours
	if tb.depth() != 122 {
		t.Fatalf("depth %d, want 122", tb.depth())
	}
	if d := tb.refreshDepth(); d != 21 {
		t.Fatalf("refresh depth %d with a lone deep node, want 21", d)
	}
	empty := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	if empty.refreshDepth() != 0 {
		t.Fatal("an empty table has buckets to refresh")
	}
}

// TestMaintenanceRefreshesToRefreshDepth: over a refresh interval of
// ticks, maintenance starts one lookup per bucket up to the refresh depth,
// the last first, toward our own ID (which covers every deeper bucket),
// and none past it, a lone deep node notwithstanding; a table with k or
// fewer nodes is refreshed by looking up our own ID and its far half.
func TestMaintenanceRefreshesToRefreshDepth(t *testing.T) {
	r := rng(71)
	refreshes := func(n *Node) []krpc.NodeID {
		start := t0.Add(n.cfg.RefreshInterval) // every bucket due
		for tick := range 100 {                // under a refresh interval: each bucket once
			n.maintainTable(start.Add(time.Duration(tick)*n.cfg.MaintenanceInterval), n.main)
			_, _ = n.Drain()
		}
		var targets []krpc.NodeID
		for _, l := range n.lookups {
			targets = append(targets, l.target)
		}
		return targets
	}
	n := New(Config{ID: outsiderID(r), Rand: rng(72), Unrestricted: true, MaxLookups: 400})
	i := 0
	for b := range 20 {
		for range 8 {
			n.main.heard(n.main.randomIDInBucket(b, r), addr(i+1), t0)
			i++
		}
	}
	n.main.heard(n.main.randomIDInBucket(121, r), addr(i+1), t0)
	got := refreshes(n)
	if len(got) != 22 {
		t.Fatalf("%d refresh lookups, want 22 (toward our ID, then buckets 0-20)", len(got))
	}
	if !nearSelf(n.cfg.ID, got[0]) {
		t.Fatal("the last bucket wasn't refreshed first, toward our own ID")
	}
	seen := map[int]bool{}
	for _, target := range got[1:] {
		seen[min(commonPrefix(n.cfg.ID, target), 159)] = true
	}
	for b := range 21 {
		if !seen[b] {
			t.Fatalf("bucket %d wasn't refreshed", b)
		}
	}

	small := New(Config{ID: outsiderID(r), Rand: rng(73), Unrestricted: true, MaxLookups: 400})
	for b := range 5 {
		small.main.heard(small.main.randomIDInBucket(b, r), addr(500+b), t0)
	}
	got = refreshes(small)
	if len(got) != 2 || !nearSelf(small.cfg.ID, got[0]) || commonPrefix(small.cfg.ID, got[1]) != 0 {
		t.Fatalf("a small table's refreshes were %d lookups, want one toward our own ID and one in the far half", len(got))
	}
}

func TestRefusedRefreshStaysDue(t *testing.T) {
	r := rng(81)
	// MaxLookups 5 leaves one slot for internal lookups.
	n := New(Config{ID: outsiderID(r), Rand: rng(82), Unrestricted: true, MaxLookups: 5})
	for b := range 5 {
		n.main.heard(n.main.randomIDInBucket(b, r), addr(600+b), t0)
	}
	now := t0.Add(n.cfg.RefreshInterval)
	n.maintainTable(now, n.main)
	if len(n.lookups) != 1 || !nearSelf(n.cfg.ID, n.lookups[0].target) {
		t.Fatalf("%d lookups after the first pass, want the one toward our own ID alone", len(n.lookups))
	}
	n.maintainTable(now.Add(n.cfg.MaintenanceInterval), n.main)
	if len(n.lookups) != 1 {
		t.Fatalf("%d lookups with no slot free, want 1", len(n.lookups))
	}
	// The table grows past one bucket before a slot frees: the retry is
	// still the far half that was refused.
	for i := range 4 {
		n.main.heard(n.main.randomIDInBucket(1, r), addr(610+i), now)
	}
	if d := n.main.refreshDepth(); d < 2 {
		t.Fatalf("refresh depth %d, want the table grown past one bucket", d)
	}
	n.lookups = nil
	n.maintainTable(now.Add(2*n.cfg.MaintenanceInterval), n.main)
	if len(n.lookups) != 1 || commonPrefix(n.cfg.ID, n.lookups[0].target) != 0 {
		t.Fatal("the refused far-half refresh wasn't started once a slot was free")
	}
	n.lookups = nil
	n.maintainTable(now.Add(3*n.cfg.MaintenanceInterval), n.main)
	if len(n.lookups) != 0 {
		t.Fatalf("%d lookups after the refused refresh ran, want none until a bucket is due", len(n.lookups))
	}
}

// nearSelf reports whether target is a refresh toward self: its first 16
// bytes, not the whole ID.
func nearSelf(self, target krpc.NodeID) bool {
	return target != self && commonPrefix(self, target) >= 128
}
