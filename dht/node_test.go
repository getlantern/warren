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
			hub.comm.heard(id, a, t0, 0)
		} else {
			id := outsiderID(r)
			outsiders[id] = true
			hub.main.heard(id, a, t0, 0)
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
		tb.heard(id, netip.AddrPortFrom(netip.AddrFrom4([4]byte{9, 9, 9, byte(i + 1)}), 6881), t0, 0)
	}
	if got := len(tb.buckets[0].nodes); got != maxPerIPPrefixBucket {
		t.Fatalf("bucket holds %d from one /24, want %d", got, maxPerIPPrefixBucket)
	}
	// A second identity on an occupied IP is refused.
	id := outsiderID(r)
	tb.heard(id, netip.AddrPortFrom(netip.AddrFrom4([4]byte{9, 9, 9, 1}), 7000), t0, 0)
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
		tb.heard(tb.randomIDInBucket(i%24, r), spread(i), t0, 0)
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
	n.comm.heard(wrongIP, a, t0, 0)
	if n.comm.len() != 0 {
		t.Fatal("member ID not bound to its address was admitted")
	}
	n.comm.heard(memberID(r, a.Addr()), a, t0, 0)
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
	tb.heard(a, at(1), t0, 0)
	tb.heard(b, at(2), t0, 0)
	tb.failed(at(2), 5)
	tb.heard(b, at(1), t0, 0) // b claims a's address
	if e := tb.byIP[tb.key(at(1))]; e == nil || e.id != a {
		t.Fatalf("a's index entry was overwritten by a move: %+v", e)
	}
	if e := tb.get(b); e == nil || e.addr != at(2) {
		t.Fatalf("b moved onto an occupied IP: %+v", e)
	}
	tb.heard(b, at(3), t0, 0) // a free address is fine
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
			tb.heard(tb.randomIDInBucket(b, r), addr(n+1), t0, 0)
			n++
		}
	}
	for range 3 { // a few in bucket 20
		tb.heard(tb.randomIDInBucket(20, r), addr(n+1), t0, 0)
		n++
	}
	if d := tb.refreshDepth(); d != 21 {
		t.Fatalf("refresh depth %d, want 21 (buckets 0-20: 19 and 20 together hold more than k, so 20, with three, is the last)", d)
	}
	tb.heard(tb.randomIDInBucket(121, r), addr(n+1), t0, 0) // one node 121 bits like ours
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

// refreshSends runs one maintenance pass and decodes what it sent.
func refreshSends(t *testing.T, n *Node, now time.Time) []krpc.Msg {
	t.Helper()
	n.maintainTable(now, n.main)
	sends, _ := n.Drain()
	var ms []krpc.Msg
	for _, s := range sends {
		var m krpc.Msg
		if err := krpc.Unmarshal(s.Data, &m); err != nil {
			t.Fatal(err)
		}
		ms = append(ms, m)
	}
	return ms
}

// TestSingleRefresh: each tick queries one node, the deepest never queried,
// else the least recently queried: a ping if its bucket is full (k live, k
// cached), else get_peers for a target nearer us. A shallow table is looked
// up toward our own ID instead, and so is any table after a partition,
// followed by a lookup per bucket.
func TestSingleRefresh(t *testing.T) {
	r := rng(71)
	// Long enough that the stale-node pings don't join the refreshes.
	n := New(Config{ID: outsiderID(r), Rand: rng(72), Unrestricted: true, QuestionableAfter: 4 * time.Hour, RefreshInterval: 2 * time.Hour})
	byAddr := map[netip.AddrPort]krpc.NodeID{}
	heard := func(b int) {
		id := n.main.randomIDInBucket(b, r)
		a := addr(len(byAddr) + 1)
		n.main.heard(id, a, t0, 0)
		byAddr[a] = id
	}
	for b := range 20 {
		for range 8 {
			heard(b)
		}
	}
	for b := 20; b <= 30; b++ {
		heard(b) // buckets with room
	}
	heard(121) // deep, as an ID-mimicking node is
	// Full caches for buckets 0-9 alone (set directly: heard would spread
	// newcomers into the buckets' empty prefix slots).
	for b := range 10 {
		for i := range 8 {
			n.main.buckets[b].cache = append(n.main.buckets[b].cache, &entry{id: n.main.randomIDInBucket(b, r), addr: addr(1000 + 8*b + i), lastResp: t0})
		}
	}
	if d := n.main.ltDepth(); d != 19 {
		t.Fatalf("libtorrent depth %d, want 19", d)
	}
	if d := n.main.refreshDepth(); d != 25 {
		t.Fatalf("refresh depth %d, want 25", d)
	}
	queried := map[netip.AddrPort]bool{}
	now := t0.Add(time.Second)
	for i := range n.main.buckets { // the fill pass is tested below
		n.main.buckets[i].filled = now
	}
	for tick := range len(byAddr) {
		ms := refreshSends(t, n, now.Add(time.Duration(tick)*n.cfg.MaintenanceInterval))
		if len(n.lookups) != 0 || len(ms) != 1 {
			t.Fatalf("tick %d: %d lookups and %d queries, want one query alone", tick, len(n.lookups), len(ms))
		}
		var to netip.AddrPort
		for _, e := range n.main.byIP {
			if e.lastQueried.Equal(now.Add(time.Duration(tick)*n.cfg.MaintenanceInterval)) && !queried[e.addr] {
				to = e.addr
			}
		}
		if !to.IsValid() {
			t.Fatalf("tick %d queried a node already queried", tick)
		}
		queried[to] = true
		cp := commonPrefix(n.cfg.ID, byAddr[to])
		if tick == 0 && cp != 121 {
			t.Fatalf("first query to a node in bucket %d, want the deepest, 121", cp)
		}
		m := ms[0]
		// Buckets 10-19 and the last, 24 (holding 24 to 30 and 121, K
		// nodes), have no cache, so aren't full.
		switch {
		case cp < 10:
			if m.Q != "ping" {
				t.Fatalf("query %q to a full bucket %d, want ping", m.Q, cp)
			}
		default:
			// The node's bucket in a libtorrent table: the last, 24, for one
			// deeper, such as the one at 121, whose target is then no nearer
			// us than libtorrent's would be.
			b := min(cp, 24)
			if m.Q != "get_peers" || m.A.InfoHash == nil || commonPrefix(n.cfg.ID, *m.A.InfoHash) <= b {
				t.Fatalf("query %q to bucket %d, want get_peers for a target nearer us than bucket %d", m.Q, cp, b)
			}
			if cp == 121 && commonPrefix(n.cfg.ID, *m.A.InfoHash) >= cp {
				t.Fatalf("a deep node in bucket %d got a target as near us as itself, not libtorrent's", cp)
			}
		}
	}
	if len(queried) != len(byAddr) {
		t.Fatalf("%d nodes queried, want each of %d once", len(queried), len(byAddr))
	}
	// Every RefreshInterval, a lookup in each bucket with fewer than k nodes
	// up to the first sparse one past libtorrent's depth, 19: bucket 20, not
	// 21 to 23, which a few nodes mimicking IDs near ours could stretch to
	// dozens of empty buckets.
	fill := now.Add(n.cfg.RefreshInterval)
	for i := 20; i <= 20; i++ {
		n.lookups = nil
		refreshSends(t, n, fill.Add(time.Duration(i-20)*n.cfg.MaintenanceInterval))
		if len(n.lookups) != 1 || commonPrefix(n.cfg.ID, n.lookups[0].target) != i {
			t.Fatalf("%d lookups where one filling bucket %d was due", len(n.lookups), i)
		}
	}
	n.lookups = nil
	if ms := refreshSends(t, n, fill.Add(n.cfg.MaintenanceInterval)); len(n.lookups) != 0 || len(ms) != 1 {
		t.Fatalf("%d lookups and %d queries after the fill pass, want one query", len(n.lookups), len(ms))
	}

	small := New(Config{ID: outsiderID(r), Rand: rng(73), Unrestricted: true})
	for b := range 5 {
		small.main.heard(small.main.randomIDInBucket(b, r), addr(500+b), t0, 0)
	}
	if refreshSends(t, small, now); len(small.lookups) != 1 || !nearSelf(small.cfg.ID, small.lookups[0].target) {
		t.Fatal("a shallow table wasn't refreshed by a lookup toward our own ID")
	}
	small.lookups = nil
	if ms := refreshSends(t, small, now.Add(small.cfg.MaintenanceInterval)); len(small.lookups) != 0 || len(ms) != 1 {
		t.Fatalf("%d lookups and %d queries within the refresh interval, want one query", len(small.lookups), len(ms))
	}
	if refreshSends(t, small, now.Add(small.cfg.RefreshInterval)); len(small.lookups) != 1 {
		t.Fatal("a shallow table wasn't looked up again after the refresh interval")
	}

	// Patchy: 7 buckets by the refresh depth, but bucket 2 holds fewer
	// than k/2, so libtorrent's depth is 1 and the table counts as shallow.
	patchy := New(Config{ID: outsiderID(r), Rand: rng(74), Unrestricted: true})
	for b, c := range []int{8, 8, 2, 2, 2, 2, 2, 2, 2, 2} {
		for i := range c {
			patchy.main.heard(patchy.main.randomIDInBucket(b, r), addr(600+10*b+i), t0, 0)
		}
	}
	if d := patchy.main.refreshDepth(); d != 7 {
		t.Fatalf("patchy refresh depth %d, want 7", d)
	}
	if refreshSends(t, patchy, now); len(patchy.lookups) != 1 || !nearSelf(patchy.cfg.ID, patchy.lookups[0].target) {
		t.Fatal("a table shallow by libtorrent's depth wasn't looked up toward our own ID")
	}

	part := now.Add(3 * time.Hour)
	n.onPartition(part)
	if refreshSends(t, n, part); len(n.lookups) != 1 || !nearSelf(n.cfg.ID, n.lookups[0].target) {
		t.Fatal("after a partition, the deep table wasn't refreshed by a lookup toward our own ID")
	}
	for i := 0; i <= 20; i++ {
		n.lookups = nil
		refreshSends(t, n, part.Add(time.Duration(i+1)*n.cfg.MaintenanceInterval))
		if len(n.lookups) != 1 || commonPrefix(n.cfg.ID, n.lookups[0].target) != i {
			t.Fatalf("after a partition, %d lookups where one in bucket %d was due", len(n.lookups), i)
		}
	}
	n.lookups = nil
	if refreshSends(t, n, part.Add(22*n.cfg.MaintenanceInterval)); len(n.lookups) != 0 {
		t.Fatal("lookups went on after every bucket was refreshed")
	}
}

func TestRefreshReplyVerifiesNodes(t *testing.T) {
	r := rng(81)
	n := New(Config{ID: outsiderID(r), Rand: rng(82), Unrestricted: true})
	for b := range 20 {
		for i := range 8 {
			n.main.heard(n.main.randomIDInBucket(b, r), addr(8*b+i+1), t0, 0)
		}
	}
	n.main.heard(n.main.randomIDInBucket(20, r), addr(200), t0, 0) // a bucket with room
	now := t0.Add(time.Second)
	var q krpc.Msg
	var to netip.AddrPort
	for tick := 0; q.Q != "get_peers"; tick++ {
		if tick > 200 {
			t.Fatal("no get_peers refresh")
		}
		n.maintainTable(now, n.main)
		sends, _ := n.Drain()
		if len(sends) == 1 {
			if err := krpc.Unmarshal(sends[0].Data, &q); err != nil {
				t.Fatal(err)
			}
			to = sends[0].To
		}
		now = now.Add(n.cfg.MaintenanceInterval)
	}
	room := krpc.NodeInfo{ID: n.main.randomIDInBucket(30, r), Addr: addr(900)}
	full := krpc.NodeInfo{ID: n.main.randomIDInBucket(3, r), Addr: addr(901)}
	mapped := krpc.NodeInfo{ID: n.main.randomIDInBucket(31, r), Addr: netip.AddrPortFrom(netip.AddrFrom16(addr(902).Addr().As16()), 902)}
	reply := krpc.Msg{T: q.T, Y: krpc.Response, R: krpc.Return{ID: n.main.byIP[n.main.key(to)].id, Nodes: []krpc.NodeInfo{room, full}}}
	n.HandlePacket(now, to, krpc.AppendMarshal(nil, &reply))
	sends, _ := n.Drain()
	pinged := map[netip.AddrPort]bool{}
	for _, s := range sends {
		var m krpc.Msg
		if krpc.Unmarshal(s.Data, &m) == nil && m.Q == "ping" {
			pinged[s.To] = true
		}
	}
	if !pinged[room.Addr] || len(pinged) != 1 {
		t.Fatalf("pinged %v, want only the node whose bucket has room", pinged)
	}
	// An IPv4-mapped address can't cross the wire codec, which writes it as
	// IPv4, so it's handed to refreshReply directly.
	n.refreshReply(now, to, &krpc.Msg{R: krpc.Return{Nodes6: []krpc.NodeInfo{mapped}}})
	sends, _ = n.Drain()
	if len(sends) != 1 || sends[0].To != netip.AddrPortFrom(addr(902).Addr(), 902) {
		t.Fatalf("%d sends, want one ping to the referral's unmapped address", len(sends))
	}
}

// nearSelf reports whether target is a refresh toward self: its first 16
// bytes, not the whole ID.
func nearSelf(self, target krpc.NodeID) bool {
	return target != self && commonPrefix(self, target) >= 128
}

func TestRefreshSkipsNodePingedThisTick(t *testing.T) {
	r := rng(91)
	n := New(Config{ID: outsiderID(r), Rand: rng(92), Unrestricted: true})
	for b := range 5 {
		for i := range 8 {
			n.main.heard(n.main.randomIDInBucket(b, r), addr(8*b+i+1), t0, 0)
		}
	}
	now := t0.Add(n.cfg.QuestionableAfter)
	var stale *entry
	n.main.each(func(e *entry) {
		e.lastResp, e.lastQueried = now, t0.Add(time.Second)
		stale = e
	})
	// The stalest node is also the least recently queried.
	stale.lastResp, stale.lastQueried = t0, t0
	n.maintainTable(now, n.main)
	sends, _ := n.Drain()
	if len(sends) != 2 || sends[0].To == sends[1].To {
		t.Fatalf("%d sends, want a stale ping and a refresh to another node", len(sends))
	}
}

func TestRefusedRefreshLookupStaysDue(t *testing.T) {
	r := rng(101)
	// MaxLookups 5 leaves one slot for internal lookups.
	n := New(Config{ID: outsiderID(r), Rand: rng(102), Unrestricted: true, MaxLookups: 5, QuestionableAfter: time.Hour})
	for b := range 6 {
		for i := range 8 {
			n.main.heard(n.main.randomIDInBucket(b, r), addr(8*b+i+1), t0, 0)
		}
	}
	now := t0.Add(time.Second)
	n.onPartition(now)
	n.lookups = []*lookup{{}} // the one internal slot taken
	if ms := refreshSends(t, n, now); len(ms) != 1 || !n.main.selfDue {
		t.Fatalf("%d sends with no slot, want a single query and the lookup still due", len(ms))
	}
	n.lookups = nil
	if refreshSends(t, n, now.Add(n.cfg.MaintenanceInterval)); len(n.lookups) != 1 || !nearSelf(n.cfg.ID, n.lookups[0].target) {
		t.Fatal("the refused lookup toward our own ID didn't start once a slot was free")
	}
	if refreshSends(t, n, now.Add(2*n.cfg.MaintenanceInterval)); !n.main.buckets[0].filled.Before(n.main.partitioned) {
		t.Fatal("a fill lookup refused for want of a slot was counted as done")
	}
}

func TestRefreshPingsSparingly(t *testing.T) {
	r := rng(111)
	n := New(Config{ID: outsiderID(r), Rand: rng(112), Unrestricted: true})
	if _, err := n.Bootstrap(t0, []netip.AddrPort{addr(1)}); err != nil {
		t.Fatal(err)
	}
	if n.main.selfRefreshed != t0 {
		t.Fatal("Bootstrap didn't count as a lookup toward our own ID")
	}
	_, _ = n.Drain()
	var nodes []krpc.NodeInfo
	for i := range 8 {
		nodes = append(nodes, krpc.NodeInfo{ID: n.main.randomIDInBucket(40+i, r), Addr: addr(300 + i)})
	}
	nodes = append(nodes, nodes[0]) // listed twice
	n.refreshReply(t0, addr(1), &krpc.Msg{R: krpc.Return{Nodes: nodes[:1]}})
	n.refreshReply(t0, addr(1), &krpc.Msg{R: krpc.Return{Nodes: nodes}})
	sends, _ := n.Drain()
	seen := map[netip.AddrPort]bool{}
	for _, s := range sends {
		if seen[s.To] {
			t.Fatalf("pinged %v twice", s.To)
		}
		seen[s.To] = true
	}
	if n.verifying() != 4 {
		t.Fatalf("%d verification pings after refresh replies, want 4, half the budget", n.verifying())
	}

	// A node sharing 159 bits with us is in libtorrent's last bucket, 5:
	// its get_peers target shares 6 bits and more with our ID, never all.
	deep := New(Config{ID: outsiderID(r), Rand: rng(113), Unrestricted: true})
	for b := range 5 {
		for i := range 8 {
			deep.main.heard(deep.main.randomIDInBucket(b, r), addr(8*b+i+1), t0, 0)
		}
	}
	near := deep.cfg.ID
	near[19] ^= 1
	deep.main.heard(near, addr(999), t0, 0)
	if ms := refreshSends(t, deep, t0.Add(time.Second)); len(ms) != 1 || ms[0].Q != "get_peers" ||
		*ms[0].A.InfoHash == deep.cfg.ID || commonPrefix(deep.cfg.ID, *ms[0].A.InfoHash) < 6 {
		t.Fatal("the node sharing 159 bits wasn't sent libtorrent's last-bucket get_peers")
	}
	// Nearer us than a node sharing 158 bits leaves one random bit: the
	// target must still never be our own ID.
	for range 64 {
		if id := deep.main.randomIDFrom(159, deep.cfg.Rand); id == deep.cfg.ID || commonPrefix(deep.cfg.ID, id) < 159 {
			t.Fatal("a refresh target for a node sharing 158 bits was our own ID, or lost the prefix")
		}
	}
}

func TestFillPass(t *testing.T) {
	r := rng(121)
	n := New(Config{ID: outsiderID(r), Rand: rng(122), Unrestricted: true, QuestionableAfter: 4 * time.Hour})
	n.main.selfRefreshed = t0 // as after a bootstrap: no lookup toward our ID due
	for b := range 6 {
		for i := range 8 {
			n.main.heard(n.main.randomIDInBucket(b, r), addr(8*b+i+2), t0, 0)
		}
	}
	for b, c := range map[int]int{6: 2, 7: 2, 8: 2, 9: 2, 10: 1, 11: 1, 12: 1} {
		for i := range c {
			n.main.heard(n.main.randomIDInBucket(b, r), addr(100+10*b+i), t0, 0)
		}
	}
	if d := n.main.refreshDepth(); d != 9 {
		t.Fatalf("refresh depth %d, want 9", d)
	}
	// Bucket 6, the first sparse one past libtorrent's depth (5), has room:
	// it's looked up in at once, then not again until the interval.
	_, _ = n.Drain()
	at := t0.Add(time.Second)
	for _, want := range []int{6, -1} { // 7 is past the first sparse bucket
		n.lookups = nil
		refreshSends(t, n, at)
		at = at.Add(n.cfg.MaintenanceInterval)
		if want < 0 {
			if len(n.lookups) != 0 {
				t.Fatal("the fill went on past the buckets with room")
			}
		} else if len(n.lookups) != 1 || commonPrefix(n.cfg.ID, n.lookups[0].target) != want {
			t.Fatalf("%d lookups where one filling bucket %d was due", len(n.lookups), want)
		}
	}
	n.lookups = nil
	if refreshSends(t, n, at.Add(n.cfg.RefreshInterval/2)); len(n.lookups) != 0 {
		t.Fatal("a bucket was filled again within the interval")
	}

	// After a partition every bucket short of the last is looked up in, full
	// ones and ones just filled too, after a lookup toward our own ID.
	part := at.Add(time.Minute)
	n.onPartition(part)
	for i := -1; i <= 6; i++ {
		n.lookups = nil
		refreshSends(t, n, part.Add(time.Duration(i+1)*n.cfg.MaintenanceInterval))
		if i < 0 {
			if len(n.lookups) != 1 || !nearSelf(n.cfg.ID, n.lookups[0].target) {
				t.Fatal("after a partition, no lookup toward our own ID first")
			}
		} else if len(n.lookups) != 1 || commonPrefix(n.cfg.ID, n.lookups[0].target) != i {
			t.Fatalf("after a partition, %d lookups where one in bucket %d was due", len(n.lookups), i)
		}
	}

	// While isolated, every bucket is due each interval, full ones too.
	later := part.Add(n.cfg.RefreshInterval + time.Minute)
	if i := n.main.fillDue(later, n.cfg.RefreshInterval, false); i != 6 {
		t.Fatalf("bucket %d due, want 6, the first with room", i)
	}
	if i := n.main.fillDue(later, n.cfg.RefreshInterval, true); i != 0 {
		t.Fatalf("bucket %d due while isolated, want 0", i)
	}
	// A bucket the table deepens past after the partition, full, is due too.
	for i := range 6 {
		n.main.heard(n.main.randomIDInBucket(8, r), addr(400+i), part, 0)
	}
	for i := range 2 { // buckets 6 and 7 at k/2, so libtorrent's depth passes them
		n.main.heard(n.main.randomIDInBucket(6, r), addr(410+i), part, 0)
		n.main.heard(n.main.randomIDInBucket(7, r), addr(420+i), part, 0)
	}
	if d := n.main.refreshDepth(); d < 10 {
		t.Fatalf("refresh depth %d, want the table deepened past bucket 8", d)
	}
	if i := n.main.fillDue(part.Add(10*n.cfg.MaintenanceInterval), n.cfg.RefreshInterval, false); i != 7 {
		t.Fatalf("bucket %d due, want 7, newly in range and not filled since the partition", i)
	}
	n.main.buckets[7].filled = part.Add(10 * n.cfg.MaintenanceInterval)
	if i := n.main.fillDue(part.Add(10*n.cfg.MaintenanceInterval), n.cfg.RefreshInterval, false); i != 8 {
		t.Fatalf("bucket %d due, want 8, full but not filled since the partition", i)
	}
	n.main.buckets[8].filled = part.Add(10 * n.cfg.MaintenanceInterval)
	// A partition forces fills only for an interval: a bucket coming into
	// range long after is judged by the ordinary rule.
	if n.main.fillDue(part.Add(n.cfg.RefreshInterval), n.cfg.RefreshInterval, false) == 0 {
		t.Fatal("a full bucket was forced an interval after the partition")
	}
	// A bucket filled at the very instant of a partition is filled again.
	n.main.buckets[0].filled = n.main.partitioned
	if i := n.main.fillDue(part.Add(11*n.cfg.MaintenanceInterval), n.cfg.RefreshInterval, false); i != 0 {
		t.Fatalf("bucket %d due, want 0, filled at the partition's instant", i)
	}
	n.main.buckets[0].filled = part.Add(11 * n.cfg.MaintenanceInterval)
	// While isolated, a deep table looks up toward our own ID each interval.
	n.lookups = nil
	n.iso.isolated = true
	n.cfg.Domestic = func(netip.Addr) bool { return true } // candidates while isolated
	n.main.selfRefreshed = part
	if refreshSends(t, n, later); len(n.lookups) != 1 || !nearSelf(n.cfg.ID, n.lookups[0].target) {
		t.Fatal("an isolated node with a deep table didn't look up toward our own ID")
	}
}

func TestSelfLookupStandsInForPartitionLookup(t *testing.T) {
	r := rng(171)
	for _, rejoin := range []bool{false, true} {
		n := New(Config{ID: outsiderID(r), Rand: rng(172), Unrestricted: true})
		n.main.heard(outsiderID(r), addr(1), t0, 0)
		n.onPartition(t0)
		var err error
		if rejoin {
			_, err = n.Rejoin(t0, []krpc.NodeInfo{{ID: outsiderID(r), Addr: addr(500)}})
		} else {
			_, err = n.Bootstrap(t0, []netip.AddrPort{addr(501)})
		}
		if err != nil {
			t.Fatal(err)
		}
		if n.main.selfDue {
			t.Fatalf("rejoin=%v left the partition's lookup toward our own ID due", rejoin)
		}
		if l := n.lookups[0]; !nearSelf(n.cfg.ID, l.target) {
			t.Fatalf("rejoin=%v looked up our exact ID, not toward it", rejoin)
		}
		if n.main.partitioned != t0 {
			t.Fatalf("rejoin=%v dropped the partition's fills", rejoin)
		}
	}
}

func TestSelfLookupStampedOnlyWhenStarted(t *testing.T) {
	r := rng(131)
	n := New(Config{ID: outsiderID(r), Rand: rng(132), Unrestricted: true, MaxLookups: 1})
	n.lookups = []*lookup{{}}
	if _, err := n.Rejoin(t0, []krpc.NodeInfo{{ID: outsiderID(r), Addr: addr(1)}}); err == nil {
		t.Fatal("Rejoin started with no lookup slot")
	}
	if !n.main.selfRefreshed.IsZero() {
		t.Fatal("a refused Rejoin counted as a lookup toward our own ID")
	}
}

func TestStalePingsLeaveVerification(t *testing.T) {
	r := rng(141)
	n := New(Config{ID: outsiderID(r), Rand: rng(142), Unrestricted: true})
	for b := range 5 {
		for i := range 8 {
			n.main.heard(n.main.randomIDInBucket(b, r), addr(8*b+i+1), t0, 0)
		}
	}
	n.health.suspected = true
	n.health.since = t0.Add(time.Second)
	n.maintainTable(t0.Add(time.Second), n.main) // 8 stale pings
	_, _ = n.Drain()
	room := krpc.NodeInfo{ID: n.main.randomIDInBucket(30, r), Addr: addr(900)}
	n.refreshReply(t0.Add(time.Second), addr(1), &krpc.Msg{R: krpc.Return{Nodes: []krpc.NodeInfo{room}}})
	if sends, _ := n.Drain(); len(sends) != 1 || sends[0].To != room.Addr {
		t.Fatal("stale pings used up the budget for verifying referrals")
	}
}

func TestFillPassRules(t *testing.T) {
	r := rng(151)
	n := New(Config{ID: outsiderID(r), Rand: rng(152), Unrestricted: true, QuestionableAfter: 4 * time.Hour})
	for b := range 6 {
		for i := range 8 {
			n.main.heard(n.main.randomIDInBucket(b, r), addr(8*b+i+1), t0, 0)
		}
	}
	n.main.selfRefreshed = t0
	// A failing node still counts: the single refresh pings it, and its
	// eviction makes room.
	for _, e := range n.main.buckets[2].nodes[:2] {
		e.fails = 1
	}
	_, _ = n.Drain()
	if refreshSends(t, n, t0.Add(time.Second)); len(n.lookups) != 0 {
		t.Fatal("a full bucket with failing nodes got a fill lookup")
	}
	n.main.buckets[2].nodes = n.main.buckets[2].nodes[2:] // evicted
	if refreshSends(t, n, t0.Add(2*time.Second)); len(n.lookups) != 1 || commonPrefix(n.cfg.ID, n.lookups[0].target) != 2 {
		t.Fatal("a bucket with room after evictions got no fill lookup")
	}
}

func TestQuerierVerifiedOnce(t *testing.T) {
	r := rng(161)
	n := New(Config{ID: outsiderID(r), Rand: rng(162)})
	from := netip.MustParseAddrPort("9.9.9.9:6881")
	id := outsiderID(r)
	for range 3 {
		query(t, n, from, krpc.Msg{Q: "ping", A: krpc.Args{ID: id}})
	}
	if n.verifying() != 1 {
		t.Fatalf("%d verification pings to a querier that queried 3 times, want 1", n.verifying())
	}
	// The table takes one identity per IP, so other ports are the same querier.
	for p := range 3 {
		query(t, n, netip.AddrPortFrom(from.Addr(), uint16(7000+p)), krpc.Msg{Q: "ping", A: krpc.Args{ID: id}})
	}
	if n.verifying() != 1 {
		t.Fatalf("%d verification pings to one IP on several ports, want 1", n.verifying())
	}
}

func TestRefreshReplySkipsOtherFamily(t *testing.T) {
	r := rng(181)
	n := New(Config{ID: outsiderID(r), Rand: rng(182), Unrestricted: true})
	v6 := krpc.NodeInfo{ID: n.main.randomIDInBucket(30, r), Addr: netip.MustParseAddrPort("[2001:db8::1]:6881")}
	v4 := krpc.NodeInfo{ID: n.main.randomIDInBucket(31, r), Addr: addr(900)}
	n.refreshReply(t0, addr(1), &krpc.Msg{R: krpc.Return{Nodes6: []krpc.NodeInfo{v6}, Nodes: []krpc.NodeInfo{v4}}})
	if sends, _ := n.Drain(); len(sends) != 1 || sends[0].To != v4.Addr {
		t.Fatalf("%d sends, want one ping, to the referral of the responder's family", len(sends))
	}
}

// A lookup referral listed as an IPv4-mapped IPv6 address is the IPv4 node
// it maps: queried at the unmapped address, so its reply, which arrives
// unmapped, is matched. A referral of the other family is out of the
// socket's reach and skipped.
func TestLookupReferralAddresses(t *testing.T) {
	r := rng(201)
	n := New(Config{ID: outsiderID(r), Rand: rng(202), Unrestricted: true, Alpha: 1})
	seed := krpc.NodeInfo{ID: outsiderID(r), Addr: addr(1)}
	if _, err := n.Rejoin(t0, []krpc.NodeInfo{seed}); err != nil {
		t.Fatal(err)
	}
	l := n.lookups[0]
	_, _ = n.Drain()
	v4 := addr(2)
	mapped := krpc.NodeInfo{ID: outsiderID(r), Addr: netip.AddrPortFrom(netip.AddrFrom16(v4.Addr().As16()), v4.Port())}
	v6 := krpc.NodeInfo{ID: outsiderID(r), Addr: netip.MustParseAddrPort("[2001:db8::7]:6881")}
	n.lookupReply(t0, l, seed.Addr, &krpc.Msg{Y: krpc.Response, R: krpc.Return{ID: seed.ID, Nodes6: []krpc.NodeInfo{mapped, v6}}})
	if c := l.byAddr(v6.Addr); c != nil {
		t.Fatal("an IPv6 referral was taken by an IPv4 node's lookup")
	}
	c := l.byAddr(v4)
	if c == nil {
		t.Fatal("the IPv4-mapped referral wasn't taken at its unmapped address")
	}
	sends, _ := n.Drain() // lookupReply stepped the lookup: Alpha 1, the referral next
	var q krpc.Msg
	for _, s := range sends {
		if s.To == v4 {
			if err := krpc.Unmarshal(s.Data, &q); err != nil {
				t.Fatal(err)
			}
		}
	}
	if q.T == nil {
		t.Fatal("the mapped referral wasn't queried at its unmapped address")
	}
	reply := krpc.Msg{T: q.T, Y: krpc.Response, R: krpc.Return{ID: mapped.ID}}
	n.HandlePacket(t0, v4, krpc.AppendMarshal(nil, &reply))
	if c.state != responded {
		t.Fatal("the mapped referral's reply was dropped")
	}
}

// A seed given IPv4-mapped, as from net.UDPAddr's AddrPort on a 16-byte
// IPv4 address, is queried at its unmapped address, so its reply is matched.
func TestLookupSeedUnmapped(t *testing.T) {
	r := rng(211)
	n := New(Config{ID: outsiderID(r), Rand: rng(212), Unrestricted: true})
	v4 := addr(3)
	mapped := netip.AddrPortFrom(netip.AddrFrom16(v4.Addr().As16()), v4.Port())
	if _, err := n.Bootstrap(t0, []netip.AddrPort{mapped}); err != nil {
		t.Fatal(err)
	}
	l := n.lookups[0] // finishes, and leaves n.lookups, once its only seed answers
	sends, _ := n.Drain()
	if len(sends) != 1 || sends[0].To != v4 {
		t.Fatalf("%d sends, want the seed queried at its unmapped address", len(sends))
	}
	var q krpc.Msg
	if err := krpc.Unmarshal(sends[0].Data, &q); err != nil {
		t.Fatal(err)
	}
	reply := krpc.Msg{T: q.T, Y: krpc.Response, R: krpc.Return{ID: outsiderID(r)}}
	n.HandlePacket(t0, v4, krpc.AppendMarshal(nil, &reply))
	if c := l.byAddr(v4); c == nil || c.state != responded {
		t.Fatal("the seed's reply wasn't matched")
	}
}

// Knows takes an IPv4-mapped address as the plain one an entry was heard
// at, as HandlePacket unmaps a sender's.
func TestKnowsNormalizesAddress(t *testing.T) {
	r := rng(221)
	n := New(Config{ID: outsiderID(r), Rand: rng(222), Unrestricted: true})
	v4 := addr(5)
	n.main.heard(outsiderID(r), v4, t0, 0)
	if !n.Knows(netip.AddrPortFrom(netip.AddrFrom16(v4.Addr().As16()), v4.Port())) {
		t.Fatal("Knows didn't recognize a known node's IPv4-mapped address")
	}
}

// A query sent to a known node's IPv4-mapped address goes, and is recorded,
// at the plain address, so its reply matches and it isn't counted failed.
func TestSendUnmapsAddress(t *testing.T) {
	r := rng(241)
	n := New(Config{ID: outsiderID(r), Rand: rng(242), Unrestricted: true})
	v4 := addr(6)
	id := outsiderID(r)
	n.main.heard(id, v4, t0, 0)
	mapped := netip.AddrPortFrom(netip.AddrFrom16(v4.Addr().As16()), v4.Port())
	n.send(t0, mapped, "ping", krpc.Args{}, &txn{kind: txPing})
	sends, _ := n.Drain()
	if len(sends) != 1 || sends[0].To != v4 {
		t.Fatal("a query to a mapped address wasn't sent to the plain one")
	}
	var q krpc.Msg
	if err := krpc.Unmarshal(sends[0].Data, &q); err != nil {
		t.Fatal(err)
	}
	reply := krpc.Msg{T: q.T, Y: krpc.Response, R: krpc.Return{ID: id}}
	n.HandlePacket(t0, v4, krpc.AppendMarshal(nil, &reply))
	if len(n.txns) != 0 {
		t.Fatal("the reply from the plain address didn't match the query")
	}
}

// idInSlot is an ID in bucket b whose next three bits (libtorrent's prefix
// slot for a bucket of 8) are s.
func idInSlot(tb *table, b, s int, r *rand.Rand) krpc.NodeID {
	id := tb.randomIDInBucket(b, r)
	for j := range 3 {
		p := b + 1 + j
		bit := byte(0x80) >> (p % 8)
		if s>>(2-j)&1 == 1 {
			id[p/8] |= bit
		} else {
			id[p/8] &^= bit
		}
	}
	return id
}

// A full bucket takes a newcomer as libtorrent's replace_node_impl does:
// into a prefix slot no node holds, in place of the worst node of a slot
// holding more than one; into a held slot only in place of a worse node
// (unverified where it's verified, or slower). A node displaced is dropped,
// and an unverified newcomer never displaces a verified node.
func TestFullBucketReplacement(t *testing.T) {
	r := rng(251)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	// Slots 0-6 one node each, 20 ms; slot 0 a second node, slower, 90 ms.
	for s := range 7 {
		tb.heard(idInSlot(tb, 0, s, r), addr(s+1), t0, 20*time.Millisecond)
	}
	slow := idInSlot(tb, 0, 0, r)
	tb.heard(slow, addr(20), t0, 90*time.Millisecond)
	if len(tb.buckets[0].nodes) != 8 {
		t.Fatal("bucket 0 isn't full")
	}
	// Slot 7 is empty: a newcomer there replaces the worst of slot 0.
	fresh := idInSlot(tb, 0, 7, r)
	tb.heard(fresh, addr(30), t0, 200*time.Millisecond)
	if tb.get(fresh) == nil || tb.get(slow) != nil {
		t.Fatal("a newcomer in an empty slot didn't replace the worst of a crowded one")
	}
	if len(tb.buckets[0].cache) != 0 {
		t.Fatal("the displaced node was cached, not dropped as libtorrent drops it")
	}
	// Slot 3 is held at 20 ms: a slower newcomer waits, a faster one replaces.
	slower := idInSlot(tb, 0, 3, r)
	tb.heard(slower, addr(40), t0, 50*time.Millisecond)
	if tb.get(slower) != nil {
		t.Fatal("a slower newcomer displaced a faster node in its slot")
	}
	faster := idInSlot(tb, 0, 3, r)
	tb.heard(faster, addr(41), t0, 5*time.Millisecond)
	if tb.get(faster) == nil {
		t.Fatal("a faster newcomer didn't displace the slower node in its slot")
	}
}

// An entry's round trip averages as libtorrent's update_rtt: two thirds the
// old, a third the new; an untimed answer leaves it.
func TestEntryRTT(t *testing.T) {
	r := rng(261)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	id := outsiderID(r)
	tb.heard(id, addr(1), t0, 90*time.Millisecond)
	tb.heard(id, addr(1), t0, 30*time.Millisecond)
	if e := tb.get(id); e.rtt != 70*time.Millisecond {
		t.Fatalf("rtt %v, want 70ms", e.rtt)
	}
	tb.heard(id, addr(1), t0, 0)
	if e := tb.get(id); e.rtt != 70*time.Millisecond {
		t.Fatalf("an untimed answer changed rtt to %v", e.rtt)
	}
	// A clock stepping back mustn't make a newcomer look fastest of all.
	neg := outsiderID(r)
	tb.heard(neg, addr(2), t0, -time.Second)
	if e := tb.get(neg); e.rtt != 0 {
		t.Fatalf("a negative first round trip was kept: %v", e.rtt)
	}
}

func TestWorseOrdering(t *testing.T) {
	fastUnverified := &entry{rtt: time.Millisecond}
	slowVerified := &entry{rtt: time.Second, verified: true}
	untimed := &entry{verified: true}
	if !worse(fastUnverified, slowVerified) || worse(slowVerified, fastUnverified) {
		t.Fatal("verification didn't come before round trip")
	}
	if !worse(untimed, slowVerified) {
		t.Fatal("an untimed node wasn't worse than a timed one")
	}
}

// An entry that moves takes the new address's BEP 42 standing, and its old
// round trip goes.
func TestMoveResetsVerification(t *testing.T) {
	r := rng(271)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	a := netip.MustParseAddrPort("9.9.9.9:6881")
	id := krpc.SecureID(a.Addr(), outsiderID(r))
	tb.heard(id, a, t0, 40*time.Millisecond)
	if e := tb.get(id); !e.verified {
		t.Fatal("a BEP 42 ID wasn't verified at its address")
	}
	tb.failed(a, 5)
	tb.heard(id, netip.MustParseAddrPort("8.8.8.8:6881"), t0, 0)
	if e := tb.get(id); e.verified || e.rtt != 0 {
		t.Fatalf("after a move: verified %v, rtt %v; want false, 0", e.verified, e.rtt)
	}
}

// Filling an empty slot doesn't let an unverified newcomer displace a
// verified node.
func TestUnverifiedNeverDisplacesVerified(t *testing.T) {
	r := rng(281)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	for s := range 7 {
		tb.heard(idInSlot(tb, 0, s, r), addr(s+1), t0, 20*time.Millisecond)
	}
	tb.heard(idInSlot(tb, 0, 0, r), addr(20), t0, 90*time.Millisecond)
	for _, e := range tb.buckets[0].nodes {
		e.verified = true
	}
	fresh := idInSlot(tb, 0, 7, r)
	tb.heard(fresh, addr(30), t0, time.Millisecond)
	if tb.get(fresh) != nil {
		t.Fatal("an unverified newcomer displaced a verified node to fill an empty slot")
	}
}

// A cached node answering again competes with its averaged round trip, not
// one sample.
func TestCachedNodeKeepsRTT(t *testing.T) {
	r := rng(291)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	for s := range 8 {
		tb.heard(idInSlot(tb, 0, s, r), addr(s+1), t0, 30*time.Millisecond)
	}
	c := idInSlot(tb, 0, 3, r)
	tb.buckets[0].cache = []*entry{{id: c, addr: addr(40), rtt: 90 * time.Millisecond}}
	tb.heard(c, addr(40), t0, 10*time.Millisecond) // averages to 63 ms, slower than 30
	if tb.get(c) != nil {
		t.Fatal("one fast sample let a slow cached node displace a faster one")
	}
}

// A cached node admitted any way leaves no stale copy behind, and eviction
// never promotes the node it evicts nor a second entry for a live ID.
func TestCacheCopiesAndPromotion(t *testing.T) {
	r := rng(301)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	x := tb.randomIDInBucket(0, r)
	tb.buckets[0].cache = []*entry{{id: x, addr: addr(9), rtt: 90 * time.Millisecond}}
	tb.heard(x, addr(9), t0, 30*time.Millisecond) // room: admitted directly
	if len(tb.buckets[0].cache) != 0 {
		t.Fatal("a cached node admitted to a bucket with room left its copy cached")
	}
	// x is live; a stale cache copy of it at another address must not be
	// promoted when another node is evicted.
	y := tb.randomIDInBucket(0, r)
	tb.heard(y, addr(10), t0, 0)
	tb.buckets[0].cache = []*entry{{id: x, addr: addr(11)}, {id: y, addr: addr(10)}}
	if p := tb.failed(addr(10), 1); p != nil {
		t.Fatalf("eviction promoted %v: the evicted node or a live ID's copy", p.addr)
	}
	if tb.get(y) != nil || len(tb.buckets[0].nodes) != 1 || tb.get(x).addr != addr(9) {
		t.Fatal("eviction didn't leave just x, at its own address")
	}
	if len(tb.buckets[0].cache) != 0 {
		t.Fatal("stale copies (the evicted node's, a live ID's) stayed cached")
	}

	// Admitted in place of a failing node, a cached node leaves no copy.
	full := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	for s := range 8 {
		full.heard(idInSlot(full, 0, s, r), addr(100+s), t0, 0)
	}
	full.failed(addr(100), 5)
	z := idInSlot(full, 0, 0, r)
	full.buckets[0].cache = []*entry{{id: z, addr: addr(120)}}
	full.heard(z, addr(120), t0, 0)
	if full.get(z) == nil || len(full.buckets[0].cache) != 0 {
		t.Fatal("a cached node admitted in place of a failing one left its copy cached")
	}
}

// An unverified newcomer doesn't take a failing verified node's place.
func TestUnverifiedNeverReplacesFailingVerified(t *testing.T) {
	r := rng(311)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	for s := range 8 {
		tb.heard(idInSlot(tb, 0, s, r), addr(s+1), t0, 0)
	}
	for _, e := range tb.buckets[0].nodes {
		e.verified = true
	}
	tb.failed(addr(1), 5)
	fresh := idInSlot(tb, 0, 3, r)
	tb.heard(fresh, addr(30), t0, 0)
	if tb.get(fresh) != nil {
		t.Fatal("an unverified newcomer replaced a verified node that missed one reply")
	}
}

// Eviction keeps a cache entry that's only inadmissible for now.
func TestEvictionKeepsTemporarilyInadmissible(t *testing.T) {
	r := rng(321)
	tb := newTable(outsiderID(r), 8, false, func(krpc.NodeID, netip.Addr) bool { return true })
	a := netip.MustParseAddrPort("9.1.1.1:6881")
	b := netip.MustParseAddrPort("9.2.2.2:6881")
	x := tb.randomIDInBucket(0, r)
	other := tb.randomIDInBucket(1, r)
	tb.heard(x, a, t0, 0)
	tb.heard(other, b, t0, 0)
	// Cached: one at other's IP (inadmissible while other lives), none else.
	blocked := &entry{id: tb.randomIDInBucket(0, r), addr: netip.AddrPortFrom(b.Addr(), 7000)}
	tb.buckets[0].cache = []*entry{blocked}
	tb.failed(a, 1)
	if len(tb.buckets[0].cache) != 1 || tb.buckets[0].cache[0] != blocked {
		t.Fatal("eviction dropped a cache entry that was only inadmissible for now")
	}
}

// The per-/24 limits are judged against the bucket as it would be: a faster
// newcomer from a /24 at its limit takes the place of a node from that /24
// in its slot, but not of a node from another /24, which would exceed it.
func TestReplacementWithinPrefixLimits(t *testing.T) {
	r := rng(331)
	tb := newTable(outsiderID(r), 8, false, func(krpc.NodeID, netip.Addr) bool { return true })
	at := func(c, d byte) netip.AddrPort { return netip.AddrPortFrom(netip.AddrFrom4([4]byte{9, c, 0, d}), 6881) }
	// Slot 0: two nodes from 9.1.0.0/24 (the bucket's limit), one slow.
	slow := idInSlot(tb, 0, 0, r)
	tb.heard(idInSlot(tb, 0, 0, r), at(1, 1), t0, 20*time.Millisecond)
	tb.heard(slow, at(1, 2), t0, 90*time.Millisecond)
	// Slots 1-6 from other /24s; slot 7 left empty.
	for s := 1; s < 7; s++ {
		tb.heard(idInSlot(tb, 0, s, r), at(byte(10+s), 1), t0, 20*time.Millisecond)
	}
	if len(tb.buckets[0].nodes) != 8 {
		t.Fatal("bucket 0 isn't full")
	}
	fast := idInSlot(tb, 0, 0, r)
	tb.heard(fast, at(1, 3), t0, 5*time.Millisecond)
	if tb.get(fast) == nil || tb.get(slow) != nil {
		t.Fatal("a faster node from a /24 at its limit didn't replace the slow one from it")
	}
	// Control: slot 0 holds two from 9.1.0.0/24; slot 1 two from other
	// /24s, one slowest of all. A newcomer from 9.1.0.0/24 in the empty
	// slot 7 would displace that slowest node, making three from the /24.
	ctl := newTable(outsiderID(r), 8, false, func(krpc.NodeID, netip.Addr) bool { return true })
	ctl.heard(idInSlot(ctl, 0, 0, r), at(1, 1), t0, 20*time.Millisecond)
	ctl.heard(idInSlot(ctl, 0, 0, r), at(1, 2), t0, 20*time.Millisecond)
	ctl.heard(idInSlot(ctl, 0, 1, r), at(21, 1), t0, 20*time.Millisecond)
	ctl.heard(idInSlot(ctl, 0, 1, r), at(22, 1), t0, 200*time.Millisecond)
	for s := 2; s < 6; s++ {
		ctl.heard(idInSlot(ctl, 0, s, r), at(byte(30+s), 1), t0, 20*time.Millisecond)
	}
	if len(ctl.buckets[0].nodes) != 8 {
		t.Fatal("the control's bucket 0 isn't full")
	}
	extra := idInSlot(ctl, 0, 7, r)
	ctl.heard(extra, at(1, 4), t0, time.Millisecond)
	if ctl.get(extra) != nil {
		t.Fatal("a replacement exceeded the bucket's per-/24 limit")
	}
}

// Rebound drops the contacts' round trips with the node's own: they were
// measured on the old network.
func TestReboundForgetsEntryRTTs(t *testing.T) {
	r := rng(341)
	n := New(Config{ID: outsiderID(r), Rand: rng(342), Unrestricted: true})
	id := outsiderID(r)
	n.main.heard(id, addr(1), t0, 40*time.Millisecond)
	b := n.main.bucketFor(id)
	b.cache = append(b.cache, &entry{id: outsiderID(r), addr: addr(2), rtt: 50 * time.Millisecond})
	n.Rebound(t0)
	if n.main.get(id).rtt != 0 || b.cache[0].rtt != 0 {
		t.Fatal("Rebound kept round trips from the old network")
	}
}

// An unverified querier isn't pinged for a place only a failing verified
// node would free: heard wouldn't let it take that place.
func TestWantsVerifyMatchesVerifiedGuard(t *testing.T) {
	r := rng(351)
	tb := newTable(outsiderID(r), 8, true, func(krpc.NodeID, netip.Addr) bool { return true })
	for s := range 8 {
		tb.heard(idInSlot(tb, 0, s, r), addr(s+1), t0, 0)
	}
	for _, e := range tb.buckets[0].nodes {
		e.verified = true
	}
	tb.failed(addr(1), 5)
	if tb.wantsVerify(idInSlot(tb, 0, 2, r), addr(40)) {
		t.Fatal("an unverified querier was to be pinged for a verified node's place")
	}
	tb.buckets[0].nodes[1].verified = false
	tb.failed(tb.buckets[0].nodes[1].addr, 5)
	if !tb.wantsVerify(idInSlot(tb, 0, 2, r), addr(41)) {
		t.Fatal("an unverified querier wasn't to be pinged for an unverified failing node's place")
	}
}

// A cached contact answering while its /24 is at the limit keeps the new
// sample in its cached copy, so its average doesn't go stale.
func TestCachedCopyKeepsSampleWhenBlocked(t *testing.T) {
	r := rng(361)
	tb := newTable(outsiderID(r), 8, false, func(krpc.NodeID, netip.Addr) bool { return true })
	at := func(c, d byte) netip.AddrPort { return netip.AddrPortFrom(netip.AddrFrom4([4]byte{9, c, 0, d}), 6881) }
	tb.heard(idInSlot(tb, 0, 0, r), at(1, 1), t0, 20*time.Millisecond)
	tb.heard(idInSlot(tb, 0, 1, r), at(1, 2), t0, 20*time.Millisecond)
	for s := 2; s < 8; s++ {
		tb.heard(idInSlot(tb, 0, s, r), at(byte(10+s), 1), t0, 10*time.Millisecond)
	}
	c := idInSlot(tb, 0, 5, r)
	tb.buckets[0].cache = []*entry{{id: c, addr: at(1, 3), rtt: 90 * time.Millisecond}}
	tb.heard(c, at(1, 3), t0, 30*time.Millisecond) // /24 at its limit: not admitted
	if tb.get(c) != nil {
		t.Fatal("a third node from a /24 at its limit was admitted")
	}
	if got := tb.buckets[0].cache[0].rtt; got != 70*time.Millisecond {
		t.Fatalf("the cached copy's rtt is %v, want 70ms with the new sample", got)
	}
}
