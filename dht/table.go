package dht

import (
	"math"
	"math/bits"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/getlantern/warren/krpc"
)

const (
	maxPerIPPrefixBucket = 2
	maxPerIPPrefixTable  = 8
)

type entry struct {
	id       krpc.NodeID
	addr     netip.AddrPort
	lastResp time.Time
	lastPing time.Time
	// lastQueried is when maintenance last refreshed through this entry.
	lastQueried time.Time
	fails       int
	// rtt is the entry's round trip, averaged as libtorrent's update_rtt
	// (two thirds the old, a third the new), or 0 if none was timed;
	// verified is whether its ID satisfies BEP 42 for its address.
	rtt      time.Duration
	verified bool
}

type bucket struct {
	nodes []*entry
	cache []*entry
	// filled is when maintenance last looked up in the bucket to fill it.
	filled time.Time
}

// table is a Kademlia routing table with libtorrent-style IP restrictions:
// one identity per IP, and bounded identities per /24 (or /64) per bucket and
// per table.
type table struct {
	self         krpc.NodeID
	k            int
	accept       func(krpc.NodeID, netip.Addr) bool
	unrestricted bool
	buckets      [160]bucket
	// byIP indexes live entries by IP, or by full address when unrestricted.
	byIP   map[netip.AddrPort]*entry
	prefix map[ipPrefix]int
	// selfRefreshed is when maintenance last looked up toward our own ID,
	// and selfDue asks for that lookup next (after a partition).
	selfRefreshed time.Time
	selfDue       bool
	// partitioned is when a partition was last suspected: for an interval
	// after, a bucket not filled since gets a fill lookup however full.
	partitioned time.Time
}

func newTable(self krpc.NodeID, k int, unrestricted bool, accept func(krpc.NodeID, netip.Addr) bool) *table {
	return &table{self: self, k: k, accept: accept, unrestricted: unrestricted, byIP: map[netip.AddrPort]*entry{}, prefix: map[ipPrefix]int{}}
}

func (t *table) key(a netip.AddrPort) netip.AddrPort {
	ip := a.Addr().Unmap()
	if t.unrestricted {
		return netip.AddrPortFrom(ip, a.Port())
	}
	return netip.AddrPortFrom(ip, 0)
}

type ipPrefix struct {
	v6 bool
	b  [8]byte
}

func prefixOf(a netip.Addr) ipPrefix {
	a = a.Unmap()
	var p ipPrefix
	if a.Is4() {
		b := a.As4()
		copy(p.b[:3], b[:3])
		return p
	}
	b := a.As16()
	p.v6 = true
	copy(p.b[:], b[:8])
	return p
}

func distance(a, b krpc.NodeID) (d krpc.NodeID) {
	for i := range a {
		d[i] = a[i] ^ b[i]
	}
	return d
}

func commonPrefix(a, b krpc.NodeID) int {
	for i := range a {
		if x := a[i] ^ b[i]; x != 0 {
			return i*8 + bits.LeadingZeros8(x)
		}
	}
	return 160
}

func (t *table) bucketFor(id krpc.NodeID) *bucket {
	return &t.buckets[min(commonPrefix(t.self, id), 159)]
}

func (t *table) get(id krpc.NodeID) *entry {
	for _, e := range t.bucketFor(id).nodes {
		if e.id == id {
			return e
		}
	}
	return nil
}

// admissible reports whether id at addr may join bucket b. skip, if set, is
// an entry moving to addr: it is left out of the bucket's prefix count (the
// caller has already unindexed it).
func (t *table) admissible(id krpc.NodeID, addr netip.AddrPort, b *bucket, skip *entry) bool {
	ip := addr.Addr().Unmap()
	if id == t.self || !t.accept(id, ip) || t.byIP[t.key(addr)] != nil {
		return false
	}
	if t.unrestricted {
		return true
	}
	p := prefixOf(ip)
	if t.prefix[p] >= maxPerIPPrefixTable {
		return false
	}
	n := 0
	for _, e := range b.nodes {
		if e != skip && prefixOf(e.addr.Addr()) == p {
			n++
		}
	}
	return n < maxPerIPPrefixBucket
}

func (t *table) index(e *entry) {
	t.byIP[t.key(e.addr)] = e
	t.prefix[prefixOf(e.addr.Addr())]++
}

func (t *table) unindex(e *entry) {
	delete(t.byIP, t.key(e.addr))
	p := prefixOf(e.addr.Addr())
	if t.prefix[p]--; t.prefix[p] <= 0 {
		delete(t.prefix, p)
	}
}

// heard records an authenticated response from id at addr, rtt after the
// query (0 if not timed). A live entry never silently moves to a new
// address; a failing one may.
func (t *table) heard(id krpc.NodeID, addr netip.AddrPort, now time.Time, rtt time.Duration) {
	b := t.bucketFor(id)
	if e := t.get(id); e != nil {
		if e.addr != addr {
			if e.fails == 0 {
				return
			}
			// A move is a new admission: the new address must pass the same
			// BEP 42, occupancy and prefix checks a newcomer would.
			t.unindex(e)
			if !t.admissible(id, addr, b, e) {
				t.index(e)
				return
			}
			// Verification and round trip were the old address's.
			e.addr, e.verified, e.rtt = addr, krpc.IsSecureID(addr.Addr(), id), 0
			t.index(e)
		}
		e.lastResp, e.fails = now, 0
		e.sawRTT(rtt)
		return
	}
	ip := addr.Addr().Unmap()
	if id == t.self || !t.accept(id, ip) || t.byIP[t.key(addr)] != nil {
		return
	}
	// The prefix limits are judged against the bucket as it would be: a
	// newcomer may take the place of a node from its own /24 at the limit.
	fits := t.admissible(id, addr, b, nil)
	e := &entry{id: id, addr: addr, lastResp: now, verified: krpc.IsSecureID(addr.Addr(), id)}
	// A cached node answering again keeps its averaged round trip, so one
	// sample doesn't decide a displacement.
	if i := slices.IndexFunc(b.cache, func(c *entry) bool { return c.id == id && c.addr == addr }); i >= 0 {
		e.rtt = b.cache[i].rtt
	}
	e.sawRTT(rtt)
	// Its cached copy, if any, is superseded however it gets in.
	admit := func(i int) {
		b.cache = slices.DeleteFunc(b.cache, func(c *entry) bool { return c.id == id })
		if i < 0 {
			b.nodes = append(b.nodes, e)
		} else {
			t.unindex(b.nodes[i])
			b.nodes[i] = e
		}
		t.index(e)
	}
	if len(b.nodes) < t.k {
		if fits {
			admit(-1)
		}
		return
	}
	worst := -1
	for i, old := range b.nodes {
		if !e.verified && old.verified {
			continue // as displace: unverified IDs are free to choose
		}
		if !t.fitsReplacing(addr, b, old) {
			continue
		}
		if old.fails > 0 && (worst < 0 || old.fails > b.nodes[worst].fails) {
			worst = i
		}
	}
	if worst >= 0 {
		admit(worst)
		return
	}
	if i := t.displace(b, e); i >= 0 && t.fitsReplacing(addr, b, b.nodes[i]) {
		admit(i) // the displaced node is dropped, as libtorrent drops it
		return
	}
	if fits {
		t.cacheAdd(b, e)
	} else if i := slices.IndexFunc(b.cache, func(c *entry) bool { return c.id == id && c.addr == addr }); i >= 0 {
		// Not admitted for now, but its cached copy keeps the sample.
		b.cache[i].rtt, b.cache[i].lastResp = e.rtt, now
	}
}

// fitsReplacing reports whether a node at addr keeps within the per-/24
// limits in place of old in bucket b: old's place in both counts is freed.
func (t *table) fitsReplacing(addr netip.AddrPort, b *bucket, old *entry) bool {
	if t.unrestricted {
		return true
	}
	p := prefixOf(addr.Addr().Unmap())
	tp := t.prefix[p]
	if prefixOf(old.addr.Addr()) == p {
		tp--
	}
	if tp >= maxPerIPPrefixTable {
		return false
	}
	n := 0
	for _, e := range b.nodes {
		if e != old && prefixOf(e.addr.Addr()) == p {
			n++
		}
	}
	return n < maxPerIPPrefixBucket
}

// displace is the node in full bucket b that newcomer e should take the
// place of, or -1, as libtorrent's replace_node_impl picks it: the bucket's
// IDs are spread over prefix slots (classify_prefix); a newcomer in a slot
// no node holds replaces the worst node of a slot holding more than one, so
// the bucket covers its range, and one in a held slot replaces that slot's
// worst only if it's better (BEP 42 verified, then a lower round trip).
func (t *table) displace(b *bucket, e *entry) int {
	i := min(commonPrefix(t.self, e.id), 159)
	nb := bits.Len(uint(t.k)) - 1 // log2 of k, a power of two
	if nb == 0 || 1<<nb != t.k {
		return -1
	}
	slot := func(id krpc.NodeID) int {
		s := 0
		for j := range nb {
			p := i + 1 + j // past the bit that defines the bucket
			if p < 160 {
				s |= int(id[p/8]>>(7-p%8)&1) << (nb - 1 - j)
			}
		}
		return s
	}
	count := make([]int, t.k)
	for _, n := range b.nodes {
		count[slot(n.id)]++
	}
	es := slot(e.id)
	worst := -1
	for j, n := range b.nodes {
		ns := slot(n.id)
		if (count[es] > 0 && ns == es) || (count[es] == 0 && count[ns] > 1) {
			if worst < 0 || worse(n, b.nodes[worst]) {
				worst = j
			}
		}
	}
	if worst < 0 || (count[es] > 0 && !worse(b.nodes[worst], e)) {
		return -1
	}
	// However it would spread the bucket, an unverified newcomer never
	// displaces a verified node: unverified IDs are free to choose.
	if !e.verified && b.nodes[worst].verified {
		return -1
	}
	return worst
}

// worse is libtorrent's node_entry ordering, reversed: a is worse than b if
// unverified where b is verified, else if its round trip is longer (one
// never timed is longest).
func worse(a, b *entry) bool {
	if a.verified != b.verified {
		return b.verified
	}
	rt := func(e *entry) time.Duration {
		if e.rtt == 0 {
			return time.Duration(math.MaxInt64)
		}
		return e.rtt
	}
	return rt(a) > rt(b)
}

func (e *entry) sawRTT(rtt time.Duration) {
	switch {
	case rtt <= 0:
	case e.rtt == 0:
		e.rtt = rtt
	default:
		e.rtt = e.rtt*2/3 + rtt/3
	}
}

func (t *table) cacheAdd(b *bucket, e *entry) {
	id := e.id
	b.cache = slices.DeleteFunc(b.cache, func(c *entry) bool { return c.id == id })
	if len(b.cache) >= t.k {
		b.cache = b.cache[1:]
	}
	b.cache = append(b.cache, e)
}

// failed counts a timeout. Past threshold the entry is dropped and the most
// recently heard cache entry promoted; the caller should ping it.
func (t *table) failed(addr netip.AddrPort, threshold int) (promoted *entry) {
	e := t.byIP[t.key(addr)]
	if e == nil || e.addr != addr {
		return nil
	}
	if e.fails++; e.fails < threshold {
		return nil
	}
	b := t.bucketFor(e.id)
	b.nodes = slices.DeleteFunc(b.nodes, func(x *entry) bool { return x == e })
	t.unindex(e)
	// Never the node just evicted, nor a second entry for a live ID: those
	// copies are stale and go. One inadmissible for now (an IP or prefix
	// limit) stays for later.
	b.cache = slices.DeleteFunc(b.cache, func(c *entry) bool { return c.id == e.id || t.get(c.id) != nil })
	for i := len(b.cache) - 1; i >= 0; i-- {
		if c := b.cache[i]; t.admissible(c.id, c.addr, b, nil) {
			b.cache = slices.Delete(b.cache, i, i+1)
			c.fails = 0
			b.nodes = append(b.nodes, c)
			t.index(c)
			return c
		}
	}
	return nil
}

// wantsVerify reports whether pinging an unknown querier could change the
// table: it must be admissible and its bucket must have room or a failing
// entry. Verifying anything else would only churn the replacement cache, and
// two nodes in each other's caches would ping each other forever.
func (t *table) wantsVerify(id krpc.NodeID, addr netip.AddrPort) bool {
	if t.get(id) != nil {
		return false
	}
	b := t.bucketFor(id)
	if !t.admissible(id, addr, b, nil) {
		return false
	}
	if len(b.nodes) < t.k {
		return true
	}
	verified := krpc.IsSecureID(addr.Addr(), id)
	for _, e := range b.nodes {
		// heard won't let an unverified node take a verified one's place.
		if e.fails > 0 && (verified || !e.verified) {
			return true
		}
	}
	return false
}

// forgetRTTs drops every live and cached entry's round trip, measured on a
// network the node has left.
func (t *table) forgetRTTs() {
	for i := range t.buckets {
		for _, e := range t.buckets[i].nodes {
			e.rtt = 0
		}
		for _, e := range t.buckets[i].cache {
			e.rtt = 0
		}
	}
}

func (t *table) contains(addr netip.AddrPort) bool {
	// Entries hold addresses as HandlePacket gives them: unmapped.
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	e := t.byIP[t.key(addr)]
	return e != nil && e.addr == addr
}

// closest returns the n entries nearest target, nearest first. For n
// less than the table (lookups and answers ask for K to 4K) it keeps the
// best n seen in order as it scans, rather than sorting the whole table;
// for all of it, it sorts.
func (t *table) closest(target krpc.NodeID, n int) []krpc.NodeInfo {
	type item struct {
		d krpc.NodeID
		e *entry
	}
	if n <= 0 {
		return []krpc.NodeInfo{}
	}
	cmp := func(a, b item) int { return compareID(a.d, b.d) }
	best := make([]item, 0, min(n, t.len()))
	if n >= t.len() {
		for i := range t.buckets {
			for _, e := range t.buckets[i].nodes {
				best = append(best, item{distance(e.id, target), e})
			}
		}
		slices.SortFunc(best, cmp)
	} else {
		for i := range t.buckets {
			for _, e := range t.buckets[i].nodes {
				it := item{distance(e.id, target), e}
				if len(best) == n && cmp(it, best[n-1]) >= 0 {
					continue
				}
				j, _ := slices.BinarySearchFunc(best, it, cmp)
				if len(best) < n {
					best = append(best, item{})
				}
				copy(best[j+1:], best[j:len(best)-1])
				best[j] = it
			}
		}
	}
	best = best[:min(n, len(best))]
	out := make([]krpc.NodeInfo, 0, len(best))
	for _, it := range best {
		out = append(out, krpc.NodeInfo{ID: it.e.id, Addr: it.e.addr})
	}
	return out
}

func (t *table) len() int { return len(t.byIP) }

func (t *table) each(f func(*entry)) {
	for i := range t.buckets {
		for _, e := range t.buckets[i].nodes {
			f(e)
		}
	}
}

// refreshDepth is how many buckets a libtorrent table, splitting only a
// full last bucket, would have: up to the first whose nodes and every
// deeper bucket's number k or fewer, all of those in one last bucket.
// Maintenance looks up toward our own ID while it's shallow, and asks
// whether a bucket is full by it. One node whose ID happens to share many
// bits with ours (some nodes mimic the IDs they're queried with) would
// otherwise make the table look 122 buckets deep.
func (t *table) refreshDepth() int {
	d := t.depth()
	tail := 0
	for i := d - 1; i >= 0; i-- {
		tail += len(t.buckets[i].nodes)
		if tail > t.k {
			return min(i+2, d) // bucket i+1 holds the last k or fewer
		}
	}
	return min(1, d)
}

// depth is one past the deepest non-empty bucket: buckets beyond it are
// empty because no closer node exists, not for lack of refresh.
func (t *table) depth() int {
	for i := 159; i >= 0; i-- {
		if len(t.buckets[i].nodes) > 0 {
			return i + 1
		}
	}
	return 0
}

func (t *table) randomIDInBucket(i int, r *rand.Rand) krpc.NodeID {
	id := t.self
	for j := i; j < 160; j++ {
		bit := byte(0x80) >> (j % 8)
		switch {
		case j == i:
			id[j/8] ^= bit
		case r.IntN(2) == 1:
			id[j/8] ^= bit
		}
	}
	return id
}

// nearSelf is our own ID with its last 4 bytes random: a lookup toward it
// finds our closest nodes without querying for our ID itself, which
// libtorrent never does (make_id_secret).
func (t *table) nearSelf(r *rand.Rand) krpc.NodeID {
	id := t.self
	for i := 16; i < 20; i++ {
		id[i] = byte(r.IntN(256))
	}
	if id == t.self {
		id[19] ^= 1
	}
	return id
}

// fillDue is the first bucket short of the last, and no deeper than the
// first sparse one past libtorrent's depth, that a lookup should fill, or
// -1: within interval of a partition, one not filled since it; otherwise one
// not filled for interval with fewer than k nodes (any, while isolated). A
// failing node still counts: the single refresh pings it, and its eviction
// makes room.
func (t *table) fillDue(now time.Time, interval time.Duration, isolated bool) int {
	// Up to the first sparse bucket past libtorrent's depth: a few nodes
	// mimicking IDs near ours would otherwise stretch the refresh depth past
	// dozens of empty buckets (82 and 122 deep, live), each looked up.
	for i := range min(t.refreshDepth()-1, t.ltDepth()+2) {
		b := &t.buckets[i]
		if (!b.filled.After(t.partitioned) && now.Sub(t.partitioned) < interval) ||
			(now.Sub(b.filled) >= interval && (isolated || len(b.nodes) < t.k)) {
			return i
		}
	}
	return -1
}

// nextRefresh is the entry maintenance queries next, as libtorrent's
// routing_table::next_refresh picks it: the deepest never queried, else the
// one queried least recently, among those ok accepts.
func (t *table) nextRefresh(ok func(*entry) bool) *entry {
	var best *entry
	for i := len(t.buckets) - 1; i >= 0; i-- {
		for _, e := range t.buckets[i].nodes {
			if !ok(e) {
				continue
			}
			if e.lastQueried.IsZero() {
				return e
			}
			if best == nil || e.lastQueried.Before(best.lastQueried) {
				best = e
			}
		}
	}
	return best
}

// ltBucket is bucket i of a libtorrent table, which ends at the refresh
// depth: the last holds every deeper bucket's nodes and cache too, and
// buckets past it don't exist.
func (t *table) ltBucket(i, d int) (nodes, cache int) {
	switch {
	case i < d-1:
		return len(t.buckets[i].nodes), len(t.buckets[i].cache)
	case i == d-1:
		for j := i; j < len(t.buckets); j++ {
			nodes += len(t.buckets[j].nodes)
			cache += len(t.buckets[j].cache)
		}
	}
	return nodes, cache
}

// full reports whether bucket i of a libtorrent table is full
// (routing_table::is_full): k live nodes and k in its replacement cache.
func (t *table) full(i int) bool {
	nodes, cache := t.ltBucket(i, t.refreshDepth())
	return nodes >= t.k && cache >= t.k
}

// ltDepth is libtorrent's routing_table::depth: the index of the deepest
// bucket reached through buckets each holding at least k/2 live nodes.
func (t *table) ltDepth() int {
	d := t.refreshDepth()
	i := 0
	for i < d-1 {
		if nodes, _ := t.ltBucket(i+1, d); nodes < t.k/2 {
			break
		}
		i++
	}
	return i
}

// randomIDFrom is our own ID's first n bits (n under 160) followed by
// random ones, never our ID itself: a query for it would give us away.
func (t *table) randomIDFrom(n int, r *rand.Rand) krpc.NodeID {
	id := t.self
	for j := n; j < 160; j++ {
		if r.IntN(2) == 1 {
			id[j/8] ^= byte(0x80) >> (j % 8)
		}
	}
	if id == t.self {
		id[19] ^= 1 // the last bit is among the random ones
	}
	return id
}

func compareID(a, b krpc.NodeID) int {
	for i := range a {
		if a[i] != b[i] {
			return int(a[i]) - int(b[i])
		}
	}
	return 0
}
