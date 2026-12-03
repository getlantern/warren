package main

import (
	"crypto/sha1"
	"net/netip"
	"testing"
	"time"

	"github.com/getlantern/warren/krpc"
)

// TestTraceHits: a get's packets are rebuilt into what it sent up to the
// value: queries, the unanswered, most in flight, the first 100 ms, round
// trips, and how close its first responders were; a get that never found
// its value, and others' queries, are left out.
func TestTraceHits(t *testing.T) {
	target := krpc.NodeID(sha1.Sum([]byte("5:hello")))
	other := target
	other[0] ^= 0xFF
	near := target
	near[2] ^= 1 // 23 bits in common
	far := target
	far[0] ^= 0x08 // 4 bits
	peer := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), 6881)
	}
	query := func(tid string, tg krpc.NodeID, i int, at float64) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Query, Q: "get", A: krpc.Args{ID: other, Target: &tg}}
		return packet{true, peer(i), krpc.AppendMarshal(nil, &m), at}
	}
	reply := func(tid string, id krpc.NodeID, i int, at float64, v bool) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Response, R: krpc.Return{ID: id}}
		if v {
			m.R.V = []byte("5:hello")
		}
		return packet{false, peer(i), krpc.AppendMarshal(nil, &m), at}
	}
	pkts := []packet{
		query("a", target, 1, 0.00),
		query("b", target, 2, 0.01),
		query("c", target, 3, 0.05), // never answered
		reply("a", far, 1, 0.08, false),
		reply("b", near, 2, 0.12, false),
		query("d", target, 4, 0.13),
		reply("d", near, 4, 0.30, true), // the value
		query("e", target, 5, 0.40),     // after the value: not counted
		reply("c", far, 3, 0.95, false), // c answered after the value: rttAll only
		query("f", target, 7, 0.20),
		reply("f", far, 7, 1.16, false), // likewise, after the value
		query("x", other, 6, 0.00),      // another get, never found
		reply("x", far, 6, 0.10, false),
	}
	hs := traceHits(pkts, []krpc.NodeID{target, other}, 1, 60)
	if len(hs) != 1 {
		t.Fatalf("%d hits traced, want the one found", len(hs))
	}
	h := hs[0]
	if h.queries != 5 || h.timeouts != 2 || h.inflight != 3 || h.start != 3 {
		t.Fatalf("queries %d, unanswered %d, in flight %d, first 100 ms %d; want 5, 2, 3, 3", h.queries, h.timeouts, h.inflight, h.start)
	}
	if h.toValue < 299 || h.toValue > 301 {
		t.Fatalf("%.1f ms to the value, want 300", h.toValue)
	}
	if h.rtt < 109 || h.rtt > 111 { // 80, 110, 170: the median
		t.Fatalf("median round trip %.1f ms, want 110", h.rtt)
	}
	if h.rttAll < 169 || h.rttAll > 171 { // 80, 110, 170, 900, 960: the median
		t.Fatalf("median round trip with late replies %.1f ms, want 170", h.rttAll)
	}
	if h.prefix != 23 { // 4, 23, 23
		t.Fatalf("first responders' prefix %.0f bits, want 23", h.prefix)
	}
}

// TestTraceHitsLapseErrorsOrder: an unanswered query leaves the in-flight
// count a second after it was sent; an error reply closes a query without
// a round trip or node ID; and the first responders are the first to
// answer, whatever order they were asked in.
func TestTraceHitsLapseErrorsOrder(t *testing.T) {
	var me krpc.NodeID
	target := krpc.NodeID(sha1.Sum([]byte("5:hello")))
	near := target
	near[2] ^= 1 // 23 bits
	far := target
	far[0] ^= 0x08 // 4 bits
	peer := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 1, byte(i)}), 6881)
	}
	query := func(tid string, i int, at float64) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Query, Q: "get", A: krpc.Args{ID: me, Target: &target}}
		return packet{true, peer(i), krpc.AppendMarshal(nil, &m), at}
	}
	reply := func(tid string, id krpc.NodeID, i int, at float64, v bool) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Response, R: krpc.Return{ID: id}}
		if v {
			m.R.V = []byte("5:hello")
		}
		return packet{false, peer(i), krpc.AppendMarshal(nil, &m), at}
	}
	fail := func(tid string, i int, at float64) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Err, E: &krpc.Error{Code: 203, Msg: "no"}}
		return packet{false, peer(i), krpc.AppendMarshal(nil, &m), at}
	}
	pkts := []packet{
		query("a", 1, 0.0),  // never answered: in flight until 1.0
		query("b", 2, 0.1),  // far, answers late
		query("h", 6, 0.15), // far, answers late
		query("c", 3, 0.2),  // an error
		query("d", 4, 0.3),  // near, answers first
		query("g", 7, 0.35), // near, answers second
		fail("c", 3, 0.4),
		reply("d", near, 4, 0.5, false),
		reply("g", near, 7, 0.6, false),
		query("e", 5, 1.5), // after a has lapsed
		reply("b", far, 2, 1.6, false),
		reply("h", far, 6, 1.7, false),
		reply("e", near, 5, 2.0, true),
	}
	hs := traceHits(pkts, []krpc.NodeID{target}, 1, 60)
	if len(hs) != 1 {
		t.Fatalf("%d hits traced", len(hs))
	}
	h := hs[0]
	// All six of the first out at 0.35; a, b and h have lapsed by 1.15, so
	// at 1.5 only e is.
	if h.inflight != 6 || h.timeouts != 1 || h.queries != 7 {
		t.Fatalf("in flight %d, unanswered %d, queries %d; want 6, 1, 7", h.inflight, h.timeouts, h.queries)
	}
	// Round trips of d, g, e, b, h (200, 250, 500, 1500, 1550), not the
	// error's.
	if h.rtt < 499 || h.rtt > 501 {
		t.Fatalf("median round trip %.0f ms, want 500", h.rtt)
	}
	// The first to answer are d, g (23) and b (4): 23. In send order (b, h,
	// d: 4, 4, 23) it would be 4.
	if h.prefix != 23 {
		t.Fatalf("first responders' prefix %.0f, want 23", h.prefix)
	}
}

// TestNearestRankP90: the trace report's p90 is the nearest rank, not the
// rank above it.
func TestNearestRankP90(t *testing.T) {
	var xs []float64
	for i := 1; i <= 10; i++ {
		xs = append(xs, float64(100*i))
	}
	if p50, p90 := pctRank(xs); p50 != 500 || p90 != 900 {
		t.Fatalf("p50 %.0f, p90 %.0f of 100..1000; want 500 and 900", p50, p90)
	}
	if p50, p90 := pctRank(nil); p50 != 0 || p90 != 0 {
		t.Fatal("pctRank of nothing isn't zero")
	}
}

// TestTraceHitsFamilies: queries to IPv6 nodes are counted apart, as
// libtorrent runs a lookup on each family.
func TestTraceHitsFamilies(t *testing.T) {
	var me krpc.NodeID
	target := krpc.NodeID(sha1.Sum([]byte("1:x")))
	v4 := netip.MustParseAddrPort("10.0.4.1:6881")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:6881")
	q := func(tid string, p netip.AddrPort, at float64) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Query, Q: "get", A: krpc.Args{ID: me, Target: &target}}
		return packet{true, p, krpc.AppendMarshal(nil, &m), at}
	}
	m := krpc.Msg{T: []byte("a"), Y: krpc.Response, R: krpc.Return{ID: target, V: []byte("1:x")}}
	hs := traceHits([]packet{q("a", v4, 0), q("b", v6, 0.01), q("c", v6, 0.02), {false, v4, krpc.AppendMarshal(nil, &m), 0.1}}, []krpc.NodeID{target}, 1, 60)
	if len(hs) != 1 || hs[0].queries != 3 || hs[0].v6 != 2 {
		t.Fatalf("traced %+v, want 3 queries, 2 to IPv6", hs)
	}
}

// TestTraceHitsLapse: a query unanswered past a second no longer counts in
// flight, so two sent after it are two in flight, not three.
func TestTraceHitsLapse(t *testing.T) {
	var me krpc.NodeID
	target := krpc.NodeID(sha1.Sum([]byte("1:x")))
	peer := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 2, byte(i)}), 6881)
	}
	q := func(tid string, i int, at float64) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Query, Q: "get", A: krpc.Args{ID: me, Target: &target}}
		return packet{true, peer(i), krpc.AppendMarshal(nil, &m), at}
	}
	m := krpc.Msg{T: []byte("c"), Y: krpc.Response, R: krpc.Return{ID: target, V: []byte("1:x")}}
	hs := traceHits([]packet{q("a", 1, 0), q("b", 2, 1.2), q("c", 3, 1.3), {false, peer(3), krpc.AppendMarshal(nil, &m), 1.4}}, []krpc.NodeID{target}, 1, 60)
	if len(hs) != 1 || hs[0].inflight != 2 {
		t.Fatalf("traced %+v, want one hit with 2 in flight", hs)
	}
}

// TestTraceHitsWrongValue: a value that isn't the item asked for (its SHA-1
// isn't the target) doesn't end the get's trace; the right one does.
func TestTraceHitsWrongValue(t *testing.T) {
	var me krpc.NodeID
	target := krpc.NodeID(sha1.Sum([]byte("1:x")))
	peer := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 3, byte(i)}), 6881)
	}
	q := func(tid string, i int, at float64) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Query, Q: "get", A: krpc.Args{ID: me, Target: &target}}
		return packet{true, peer(i), krpc.AppendMarshal(nil, &m), at}
	}
	r := func(tid string, i int, at float64, v string) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Response, R: krpc.Return{ID: target, V: []byte(v)}}
		return packet{false, peer(i), krpc.AppendMarshal(nil, &m), at}
	}
	hs := traceHits([]packet{q("a", 1, 0), q("b", 2, 0.05), r("a", 1, 0.1, "1:y"), r("b", 2, 0.4, "1:x")}, []krpc.NodeID{target}, 1, 60)
	if len(hs) != 1 || hs[0].toValue < 399 || hs[0].toValue > 401 {
		t.Fatalf("traced %+v, want the hit ending at the right value, 400 ms", hs)
	}
}

// TestTracerKeeps: warren's tracer keeps get queries sent and responses
// and errors received, and nothing else.
func TestTracerKeeps(t *testing.T) {
	var id krpc.NodeID
	enc := func(m krpc.Msg) []byte { return krpc.AppendMarshal(nil, &m) }
	p := netip.MustParseAddrPort("10.0.5.1:6881")
	tr := newTracer()
	now := time.Now()
	tr.tap(true, p, enc(krpc.Msg{T: []byte("a"), Y: krpc.Query, Q: "get", A: krpc.Args{ID: id, Target: &id}}), now)
	tr.tap(true, p, enc(krpc.Msg{T: []byte("b"), Y: krpc.Query, Q: "find_node", A: krpc.Args{ID: id, Target: &id}}), now)
	tr.tap(false, p, enc(krpc.Msg{T: []byte("a"), Y: krpc.Response, R: krpc.Return{ID: id}}), now)
	tr.tap(false, p, enc(krpc.Msg{T: []byte("c"), Y: krpc.Err, E: &krpc.Error{Code: 201, Msg: "x"}}), now)
	tr.tap(false, p, enc(krpc.Msg{T: []byte("d"), Y: krpc.Query, Q: "ping", A: krpc.Args{ID: id}}), now)
	if got := len(tr.packets()); got != 3 {
		t.Fatalf("kept %d packets, want the get, the response and the error", got)
	}
}

// TestTraceHitsLife: a reply after the query's timeout isn't its answer
// (the side has given up on it; a reused transaction could be another's).
func TestTraceHitsLife(t *testing.T) {
	var me krpc.NodeID
	target := krpc.NodeID(sha1.Sum([]byte("1:x")))
	p1, p2 := netip.MustParseAddrPort("10.0.6.1:6881"), netip.MustParseAddrPort("10.0.6.2:6881")
	q := func(tid string, p netip.AddrPort, at float64) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Query, Q: "get", A: krpc.Args{ID: me, Target: &target}}
		return packet{true, p, krpc.AppendMarshal(nil, &m), at}
	}
	r := func(tid string, p netip.AddrPort, at float64, v string) packet {
		m := krpc.Msg{T: []byte(tid), Y: krpc.Response, R: krpc.Return{ID: target}}
		if v != "" {
			m.R.V = []byte(v)
		}
		return packet{false, p, krpc.AppendMarshal(nil, &m), at}
	}
	// a's reply comes 5 s on, past a 3 s query timeout: unanswered.
	hs := traceHits([]packet{q("a", p1, 0), q("b", p2, 4), r("a", p1, 5, ""), r("b", p2, 6, "1:x")}, []krpc.NodeID{target}, 1, 3)
	if len(hs) != 1 || hs[0].timeouts != 1 || hs[0].queries != 2 {
		t.Fatalf("traced %+v, want 2 queries, a's late reply not its answer", hs)
	} // A value only after the timeout: no hit at all.
	if hs := traceHits([]packet{q("a", p1, 0), r("a", p1, 5, "1:x")}, []krpc.NodeID{target}, 1, 3); len(hs) != 0 {
		t.Fatalf("a value after the query timeout made a hit: %+v", hs)
	}
	// At exactly the timeout, still an answer.
	if hs := traceHits([]packet{q("a", p1, 0), r("a", p1, 3, "1:x")}, []krpc.NodeID{target}, 1, 3); len(hs) != 1 {
		t.Fatalf("a value at the query timeout made no hit: %+v", hs)
	}
	// An unanswered query is in flight no longer than the query timeout.
	if hs := traceHits([]packet{q("a", p1, 0), q("b", p2, 0.6), r("b", p2, 0.7, "1:x")}, []krpc.NodeID{target}, 1, 0.5); len(hs) != 1 || hs[0].inflight != 1 {
		t.Fatalf("traced %+v, want one hit with 1 in flight (a given up on at 0.5)", hs)
	}
}

// TestIdleCount: the idle counter tallies datagrams and bytes each way and
// queries sent by method.
func TestIdleCount(t *testing.T) {
	var id krpc.NodeID
	enc := func(m krpc.Msg) []byte { return krpc.AppendMarshal(nil, &m) }
	p := netip.MustParseAddrPort("10.0.7.1:6881")
	c := &idleCount{queries: map[string]int{}}
	fn, ping := enc(krpc.Msg{T: []byte("a"), Y: krpc.Query, Q: "find_node", A: krpc.Args{ID: id, Target: &id}}), enc(krpc.Msg{T: []byte("b"), Y: krpc.Query, Q: "ping", A: krpc.Args{ID: id}})
	reply := enc(krpc.Msg{T: []byte("a"), Y: krpc.Response, R: krpc.Return{ID: id}})
	c.tap(true, p, fn, time.Now())
	c.tap(true, p, ping, time.Now())
	c.tap(false, p, reply, time.Now())
	if c.outPkts != 2 || c.inPkts != 1 || c.outBytes != len(fn)+len(ping) || c.inBytes != len(reply) {
		t.Fatalf("counted %+v", c)
	}
	if c.queries["find_node"] != 1 || c.queries["ping"] != 1 {
		t.Fatalf("queries %v", c.queries)
	}
	c.tap(true, p, reply, time.Now()) // a response sent, as a full node answers
	if c.outPkts != 3 || len(c.queries) != 2 {
		t.Fatalf("a response counted as a query: %v", c.queries)
	}
}
