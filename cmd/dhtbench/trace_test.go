package main

import (
	"net/netip"
	"testing"

	"github.com/getlantern/warren/krpc"
)

// TestTraceHits: a get's packets are rebuilt into what it sent up to the
// value: queries, the unanswered, most in flight, the first 100 ms, round
// trips, and how close its first responders were; a get that never found
// its value, and others' queries, are left out.
func TestTraceHits(t *testing.T) {
	var target, other krpc.NodeID
	target[0], other[0] = 0xF0, 0x0F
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
		query("x", other, 6, 0.00),      // another get, never found
		reply("x", far, 6, 0.10, false),
	}
	hs := traceHits(pkts, []krpc.NodeID{target, other})
	if len(hs) != 1 {
		t.Fatalf("%d hits traced, want the one found", len(hs))
	}
	h := hs[0]
	if h.queries != 4 || h.timeouts != 1 || h.inflight != 3 || h.start != 3 {
		t.Fatalf("queries %d, unanswered %d, in flight %d, first 100 ms %d; want 4, 1, 3, 3", h.queries, h.timeouts, h.inflight, h.start)
	}
	if h.toValue < 299 || h.toValue > 301 {
		t.Fatalf("%.1f ms to the value, want 300", h.toValue)
	}
	if h.rtt < 109 || h.rtt > 111 { // 80, 110, 170: the median
		t.Fatalf("median round trip %.1f ms, want 110", h.rtt)
	}
	if h.prefix != 23 { // 4, 23, 23
		t.Fatalf("first responders' prefix %.0f bits, want 23", h.prefix)
	}
}
