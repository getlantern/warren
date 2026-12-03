package main

import (
	"bytes"
	"crypto/sha1"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/getlantern/warren/krpc"
)

// packet is one traced datagram: a get query sent, or a response
// received. at is seconds on the tracer's own clock; only differences
// within one tracer mean anything.
type packet struct {
	out  bool
	peer netip.AddrPort
	data []byte
	at   float64
}

// tracer keeps warren's datagrams, from its driver's tap.
type tracer struct {
	mu    sync.Mutex
	start time.Time
	pkts  []packet
}

func newTracer() *tracer { return &tracer{start: time.Now()} }

// tap keeps what traceHits reads: get queries sent and responses
// received (lt_bench.py keeps only responses to gets). It runs on the node's goroutine, so it filters
// on bytes rather than decoding (traceHits decodes what it keeps).
func (t *tracer) tap(out bool, peer netip.AddrPort, data []byte, at time.Time) {
	if out && !bytes.Contains(data, []byte("1:q3:get")) ||
		!out && !bytes.Contains(data, []byte("1:y1:r")) && !bytes.Contains(data, []byte("1:y1:e")) {
		return
	}
	t.mu.Lock()
	t.pkts = append(t.pkts, packet{out, peer, append([]byte(nil), data...), at.Sub(t.start).Seconds()})
	t.mu.Unlock()
}

func (t *tracer) packets() []packet {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.pkts)
}

// hitTrace is what one found get sent, up to the value's arrival.
type hitTrace struct {
	toValue  float64 // ms from the first query to the value's reply
	queries  int     // queries sent until then
	timeouts int     // of those, not answered by then
	inflight int     // most outstanding at once until then, an unanswered query for at most the lapse
	v6       int     // of the queries, those to IPv6 nodes (libtorrent looks up on each family)
	rtt      float64 // ms, the median of queries answered by the value's reply
	// rttAll is the median round trip of the same queries counting every
	// reply within the query timeout, after the value's too: a side with
	// more queries out ends a lookup on its fastest replies, so rtt alone
	// favors it, where rttAll compares the contacts' speed.
	rttAll float64
	start  int     // queries sent in the first 100 ms
	prefix float64 // the first three responders' median common prefix with the target, in bits
}

// traceHits reconstructs, from one implementation's packets, each get
// for a target in targets that found its value. An unanswered query counts
// in flight for lapse seconds (that side's short timeout, after which its
// lookup no longer waits on it actively), and a reply answers a query only
// within life seconds of it (its query timeout: later, the side has given
// up on it, and a reused transaction ID could be another query's).
func traceHits(pkts []packet, targets []krpc.NodeID, lapse, life float64) []hitTrace {
	lapse = min(lapse, life) // given up on, it's in flight no longer
	want := map[krpc.NodeID]bool{}
	for _, t := range targets {
		want[t] = true
	}
	type query struct {
		target   krpc.NodeID
		sent     float64
		answered float64 // 0 until it is
		v6       bool
		id       krpc.NodeID
		value    bool
		failed   bool // an error reply: closed, but no node ID or round trip
	}
	type key struct {
		t    string
		peer netip.AddrPort
	}
	slices.SortStableFunc(pkts, func(a, b packet) int {
		switch {
		case a.at < b.at:
			return -1
		case a.at > b.at:
			return 1
		}
		return 0
	})
	open := map[key]*query{}
	byTarget := map[krpc.NodeID][]*query{}
	for _, p := range pkts {
		var m krpc.Msg
		if krpc.Unmarshal(p.data, &m) != nil {
			continue
		}
		k := key{string(m.T), p.peer}
		if p.out {
			if m.Q == "get" && m.A.Target != nil && want[*m.A.Target] {
				q := &query{target: *m.A.Target, sent: p.at, v6: p.peer.Addr().Is6()}
				open[k] = q
				byTarget[q.target] = append(byTarget[q.target], q)
			}
			continue
		}
		if q := open[k]; q != nil && (m.Y == krpc.Response || m.Y == krpc.Err) {
			delete(open, k)
			if p.at-q.sent > life {
				continue // given up on by then: not its answer
			}
			q.answered = p.at
			if m.Y == krpc.Err {
				q.failed = true
			} else {
				// The value only if it's the item asked for: an immutable
				// item's target is its SHA-1.
				q.id, q.value = m.R.ID, len(m.R.V) > 0 && krpc.NodeID(sha1.Sum(m.R.V)) == q.target
			}
		}
	}
	var out []hitTrace
	for target, qs := range byTarget {
		valueAt := -1.0
		for _, q := range qs {
			if q.value && (valueAt < 0 || q.answered < valueAt) {
				valueAt = q.answered
			}
		}
		if valueAt < 0 {
			continue // not found, or found some other way: not a hit to compare
		}
		first := qs[0].sent
		h := hitTrace{toValue: (valueAt - first) * 1000}
		type step struct {
			at float64
			d  int
		}
		var steps []step
		var rtts, rttsAll []float64
		var answered []*query
		for _, q := range qs {
			if q.sent > valueAt {
				continue
			}
			h.queries++
			if q.v6 {
				h.v6++
			}
			if q.sent-first < 0.1 {
				h.start++
			}
			steps = append(steps, step{q.sent, 1})
			if q.answered > 0 && !q.failed {
				rttsAll = append(rttsAll, (q.answered-q.sent)*1000)
			}
			switch {
			case q.answered > 0 && q.answered <= valueAt:
				steps = append(steps, step{min(q.answered, q.sent+lapse), -1})
				if !q.failed {
					rtts = append(rtts, (q.answered-q.sent)*1000)
					answered = append(answered, q)
				}
			default:
				h.timeouts++
				if q.sent+lapse < valueAt {
					steps = append(steps, step{q.sent + lapse, -1})
				}
			}
		}
		slices.SortStableFunc(answered, func(a, b *query) int {
			switch {
			case a.answered < b.answered:
				return -1
			case a.answered > b.answered:
				return 1
			}
			return 0
		})
		var prefixes []float64
		for _, q := range answered[:min(3, len(answered))] {
			prefixes = append(prefixes, float64(prefixLen(q.id, target)))
		}
		slices.SortStableFunc(steps, func(a, b step) int {
			switch {
			case a.at < b.at:
				return -1
			case a.at > b.at:
				return 1
			}
			return b.d - a.d // a send before an answer at the same moment
		})
		n := 0
		for _, s := range steps {
			n += s.d
			h.inflight = max(h.inflight, n)
		}
		h.rtt = median(rtts)
		h.rttAll = median(rttsAll)
		h.prefix = median(prefixes)
		out = append(out, h)
	}
	return out
}

func prefixLen(a, b krpc.NodeID) int {
	for i := range a {
		if x := a[i] ^ b[i]; x != 0 {
			return i*8 + bits.LeadingZeros8(x)
		}
	}
	return len(a) * 8
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	return s[(len(s)-1)/2]
}

// ltShortTimeout and ltQueryTimeout are libtorrent's (rpc_manager's, fixed):
// how long its lookups wait on a query before widening past it, and before
// giving up on it, after which a reply isn't its answer.
const (
	ltShortTimeout = time.Second
	ltQueryTimeout = 15 * time.Second // also GET_LIFE in tools/dhtbench/lt_bench.py, which drops later replies
)

// pctRank is the p50 and nearest-rank p90 of xs, zero for none.
func pctRank(xs []float64) (p50, p90 float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	return s[(len(s)-1)/2], s[max((len(s)*9+9)/10-1, 0)]
}

// reportTrace prints the hits' traces side by side: each row the p50 (and
// p90) over the hits of one measure.
func reportTrace(name string, w, lt []hitTrace, wLapse, wLife time.Duration) {
	fmt.Printf("\ntraced %s (per found get, up to the value's reply): p50 / p90 over %d warren and %d libtorrent hits\n", name, len(w), len(lt))
	fmt.Printf("(an unanswered query counts in flight for its side's short timeout, warren %v and libtorrent %v;\n", min(wLapse, wLife), ltShortTimeout)
	fmt.Printf(" a reply after its side's query timeout, warren %v and libtorrent %v, counts as unanswered)\n", wLife, ltQueryTimeout)
	rows := []struct {
		label string
		f     func(hitTrace) float64
	}{
		{"ms to the value", func(h hitTrace) float64 { return h.toValue }},
		{"queries sent", func(h hitTrace) float64 { return float64(h.queries) }},
		{"of those unanswered", func(h hitTrace) float64 { return float64(h.timeouts) }},
		{"most in flight", func(h hitTrace) float64 { return float64(h.inflight) }},
		{"of the queries, to IPv6 nodes", func(h hitTrace) float64 { return float64(h.v6) }},
		{"sent in the first 100 ms", func(h hitTrace) float64 { return float64(h.start) }},
		{"median round trip, ms", func(h hitTrace) float64 { return h.rtt }},
		{"  counting replies after the value", func(h hitTrace) float64 { return h.rttAll }},
		{"first responders' prefix, bits", func(h hitTrace) float64 { return h.prefix }},
	}
	pct := func(hs []hitTrace, f func(hitTrace) float64) string {
		if len(hs) == 0 {
			return "-"
		}
		xs := make([]float64, len(hs))
		for i, h := range hs {
			xs[i] = f(h)
		}
		p50, p90 := pctRank(xs)
		return fmt.Sprintf("%.0f / %.0f", p50, p90)
	}
	fmt.Printf("%-32s %14s %14s\n", "", "warren", "libtorrent")
	for _, r := range rows {
		fmt.Printf("%-32s %14s %14s\n", r.label, pct(w, r.f), pct(lt, r.f))
	}
}

// idleCount is warren's traffic while idle: datagrams and bytes each way,
// and queries sent by method.
type idleCount struct {
	mu                sync.Mutex
	outPkts, inPkts   int
	outBytes, inBytes int
	queries           map[string]int
}

func (c *idleCount) tap(out bool, _ netip.AddrPort, data []byte, _ time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !out {
		c.inPkts++
		c.inBytes += len(data)
		return
	}
	c.outPkts++
	c.outBytes += len(data)
	if !bytes.Contains(data, []byte("1:y1:q")) {
		return // a response or error, not a query
	}
	for _, q := range []string{"find_node", "get_peers", "get", "put", "ping", "announce_peer"} {
		if bytes.Contains(data, []byte("1:q"+strconv.Itoa(len(q))+":"+q)) {
			c.queries[q]++
			return
		}
	}
	c.queries["other"]++
}

// reportIdle counts warren's own traffic for d after its warm-up, with no
// gets, and prints it per hour: the background cost of refreshes,
// maintenance pings and the like.
func reportIdle(w *warren, d time.Duration) {
	c := &idleCount{queries: map[string]int{}}
	w.n.SetTap(c.tap)
	time.Sleep(d)
	w.n.SetTap(nil)
	table := w.size() // before taking c.mu: a tap call already under way waits for it on the node's loop, which Inspect needs
	c.mu.Lock()
	defer c.mu.Unlock()
	per := float64(time.Hour) / float64(d)
	fmt.Printf("\nidle for %v, per hour (table %d nodes at the end):\n", d, table)
	fmt.Printf("  sent     %8.0f datagrams %10.0f bytes\n", float64(c.outPkts)*per, float64(c.outBytes)*per)
	fmt.Printf("  received %8.0f datagrams %10.0f bytes\n", float64(c.inPkts)*per, float64(c.inBytes)*per)
	names := make([]string, 0, len(c.queries))
	for q := range c.queries {
		names = append(names, q)
	}
	slices.Sort(names)
	for _, q := range names {
		fmt.Printf("  %-13s %8.0f queries\n", q, float64(c.queries[q])*per)
	}
}
