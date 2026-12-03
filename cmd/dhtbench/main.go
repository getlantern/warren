// Command dhtbench measures warren's DHT on live Mainline next to
// libtorrent's, on the same host at the same time: how fast each fills its
// routing table, how long an immutable get takes to find an item a third
// node stored (a hit, what finding a provider's record costs), and how long
// one to a random target takes (a miss, a full walk to its closest nodes).
//
//	go run ./cmd/dhtbench -python /path/to/venv/bin/python -lookups 200
//
// Without -python only warren runs. -no-miss skips the miss phase, and
// -rehit adds a hit phase after it, on a table the walks have filled, and
// -trace rebuilds each hit's queries on both sides from their packets.
// -inflight, -alpha, -short and -timeout tune the measured warren node.
// -idle measures the warren node's own traffic, with no gets, for a while
// after its warm-up, and -readonly makes it a read-only node as a phone is.
// Above -concurrency 4 the measured warren node's and the storer's lookup
// cap is raised to concurrency+16, more headroom for the gets (internal
// lookups can still use all but 4 slots, so it is not a guarantee).
// Both nodes are full nodes (with -readonly, the warren node is read-only),
// bootstrapped from the public routers.
package main

import (
	"bufio"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/driver"
	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/natprobe"
)

type lookup struct {
	ms        float64 // total; -1 on error or timeout
	first     float64
	settled   float64
	queried   int
	failures  int
	responded bool
	found     bool
	target    krpc.NodeID // libtorrent's, from its record (warren's are in order)
}

type tableSample struct {
	at    int
	nodes int
}

func main() {
	python := flag.String("python", "", "interpreter with libtorrent installed (empty: warren only)")
	script := flag.String("script", "tools/dhtbench/lt_bench.py", "libtorrent measurement script")
	lookups := flag.Int("lookups", 100, "gets per phase: hits (items warren stored) and misses (random targets)")
	concurrency := flag.Int("concurrency", 4, "gets in flight at once")
	warmup := flag.Duration("warmup", 60*time.Second, "routing-table warm-up before the gets")
	noMiss := flag.Bool("no-miss", false, "skip the miss phase")
	idle := flag.Duration("idle", 0, "after the warm-up, measure warren's own traffic idle for this long (no gets), per hour, and stop")
	flag.BoolVar(&tune.ReadOnly, "readonly", false, "warren: a read-only node (BEP 43), as a phone runs: it queries but never answers")
	trace := flag.Bool("trace", false, "trace each hit's queries on both sides: queries sent, in flight, unanswered and round trips up to the value, and how close the first responders are")
	rehit := flag.Bool("rehit", false, "after the misses, a second hit phase on items of its own: hits on a table the walks have filled")
	flag.IntVar(&tune.MaxInflight, "inflight", 0, "warren: most queries in flight per lookup (0: default)")
	flag.IntVar(&tune.Alpha, "alpha", 0, "warren: active queries per lookup (0: default)")
	flag.DurationVar(&tune.ShortTimeout, "short", 0, "warren: ceiling of the adaptive short timeout, and when a slow query stops holding the lookup open (0: default)")
	flag.DurationVar(&tune.QueryTimeout, "timeout", 0, "warren: a query fails after this (0: default)")
	flag.Parse()
	if *concurrency < 1 || *lookups < 1 {
		log.Fatal("-concurrency and -lookups must be at least 1")
	}
	if *idle > 0 && (*python != "" || *trace || *rehit || *noMiss) {
		log.Fatal("-idle measures the warren node alone, with no gets: not with -python, -trace, -rehit or -no-miss")
	}
	if *rehit && *noMiss {
		log.Fatal("-rehit measures a table the misses have filled: not with -no-miss")
	}
	if tune.MaxInflight < 0 || tune.Alpha < 0 || tune.ShortTimeout < 0 || tune.QueryTimeout < 0 {
		log.Fatal("-inflight, -alpha, -short and -timeout can't be negative (0 means the default)")
	}

	seeds := resolve(natprobe.DefaultBootstrap)
	if len(seeds) == 0 {
		log.Fatal("no bootstrap router resolved")
	}
	// Learn our address before starting either measured node, so both warm
	// up for the same time.
	ip := externalIP(seeds)
	// The default cap leaves gets 4 sure slots (internal lookups may fill
	// the rest); past that concurrency, raise it for more headroom.
	measured := tune
	if *concurrency > 4 {
		measured.MaxLookups = max(measured.MaxLookups, *concurrency+16)
	}
	w := startWarren(seeds, ip, measured)
	var tr *tracer
	if *trace {
		tr = newTracer() // tapping only the hit phases, as libtorrent's trace covers its batches
	}
	var lt *libtorrent
	if *python != "" {
		lt = startLibtorrent(*python, *script, *warmup, *concurrency, seeds, *trace)
	}
	defer func() { _ = w.n.Close() }()
	wTable := w.warm(*warmup)
	if *idle > 0 {
		reportIdle(w, *idle)
		return
	}
	var ltTable []tableSample
	if lt != nil {
		ltTable = lt.ready()
	}

	// Items to find, stored by a separate node on the K nodes closest to
	// each, so neither measured node has walked toward them before.
	storer := startWarren(seeds, ip, dht.Config{MaxLookups: measured.MaxLookups})
	storer.warm(*warmup / 2)
	hits := storer.store(*lookups, *concurrency)
	_ = storer.n.Close()
	misses := make([]krpc.NodeID, *lookups)
	for i := range misses {
		_, _ = crand.Read(misses[i][:])
	}

	type phase struct {
		name    string
		targets []krpc.NodeID
		w, lt   []lookup
		busy    int64 // retries after ErrBusy, one per 50 ms wait per get
		table   int   // warren's routing table after the phase
		before  int   // and before it, for rehit, which follows the misses after its items are stored
		gap     time.Duration
	}
	phases := []*phase{{name: "hit", targets: hits}, {name: "miss", targets: misses}}
	if *noMiss {
		phases = phases[:1]
	}
	if *rehit {
		phases = append(phases, &phase{name: "rehit"}) // stored just before it, so its items are as fresh as the hits'
	}
	for _, ph := range phases {
		if ph.name == "rehit" {
			// Set up as the hit phase is: a storer warmed as long as the
			// first stores the items and is closed before the gets, so its
			// items are as fresh as the hits' were. It runs after the misses,
			// so nothing but the measured nodes runs during them; the gap,
			// and the table it leaves, are reported.
			missed := time.Now()
			s := startWarren(seeds, ip, dht.Config{MaxLookups: measured.MaxLookups})
			s.warm(*warmup / 2)
			ph.targets = s.store(*lookups, *concurrency)
			_ = s.n.Close()
			ph.before, ph.gap = w.size(), time.Since(missed).Round(time.Second)
		}
		var wg sync.WaitGroup
		if lt != nil {
			wg.Go(func() { ph.lt = lt.batch(ph.name, ph.targets) })
		}
		busyRetries.Store(0)
		if tr != nil && strings.HasSuffix(ph.name, "hit") {
			w.n.SetTap(tr.tap)
		}
		ph.w = w.gets(ph.targets, *concurrency)
		if tr != nil && strings.HasSuffix(ph.name, "hit") {
			// Replies to the last lookups' queries still count within the
			// query timeout (the trace's late-reply round trips): capture
			// that long past the batch.
			life := dht.DefaultQueryTimeout
			if tune.QueryTimeout > 0 {
				life = tune.QueryTimeout // as the trace's wLife
			}
			time.Sleep(life)
		}
		w.n.SetTap(nil)
		ph.busy = busyRetries.Load()
		ph.table = w.size()
		wg.Wait()
	}
	if lt != nil {
		lt.quit()
	}

	fmt.Printf("\nrouting table size during warm-up (nodes)\n%8s %10s %16s\n", "at", "warren", "libtorrent (at)")
	for i, s := range wTable {
		l := "-"
		if i < len(ltTable) {
			l = fmt.Sprintf("%d (%ds)", ltTable[i].nodes, ltTable[i].at)
		}
		fmt.Printf("%7ds %10d %16s\n", s.at, s.nodes, l)
	}
	total := func(l lookup) (float64, bool) { return l.ms, true }
	for _, ph := range phases {
		fmt.Printf("\nimmutable get, %s: %d targets, %d in flight (warren's table after: %d nodes)\n", ph.name, len(ph.targets), *concurrency, ph.table)
		if ph.name == "rehit" {
			fmt.Printf("  began %v after the misses (its items stored meanwhile), warren's table then %d nodes\n", ph.gap, ph.before)
		}
		tot := total
		if strings.HasSuffix(ph.name, "hit") {
			// Time to the value: a hit that came back empty is reported as
			// not found below, not as a latency.
			tot = func(l lookup) (float64, bool) { return l.ms, l.found }
		}
		report("warren total", ph.w, tot)
		// A lookup no node answered has no first reply or settling time.
		report("warren first reply", ph.w, func(l lookup) (float64, bool) { return l.first, l.responded })
		report("warren K settled", ph.w, func(l lookup) (float64, bool) { return l.settled, l.responded })
		if lt != nil {
			report("libtorrent total", ph.lt, tot)
		}
		var q, f, n, found int
		for _, l := range ph.w {
			if l.ms >= 0 {
				q, f, n = q+l.queried, f+l.failures, n+1
			}
			if l.found {
				found++
			}
		}
		if n > 0 {
			fmt.Printf("warren: found %d/%d, %.1f queries and %.1f failures per lookup\n", found, len(ph.w), float64(q)/float64(n), float64(f)/float64(n))
		}
		fmt.Printf("warren: %d retries at the lookup cap (one per 50 ms wait per get)\n", ph.busy)
		if lt != nil {
			found = 0
			for _, l := range ph.lt {
				if l.found {
					found++
				}
			}
			fmt.Printf("libtorrent: found %d/%d\n", found, len(ph.lt))
		}
	}
	if tr != nil {
		wp := tr.packets()
		var lp []packet
		if lt != nil {
			lp = lt.pkts
		}
		// Each side's own timeouts: an unanswered query counts in flight for
		// its short timeout, and a reply after its query timeout isn't an
		// answer.
		wLapse, wLife := dht.DefaultShortTimeout, dht.DefaultQueryTimeout
		if tune.ShortTimeout > 0 {
			wLapse = tune.ShortTimeout
		}
		if tune.QueryTimeout > 0 {
			wLife = tune.QueryTimeout
		}
		for _, ph := range phases {
			if strings.HasSuffix(ph.name, "hit") {
				// Only the gets each side reported found: a value seen after a
				// lookup ended empty isn't a hit to compare.
				var wFound, ltFound []krpc.NodeID
				for i, l := range ph.w {
					if l.found {
						wFound = append(wFound, ph.targets[i])
					}
				}
				for _, l := range ph.lt {
					if l.found {
						ltFound = append(ltFound, l.target)
					}
				}
				reportTrace(ph.name, traceHits(wp, wFound, wLapse.Seconds(), wLife.Seconds()),
					traceHits(lp, ltFound, ltShortTimeout.Seconds(), ltQueryTimeout.Seconds()), wLapse, wLife)
			}
		}
	}
}

func resolve(hosts []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, h := range hosts {
		a, err := net.ResolveUDPAddr("udp4", h)
		if err != nil {
			log.Printf("resolve %s: %v", h, err)
			continue
		}
		out = append(out, a.AddrPort())
	}
	return out
}

func randomID() krpc.NodeID {
	var id krpc.NodeID
	_, _ = crand.Read(id[:])
	return id
}

// externalIP learns our public address from the routers' BEP 42 reflections,
// for a secure node ID that live nodes enforcing BEP 42 accept.
func externalIP(seeds []netip.AddrPort) netip.Addr {
	n, err := driver.Listen("0.0.0.0:0", dht.Config{ID: randomID()})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, _ = n.Bootstrap(ctx, seeds)
	// The bootstrap may have used up ctx; read what it collected regardless.
	ictx, icancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer icancel()
	var ip netip.Addr
	_ = n.Inspect(ictx, func(d *dht.Node) {
		for _, r := range d.Reflections() {
			if a := r.Mapped.Addr().Unmap(); a.IsGlobalUnicast() && !a.IsPrivate() {
				ip = a
			}
		}
	})
	return ip
}

// tune holds the measured warren node's lookup settings from the flags
// (zero: default); the storer node uses the defaults but for the lookup cap.
var tune dht.Config

type warren struct{ n *driver.Node }

func startWarren(seeds []netip.AddrPort, ip netip.Addr, cfg dht.Config) *warren {
	id := randomID()
	if ip.IsValid() {
		id = krpc.SecureID(ip, id)
	} else {
		log.Print("warren: no external address learned; using a random ID")
	}
	cfg.ID = id
	n, err := driver.Listen("0.0.0.0:0", cfg)
	if err != nil {
		log.Fatal(err)
	}
	go func() { _, _ = n.Bootstrap(context.Background(), seeds) }()
	return &warren{n}
}

// size is how many contacts warren's routing table holds.
func (w *warren) size() int {
	var s int
	_ = w.n.Inspect(context.Background(), func(d *dht.Node) { s = len(d.Contacts(1 << 16)) })
	return s
}

func (w *warren) warm(warmup time.Duration) []tableSample {
	start := time.Now()
	size := w.size
	var table []tableSample
	sample := func() {
		table = append(table, tableSample{int(time.Since(start).Round(time.Second).Seconds()), size()})
	}
	for next := time.Duration(0); next < warmup; next += 5 * time.Second {
		time.Sleep(time.Until(start.Add(next)))
		sample()
	}
	time.Sleep(time.Until(start.Add(warmup)))
	sample()
	return table
}

// store puts n random items and returns the targets of those stored on at
// least one node.
func (w *warren) store(n, concurrency int) []krpc.NodeID {
	var mu sync.Mutex
	var out []krpc.NodeID
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			var b [20]byte
			_, _ = crand.Read(b[:])
			v := append([]byte("20:"), b[:]...)
			var t krpc.NodeID
			var done dht.PutDone
			err := untilAdmitted(func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				var err error
				t, done, err = w.n.Put(ctx, v)
				return err
			})
			if err != nil {
				log.Printf("storer: put: %v", err)
			}
			if err == nil && done.Stored > 0 {
				mu.Lock()
				out = append(out, t)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return out
}

func (w *warren) gets(targets []krpc.NodeID, concurrency int) []lookup {
	out := make([]lookup, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			var g dht.GetDone
			var elapsed time.Duration
			err := untilAdmitted(func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				began := time.Now()
				var err error
				g, err = w.n.GetItem(ctx, t)
				elapsed = time.Since(began) // wall clock around the call, as for libtorrent
				return err
			})
			if err != nil {
				out[i] = lookup{ms: -1}
				return
			}
			// First and settled are offsets from the lookup's start inside
			// the event loop; shift them onto the same wall-clock basis. The
			// shift also holds the result's delivery back to us, so both
			// read a few milliseconds late.
			queued := elapsed - g.Timing.Total
			ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
			out[i] = lookup{ms: ms(elapsed), first: ms(g.Timing.First + queued), settled: ms(g.Timing.Settled + queued),
				queried: g.Queried, failures: g.Failures, responded: g.Timing.First > 0, found: g.Value != nil}
		})
	}
	wg.Wait()
	return out
}

// busyRetries counts retries after ErrBusy (one per 50 ms wait), reported
// with the results so throttling by the node's lookup cap shows.
var busyRetries atomic.Int64

// untilAdmitted runs f, retrying for up to a minute while the node is at its
// lookup cap (ErrBusy, returned at once before any lookup starts): internal
// lookups such as bucket refreshes can fill all but a few slots, and a
// refused start is not a lookup failure. f sets its own timeout for the
// attempt that runs, so waiting here doesn't shorten it.
func untilAdmitted(f func() error) error {
	deadline := time.Now().Add(time.Minute)
	for {
		err := f()
		if !errors.Is(err, dht.ErrBusy) || time.Now().After(deadline) {
			return err
		}
		busyRetries.Add(1)
		time.Sleep(50 * time.Millisecond)
	}
}

type ltMsg struct {
	T      string  `json:"t"`
	At     float64 `json:"at"` // seconds: whole for a table sample, the alert's time for a packet
	Out    bool    `json:"out"`
	Peer   string  `json:"peer"`
	Buf    string  `json:"buf"`
	Target string  `json:"target"`
	Nodes  int     `json:"nodes"`
	Ms     float64 `json:"ms"`
	Found  bool    `json:"found"`
}

type libtorrent struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	lines chan ltMsg
	pkts  []packet // traced, read by batch's caller after it returns
}

func startLibtorrent(python, script string, warmup time.Duration, concurrency int, seeds []netip.AddrPort, trace bool) *libtorrent {
	routers := make([]string, len(seeds))
	for i, s := range seeds {
		routers[i] = s.String()
	}
	args := []string{"-I", script, strconv.FormatFloat(warmup.Seconds(), 'f', -1, 64), strconv.Itoa(concurrency), strings.Join(routers, ",")}
	if trace {
		// Checked before warren warms up, not after: the script refuses a
		// binding older than 2.1, whose alert times are whole seconds.
		probe := exec.Command(python, "-I", "-c", "import libtorrent as lt, sys; v = lt.__version__; sys.exit(0 if tuple(int(x) for x in v.split('.')[:2]) >= (2, 1) else 'libtorrent ' + v)")
		probe.Stderr = os.Stderr // an import error, or the version found
		if err := probe.Run(); err != nil {
			log.Fatalf("-trace needs libtorrent 2.1 or later in %s (%v)", python, err)
		}
		args = append(args, "trace")
	}
	cmd := exec.Command(python, args...)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		log.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		log.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		log.Fatalf("libtorrent: %v", err)
	}
	l := &libtorrent{cmd: cmd, in: in, lines: make(chan ltMsg, 64)}
	go func() {
		defer close(l.lines)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			var m ltMsg
			if json.Unmarshal(sc.Bytes(), &m) == nil {
				l.lines <- m
			}
		}
	}()
	return l
}

// next returns the helper's next message, giving up (and killing it) if it
// goes silent: libtorrent's own gets time out at 60 s.
func (l *libtorrent) next(phase string) (ltMsg, bool) {
	select {
	case m, ok := <-l.lines:
		return m, ok
	case <-time.After(5 * time.Minute):
		_ = l.cmd.Process.Kill()
		log.Fatalf("libtorrent stalled during %s", phase)
		return ltMsg{}, false
	}
}

// ready waits out libtorrent's warm-up and returns its table samples.
func (l *libtorrent) ready() []tableSample {
	var table []tableSample
	for {
		m, ok := l.next("warm-up")
		if !ok {
			break
		}
		switch m.T {
		case "table":
			table = append(table, tableSample{int(m.At), m.Nodes})
		case "ready":
			return table
		}
	}
	log.Fatal("libtorrent exited during warm-up")
	return nil
}

func (l *libtorrent) batch(label string, targets []krpc.NodeID) []lookup {
	hexes := make([]string, len(targets))
	for i, t := range targets {
		hexes[i] = hex.EncodeToString(t[:])
	}
	cmd, _ := json.Marshal(map[string]any{"label": label, "targets": hexes})
	if _, err := l.in.Write(append(cmd, '\n')); err != nil {
		log.Fatalf("libtorrent: %v", err)
	}
	var out []lookup
	for {
		m, ok := l.next(label)
		if !ok {
			break
		}
		switch m.T {
		case "lookup":
			var t krpc.NodeID
			if b, err := hex.DecodeString(m.Target); err == nil && len(b) == len(t) {
				copy(t[:], b)
			}
			out = append(out, lookup{ms: m.Ms, found: m.Found, target: t})
		case "pkt":
			peer, err := netip.ParseAddrPort(m.Peer)
			data, err2 := hex.DecodeString(m.Buf)
			if err == nil && err2 == nil {
				l.pkts = append(l.pkts, packet{m.Out, netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port()), data, m.At})
			}
		case "batch":
			return out
		}
	}
	log.Fatal("libtorrent exited mid-batch")
	return nil
}

func (l *libtorrent) quit() {
	_, _ = l.in.Write([]byte(`{"quit": true}` + "\n"))
	_ = l.in.Close()
	_ = l.cmd.Wait()
}

func report(name string, ls []lookup, f func(lookup) (float64, bool)) {
	var v []float64
	failed := 0
	for _, l := range ls {
		if l.ms < 0 {
			failed++
			continue
		}
		if x, ok := f(l); ok {
			v = append(v, x)
		}
	}
	if len(v) == 0 {
		fmt.Printf("%-20s no results (%d failed)\n", name, failed)
		return
	}
	slices.Sort(v)
	// Nearest rank: the smallest value with at least q of the samples at or
	// below it (with 100 samples, p99 is the second largest).
	p := func(q float64) float64 { return v[max(int(math.Ceil(q*float64(len(v))))-1, 0)] }
	fmt.Printf("%-20s p50 %7.0fms  p90 %7.0fms  p99 %7.0fms  max %7.0fms  (%d ok, %d failed)\n",
		name, p(0.5), p(0.9), p(0.99), v[len(v)-1], len(v), failed)
}
