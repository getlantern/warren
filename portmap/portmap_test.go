package portmap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeGateway grants what it's asked, unless told otherwise, and records
// the mappings it holds.
type fakeGateway struct {
	mu        sync.Mutex
	local     netip.Addr
	extFail   bool // External fails
	moved     bool // this host renumbered
	timeout   bool // Map makes the mapping, then reports a timeout
	flaky     int  // the first flaky requests time out without making anything
	unmapFail int  // the first unmapFail deletes fail
	times     []time.Time
	ext       netip.Addr
	life      time.Duration     // granted; 0 until removed
	grant     uint16            // granted instead of what's asked, if set
	fail      bool              // Map fails
	held      map[uint16]uint16 // internal → external
	maps      int
	unmapped  []uint16 // internal ports, in order
	asked     []uint16 // external ports asked for, in order
}

func newFake() *fakeGateway {
	return &fakeGateway{local: netip.MustParseAddr("192.168.1.20"), ext: netip.MustParseAddr("198.51.100.7"), life: time.Hour, held: map[uint16]uint16{}}
}

func (g *fakeGateway) Protocol() string { return "fake" }

func (g *fakeGateway) Moved() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.moved
}

func (g *fakeGateway) Local() netip.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.local
}

func (g *fakeGateway) External(context.Context) (netip.Addr, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.extFail {
		return netip.Addr{}, errors.New("no address")
	}
	return g.ext, nil
}

func (g *fakeGateway) Map(_ context.Context, internal, external uint16, _ time.Duration) (uint16, time.Duration, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maps++
	g.times = append(g.times, time.Now())
	g.asked = append(g.asked, external)
	if g.fail {
		return 0, 0, fmt.Errorf("%w: no", ErrRefused)
	}
	if g.flaky > 0 {
		g.flaky--
		return 0, 0, errors.New("connection reset")
	}
	if g.grant != 0 {
		external = g.grant
	}
	g.held[internal] = external
	if g.timeout {
		return 0, 0, errors.New("timed out") // the answer lost, the mapping made
	}
	return external, g.life, nil
}

func (g *fakeGateway) Unmap(ctx context.Context, internal, _ uint16) error {
	if err := ctx.Err(); err != nil { // as a real request would
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.unmapFail > 0 {
		g.unmapFail--
		return errors.New("unreachable")
	}
	delete(g.held, internal)
	g.unmapped = append(g.unmapped, internal)
	return nil
}

func (g *fakeGateway) snapshot() (maps int, held map[uint16]uint16, asked, unmapped []uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()
	held = map[uint16]uint16{}
	for k, v := range g.held {
		held[k] = v
	}
	return g.maps, held, append([]uint16(nil), g.asked...), append([]uint16(nil), g.unmapped...)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// discoverer finds gws[i] on the ith discovery (the last thereafter), nil
// for none.
func discoverer(gws ...*fakeGateway) (func(context.Context) ([]Gateway, error), *atomic.Int32) {
	var n atomic.Int32
	return func(context.Context) ([]Gateway, error) {
		i := int(n.Add(1)) - 1
		if i >= len(gws) {
			i = len(gws) - 1
		}
		if gws[i] == nil {
			return nil, errors.New("no router")
		}
		return []Gateway{gws[i]}, nil
	}, &n
}

// at is a socket on every address, at port.
func at(port uint16) func() netip.AddrPort {
	return func() netip.AddrPort { return netip.AddrPortFrom(netip.IPv4Unspecified(), port) }
}

// It asks for the same external port as the internal one, and reports
// what's granted.
func TestMapsSamePort(t *testing.T) {
	g := newFake()
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	cur, _ := m.Current()
	if want := netip.MustParseAddrPort("198.51.100.7:6881"); cur.External != want || cur.Internal != 6881 || cur.Protocol != "fake" {
		t.Fatalf("mapping %+v, want external %v for 6881", cur, want)
	}
	if cur.Expires.IsZero() {
		t.Fatal("a leased mapping has no expiry")
	}
}

// A lease is renewed at half its length, asking for the port granted
// before (a NAT-PMP router may grant another than asked).
func TestRenewsGrantedPort(t *testing.T) {
	g := newFake()
	g.life, g.grant = 100*time.Millisecond, 40000
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc})
	defer m.Close()
	waitFor(t, "renewals", func() bool { n, _, _, _ := g.snapshot(); return n >= 3 })
	_, _, asked, _ := g.snapshot()
	if asked[0] != 6881 {
		t.Fatalf("first asked for %d, want the internal port 6881", asked[0])
	}
	for _, a := range asked[1:] {
		if a != 40000 {
			t.Fatalf("renewal asked for %d, want the granted 40000 (all asked: %v)", a, asked)
		}
	}
	// Each renewal comes well before the lease lapses: at half of it.
	g.mu.Lock()
	times := append([]time.Time(nil), g.times...)
	g.mu.Unlock()
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap >= 90*time.Millisecond {
			t.Fatalf("renewal %d came %v after the last, past most of the 100ms lease", i, gap)
		}
	}
}

// A new local port (the socket replaced) is mapped, the old one removed.
func TestPortChange(t *testing.T) {
	var port atomic.Uint32
	port.Store(6881)
	g := newFake()
	disc, _ := discoverer(g)
	m := Start(Config{Addr: func() netip.AddrPort { return at(uint16(port.Load()))() }, Discover: disc})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	port.Store(7000)
	m.Refresh()
	waitFor(t, "the new port mapped", func() bool { c, _ := m.Current(); return c.Internal == 7000 })
	_, held, _, unmapped := g.snapshot()
	if _, still := held[6881]; still || len(unmapped) == 0 || unmapped[0] != 6881 {
		t.Fatalf("held %v, unmapped %v: the old port wasn't removed", held, unmapped)
	}
}

// A router that stops answering is found again (a new network), in the
// same attempt, not after a backoff.
func TestRediscoversInStep(t *testing.T) {
	first, second := newFake(), newFake()
	second.ext = netip.MustParseAddr("203.0.113.9")
	disc, n := discoverer(first, second)
	m := Start(Config{Addr: at(6881), Discover: disc, Retry: time.Hour})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	first.mu.Lock()
	first.fail = true
	first.mu.Unlock()
	m.Refresh()
	waitFor(t, "the new router's mapping", func() bool {
		c, _ := m.Current()
		return c.External.Addr() == second.ext
	})
	if got := n.Load(); got != 2 {
		t.Fatalf("discovered %d times, want 2", got)
	}
}

// With no router, it reports none and backs off.
func TestNoRouter(t *testing.T) {
	disc, n := discoverer(nil)
	m := Start(Config{Addr: at(6881), Discover: disc, Retry: 50 * time.Millisecond, MaxRetry: 100 * time.Millisecond})
	defer m.Close()
	waitFor(t, "a few tries", func() bool { return n.Load() >= 3 })
	if _, ok := m.Current(); ok {
		t.Fatal("a mapping with no router")
	}
	time.Sleep(150 * time.Millisecond)
	if got := n.Load(); got > 6 {
		t.Fatalf("%d tries in about 350ms: no backoff", got)
	}
}

// No port (a socket being replaced): nothing is asked.
func TestNoPort(t *testing.T) {
	g := newFake()
	disc, n := discoverer(g)
	m := Start(Config{Addr: func() netip.AddrPort { return netip.AddrPort{} }, Discover: disc, Retry: 20 * time.Millisecond})
	time.Sleep(100 * time.Millisecond)
	m.Close()
	if n.Load() != 0 {
		t.Fatal("asked the router with no port to map")
	}
}

// Close removes the mapping held.
func TestCloseUnmaps(t *testing.T) {
	g := newFake()
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc})
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	m.Close()
	m.Close() // twice is fine
	if _, held, _, _ := g.snapshot(); len(held) != 0 {
		t.Fatalf("still held after Close: %v", held)
	}
	if _, ok := m.Current(); ok {
		t.Fatal("Current reports a mapping after Close")
	}
}

// A mapping granted until removed has no expiry.
func TestPermanent(t *testing.T) {
	g := newFake()
	g.life = 0
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	if c, _ := m.Current(); !c.Expires.IsZero() {
		t.Fatalf("a permanent mapping expires %v", c.Expires)
	}
}

// Close may be called from several goroutines at once.
func TestCloseConcurrent(t *testing.T) {
	g := newFake()
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc})
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(m.Close)
	}
	wg.Wait()
	if _, held, _, _ := g.snapshot(); len(held) != 0 {
		t.Fatalf("still held after Close: %v", held)
	}
}

// A forward the router made is removed at Close even when its answer was
// lost (a timeout): it may well have taken effect.
func TestCloseUnmapsUnreported(t *testing.T) {
	g := newFake()
	g.timeout = true
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc, Retry: time.Hour})
	waitFor(t, "a request", func() bool { n, _, _, _ := g.snapshot(); return n >= 1 })
	if _, ok := m.Current(); ok {
		t.Fatal("a mapping reported though the router's address failed")
	}
	m.Close()
	if _, held, _, _ := g.snapshot(); len(held) != 0 {
		t.Fatalf("a forward the router made outlived Close: %v", held)
	}
}

// When the first router refuses, the next is asked.
func TestFallsBackToNextRouter(t *testing.T) {
	refuses, grants := newFake(), newFake()
	refuses.fail = true
	grants.ext = netip.MustParseAddr("203.0.113.9")
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) {
		return []Gateway{refuses, grants}, nil
	}})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { c, ok := m.Current(); return ok && c.External.Addr() == grants.ext })
}

// A socket bound to one address is mapped only by a router forwarding to
// it: another would forward to where nothing (or something else) listens.
func TestBoundAddress(t *testing.T) {
	g := newFake() // forwards to 192.168.1.20
	disc, n := discoverer(g)
	m := Start(Config{Addr: func() netip.AddrPort { return netip.MustParseAddrPort("192.168.1.99:6881") }, Discover: disc,
		Retry: 20 * time.Millisecond})
	waitFor(t, "a discovery", func() bool { return n.Load() >= 1 })
	time.Sleep(50 * time.Millisecond)
	m.Close()
	if maps, _, _, _ := g.snapshot(); maps != 0 {
		t.Fatalf("asked a router forwarding to 192.168.1.20 to map a socket on 192.168.1.99 (%d requests)", maps)
	}
	same := newFake()
	disc2, _ := discoverer(same)
	m2 := Start(Config{Addr: func() netip.AddrPort { return netip.MustParseAddrPort("192.168.1.20:6881") }, Discover: disc2})
	defer m2.Close()
	waitFor(t, "a mapping for the router's address", func() bool { _, ok := m2.Current(); return ok })
}

// A loopback socket is never mapped.
func TestLoopbackNotMapped(t *testing.T) {
	disc, n := discoverer(newFake())
	m := Start(Config{Addr: func() netip.AddrPort { return netip.MustParseAddrPort("127.0.0.1:6881") }, Discover: disc,
		Retry: 20 * time.Millisecond})
	time.Sleep(100 * time.Millisecond)
	m.Close()
	if n.Load() != 0 {
		t.Fatal("asked a router to map a loopback socket")
	}
}

// Refresh finds the router again even when the one known still answers:
// this host's address on it may have changed, and an old mapping would
// forward to the old one.
func TestRefreshNewLocalAddress(t *testing.T) {
	before, after := newFake(), newFake()
	after.local = netip.MustParseAddr("192.168.1.77")
	disc, n := discoverer(before, after)
	m := Start(Config{Addr: at(6881), Discover: disc, Retry: time.Hour})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	m.Refresh()
	waitFor(t, "a second discovery", func() bool { return n.Load() == 2 })
	waitFor(t, "the new mapping", func() bool {
		_, held, _, _ := after.snapshot()
		return len(held) == 1
	})
	if _, held, _, _ := before.snapshot(); len(held) != 0 {
		t.Fatalf("the old mapping (to the old address) wasn't removed: %v", held)
	}
}

// An expired mapping isn't reported.
func TestCurrentExpired(t *testing.T) {
	m := &Mapper{cur: Mapping{Internal: 6881, Expires: time.Now().Add(-time.Second)}, ok: true}
	if _, ok := m.Current(); ok {
		t.Fatal("an expired mapping reported as held")
	}
}

// A positive lifetime under a second is a second, not zero: zero deletes
// to NAT-PMP and is forever to UPnP.
func TestLeaseSeconds(t *testing.T) {
	for d, want := range map[time.Duration]uint32{0: 0, time.Millisecond: 1, time.Second: 1, 1500 * time.Millisecond: 2, time.Hour: 3600} {
		if got := leaseSeconds(d); got != want {
			t.Errorf("leaseSeconds(%v) = %d, want %d", d, got, want)
		}
	}
}

// A forward made by a router whose address then can't be had is removed at
// once, not left forwarding while another router's mapping is in use.
func TestUnusableForwardRemoved(t *testing.T) {
	noAddr, grants := newFake(), newFake()
	noAddr.extFail = true
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) {
		return []Gateway{noAddr, grants}, nil
	}})
	defer m.Close()
	waitFor(t, "the second router's mapping", func() bool { _, ok := m.Current(); return ok })
	if _, held, _, _ := noAddr.snapshot(); len(held) != 0 {
		t.Fatalf("the first router still forwards %v while the second's mapping is used", held)
	}
}

// A renumbered host doesn't renew through the router it moved away from
// (its mapping forwards to the old address): it finds the router again.
func TestRenumberedRediscovers(t *testing.T) {
	g := newFake()
	g.life = 100 * time.Millisecond
	disc, n := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	g.mu.Lock()
	g.moved = true
	g.mu.Unlock()
	waitFor(t, "a rediscovery at renewal", func() bool { return n.Load() >= 2 })
}

// A router that fails many requests before granting one leaves nothing
// behind: the live forward is still the one removed at Close.
func TestFlakyRouterCleanup(t *testing.T) {
	g := newFake()
	g.flaky = 12
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc, Retry: time.Millisecond, MaxRetry: time.Millisecond})
	waitFor(t, "a mapping after the failures", func() bool { _, ok := m.Current(); return ok })
	m.Close()
	if _, held, _, _ := g.snapshot(); len(held) != 0 {
		t.Fatalf("still held after Close: %v", held)
	}
}

// A live forward whose renewal the router refuses is still removed: the
// router keeps it until its lease ends, or forever if permanent.
func TestRefusedRenewalRemoved(t *testing.T) {
	g := newFake()
	g.life = 100 * time.Millisecond
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc, Retry: time.Hour})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	g.mu.Lock()
	g.fail = true
	g.mu.Unlock()
	waitFor(t, "the refused forward removed", func() bool { _, held, _, _ := g.snapshot(); return len(held) == 0 })
}

// A first router whose reply was lost (it may have made the forward) has
// it deleted before the next router is asked: not left forwarding while
// the second's mapping is used.
func TestLostReplyOnFirstRouterRemoved(t *testing.T) {
	lost, grants := newFake(), newFake()
	lost.timeout = true
	grants.ext = netip.MustParseAddr("203.0.113.9")
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) {
		return []Gateway{lost, grants}, nil
	}})
	defer m.Close()
	waitFor(t, "the second router's mapping", func() bool { c, ok := m.Current(); return ok && c.External.Addr() == grants.ext })
	if _, held, _, _ := lost.snapshot(); len(held) != 0 {
		t.Fatalf("the first router still forwards %v while the second's mapping is used", held)
	}
}

// A request the router refuses (UPnP's 718: the port is another host's)
// leaves that forward alone: deleting by port would take theirs.
func TestRefusedLeavesOthersForward(t *testing.T) {
	g := newFake()
	g.held[6881] = 6881 // another host's
	g.fail = true
	disc, _ := discoverer(g)
	m := Start(Config{Addr: at(6881), Discover: disc, Retry: 10 * time.Millisecond, MaxRetry: 10 * time.Millisecond})
	waitFor(t, "a few refusals", func() bool { n, _, _, _ := g.snapshot(); return n >= 3 })
	m.Close()
	if _, held, _, unmapped := g.snapshot(); held[6881] != 6881 || len(unmapped) != 0 {
		t.Fatalf("another host's forward deleted: held %v, unmapped %v", held, unmapped)
	}
}

// A forward whose delete failed when another router was asked is deleted
// later (here at Close), not forgotten.
func TestOrphanRetried(t *testing.T) {
	lost, grants := newFake(), newFake()
	lost.timeout, lost.unmapFail = true, 1 // its reply lost, then unreachable once
	grants.ext = netip.MustParseAddr("203.0.113.9")
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) {
		return []Gateway{lost, grants}, nil
	}})
	waitFor(t, "the second router's mapping", func() bool { c, ok := m.Current(); return ok && c.External.Addr() == grants.ext })
	m.Close()
	if _, held, _, _ := lost.snapshot(); len(held) != 0 {
		t.Fatalf("the first router's forward, whose delete failed once, outlived Close: %v", held)
	}
}

// A lease runs from the grant, not from before a slow discovery: a short
// one isn't reported expired the moment it's granted.
func TestLeaseFromGrant(t *testing.T) {
	g := newFake()
	g.life = time.Second
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) {
		time.Sleep(700 * time.Millisecond) // a slow search
		return []Gateway{g}, nil
	}})
	defer m.Close()
	waitFor(t, "a mapping reported held", func() bool { _, ok := m.Current(); return ok })
	// 400ms on, before its renewal at half the lease: timed from before the
	// 700ms search, it would have lapsed already.
	time.Sleep(400 * time.Millisecond)
	if _, ok := m.Current(); !ok {
		t.Fatal("a one-second lease reported expired 400ms after its grant")
	}
	// Nor renewed at once, as if half of it had already passed.
	if n, _, _, _ := g.snapshot(); n != 1 {
		t.Fatalf("%d requests within 400ms of a one-second grant, want 1 (renewal at half the lease)", n)
	}
}

// A socket replaced while discovery runs isn't mapped at its old port.
func TestChangedDuringDiscovery(t *testing.T) {
	var port atomic.Uint32
	port.Store(6881)
	g := newFake()
	release := make(chan struct{})
	var once sync.Once
	m := Start(Config{Addr: func() netip.AddrPort { return at(uint16(port.Load()))() }, Discover: func(context.Context) ([]Gateway, error) {
		once.Do(func() { <-release }) // the first discovery waits for the change
		return []Gateway{g}, nil
	}})
	defer m.Close()
	time.Sleep(50 * time.Millisecond)
	port.Store(7000)
	close(release)
	waitFor(t, "the new port mapped", func() bool { c, ok := m.Current(); return ok && c.Internal == 7000 })
	if _, held, asked, _ := g.snapshot(); held[6881] != 0 || asked[0] != 7000 {
		t.Fatalf("held %v, asked %v: the replaced socket's port was asked for", held, asked)
	}
}

// With a forward already orphaned and the next one's delete failing too,
// no more are asked for until they go: none is forgotten.
func TestStuckCleanupStopsAsking(t *testing.T) {
	a, b, c := newFake(), newFake(), newFake()
	a.timeout, a.unmapFail = true, 100
	b.timeout, b.unmapFail = true, 100
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) {
		return []Gateway{a, b, c}, nil
	}, Retry: time.Hour})
	waitFor(t, "the second router asked", func() bool { n, _, _, _ := b.snapshot(); return n >= 1 })
	time.Sleep(50 * time.Millisecond)
	if n, _, _, _ := c.snapshot(); n != 0 {
		t.Fatalf("a third router was asked (%d) with two forwards not yet deleted", n)
	}
	m.Close()
}

// At Close, an orphan on an unreachable router doesn't use up the time
// for deleting the live forward: that one goes first, each on its own
// bound.
func TestCloseLiveBeforeOrphan(t *testing.T) {
	stuck, live := &slowUnmap{fakeGateway: newFake()}, newFake()
	stuck.timeout, stuck.unmapFail = true, 1 // reply lost; first delete fails: orphaned
	live.ext = netip.MustParseAddr("203.0.113.9")
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) {
		return []Gateway{stuck, live}, nil
	}})
	waitFor(t, "the live mapping", func() bool { c, ok := m.Current(); return ok && c.External.Addr() == live.ext })
	stuck.mu.Lock()
	stuck.hang = true // its router unreachable now: deletes wait out their bound
	stuck.mu.Unlock()
	m.Close()
	if _, held, _, _ := live.snapshot(); len(held) != 0 {
		t.Fatalf("the live forward outlived Close behind an unreachable orphan: %v", held)
	}
}

// slowUnmap is a router whose deletes, once hang is set, wait for the
// request's context to end.
type slowUnmap struct {
	*fakeGateway
	hang bool
}

func (g *slowUnmap) Unmap(ctx context.Context, internal, external uint16) error {
	g.mu.Lock()
	hang := g.hang
	g.mu.Unlock()
	if hang {
		<-ctx.Done()
		return ctx.Err()
	}
	return g.fakeGateway.Unmap(ctx, internal, external)
}

// Renewal checks the bound address too: a socket now bound to an address
// the router doesn't forward to isn't renewed.
func TestRenewalChecksBoundAddress(t *testing.T) {
	var addr atomic.Value
	addr.Store(netip.AddrPortFrom(netip.IPv4Unspecified(), 6881))
	g := newFake() // forwards to 192.168.1.20
	g.life = 100 * time.Millisecond
	disc, _ := discoverer(g)
	m := Start(Config{Addr: func() netip.AddrPort { return addr.Load().(netip.AddrPort) }, Discover: disc, Retry: time.Hour})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	addr.Store(netip.MustParseAddrPort("192.168.1.99:6881"))
	// Both: Current clears before the forward's delete.
	waitFor(t, "the mapping dropped and its forward deleted", func() bool {
		_, ok := m.Current()
		_, held, _, _ := g.snapshot()
		return !ok && len(held) == 0
	})
}

// sweepingGateway is a router that can list its table: sweep counts its
// calls.
type sweepingGateway struct {
	*fakeGateway
	sweeps atomic.Int32
	keep   atomic.Uint32
	fails  atomic.Int32  // the first fails sweeps are cut short
	slow   time.Duration // each sweep runs this long, or until its deadline
}

func (g *sweepingGateway) sweep(ctx context.Context, keep uint16) (int, error) {
	g.sweeps.Add(1)
	g.keep.Store(uint32(keep))
	if g.slow > 0 {
		select {
		case <-time.After(g.slow):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	if g.fails.Add(-1) >= 0 {
		return 0, context.DeadlineExceeded
	}
	return 0, nil
}

// An earlier run's leftovers are swept once per Mapper, on the router that
// granted, keeping the port it maps: not on every renewal.
func TestSweepOnce(t *testing.T) {
	g := &sweepingGateway{fakeGateway: newFake()}
	g.life = 100 * time.Millisecond
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) { return []Gateway{g}, nil }})
	defer m.Close()
	waitFor(t, "renewals", func() bool { n, _, _, _ := g.snapshot(); return n >= 3 })
	m.Refresh()
	waitFor(t, "a rediscovery's mapping", func() bool { n, _, _, _ := g.snapshot(); return n >= 4 })
	if n := g.sweeps.Load(); n != 1 || g.keep.Load() != 6881 {
		t.Fatalf("swept %d times (keeping %d), want once, keeping 6881", n, g.keep.Load())
	}
}

// A sweep cut short is tried again at the next renewal, and done once it
// finishes.
func TestSweepRetried(t *testing.T) {
	g := &sweepingGateway{fakeGateway: newFake()}
	g.life = 100 * time.Millisecond
	g.fails.Store(2)
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) { return []Gateway{g}, nil }})
	defer m.Close()
	waitFor(t, "renewals", func() bool { n, _, _, _ := g.snapshot(); return n >= 6 })
	if n := g.sweeps.Load(); n != 3 {
		t.Fatalf("swept %d times, want 3 (two cut short, then one that finished)", n)
	}
}

// A slow sweep doesn't push a short lease's renewal past its expiry: it
// gets half the wait, and the rest is less its time.
func TestSlowSweepRenewsInTime(t *testing.T) {
	g := &sweepingGateway{fakeGateway: newFake(), slow: time.Second}
	g.life = 400 * time.Millisecond
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) { return []Gateway{g}, nil }})
	defer m.Close()
	waitFor(t, "a renewal", func() bool { n, _, _, _ := g.snapshot(); return n >= 2 })
	g.mu.Lock()
	gap := g.times[1].Sub(g.times[0])
	g.mu.Unlock()
	if gap >= 400*time.Millisecond {
		t.Fatalf("renewed %v after the grant, past the 400ms lease", gap)
	}
}

// A router whose sweeps never finish isn't listed at every renewal: after
// maxSweeps tries, the run gives up on it.
func TestSweepGivesUp(t *testing.T) {
	g := &sweepingGateway{fakeGateway: newFake()}
	g.life = 60 * time.Millisecond
	g.fails.Store(1000)
	m := Start(Config{Addr: at(6881), Discover: func(context.Context) ([]Gateway, error) { return []Gateway{g}, nil }})
	defer m.Close()
	waitFor(t, "many renewals", func() bool { n, _, _, _ := g.snapshot(); return n >= 8 })
	if n := g.sweeps.Load(); n != maxSweeps {
		t.Fatalf("swept %d times, want %d", n, maxSweeps)
	}
}
