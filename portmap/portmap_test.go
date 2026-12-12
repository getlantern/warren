package portmap

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeGateway grants what it's asked, unless told otherwise, and records
// the mappings it holds.
type fakeGateway struct {
	mu       sync.Mutex
	ext      netip.Addr
	life     time.Duration     // granted; 0 until removed
	grant    uint16            // granted instead of what's asked, if set
	fail     bool              // Map fails
	held     map[uint16]uint16 // internal → external
	maps     int
	unmapped []uint16 // internal ports, in order
	asked    []uint16 // external ports asked for, in order
}

func newFake() *fakeGateway {
	return &fakeGateway{ext: netip.MustParseAddr("198.51.100.7"), life: time.Hour, held: map[uint16]uint16{}}
}

func (g *fakeGateway) Protocol() string { return "fake" }

func (g *fakeGateway) External(context.Context) (netip.Addr, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ext, nil
}

func (g *fakeGateway) Map(_ context.Context, internal, external uint16, _ time.Duration) (uint16, time.Duration, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maps++
	g.asked = append(g.asked, external)
	if g.fail {
		return 0, 0, errors.New("no answer")
	}
	if g.grant != 0 {
		external = g.grant
	}
	g.held[internal] = external
	return external, g.life, nil
}

func (g *fakeGateway) Unmap(_ context.Context, internal, _ uint16) error {
	g.mu.Lock()
	defer g.mu.Unlock()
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

func discoverer(gws ...*fakeGateway) (func(context.Context) (Gateway, error), *atomic.Int32) {
	var n atomic.Int32
	return func(context.Context) (Gateway, error) {
		i := int(n.Add(1)) - 1
		if i >= len(gws) {
			i = len(gws) - 1
		}
		if gws[i] == nil {
			return nil, errors.New("no router")
		}
		return gws[i], nil
	}, &n
}

// It asks for the same external port as the internal one, and reports
// what's granted.
func TestMapsSamePort(t *testing.T) {
	g := newFake()
	disc, _ := discoverer(g)
	m := Start(Config{Port: func() uint16 { return 6881 }, Discover: disc})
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
	old := minRenew
	minRenew = 10 * time.Millisecond
	defer func() { minRenew = old }()
	g := newFake()
	g.life, g.grant = 100*time.Millisecond, 40000
	disc, _ := discoverer(g)
	m := Start(Config{Port: func() uint16 { return 6881 }, Discover: disc})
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
}

// A new local port (the socket replaced) is mapped, the old one removed.
func TestPortChange(t *testing.T) {
	var port atomic.Uint32
	port.Store(6881)
	g := newFake()
	disc, _ := discoverer(g)
	m := Start(Config{Port: func() uint16 { return uint16(port.Load()) }, Discover: disc})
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
	m := Start(Config{Port: func() uint16 { return 6881 }, Discover: disc, Retry: time.Hour})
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
	m := Start(Config{Port: func() uint16 { return 6881 }, Discover: disc, Retry: 50 * time.Millisecond, MaxRetry: 100 * time.Millisecond})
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
	m := Start(Config{Port: func() uint16 { return 0 }, Discover: disc, Retry: 20 * time.Millisecond})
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
	m := Start(Config{Port: func() uint16 { return 6881 }, Discover: disc})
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
	m := Start(Config{Port: func() uint16 { return 6881 }, Discover: disc})
	defer m.Close()
	waitFor(t, "a mapping", func() bool { _, ok := m.Current(); return ok })
	if c, _ := m.Current(); !c.Expires.IsZero() {
		t.Fatalf("a permanent mapping expires %v", c.Expires)
	}
}
