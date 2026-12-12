package endpoint

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/portmap"
)

// loopRouter is a router on loopback: its outside address is 127.0.0.1,
// what peers here reflect, and it grants the port asked for unless told
// another.
type loopRouter struct {
	mu       sync.Mutex
	grant    uint16 // granted instead of what's asked, if set
	held     map[uint16]uint16
	unmapped int
}

func (r *loopRouter) Protocol() string { return "loop" }

func (r *loopRouter) External(context.Context) (netip.Addr, error) {
	return netip.MustParseAddr("127.0.0.1"), nil
}

func (r *loopRouter) Map(_ context.Context, internal, external uint16, _ time.Duration) (uint16, time.Duration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.grant != 0 {
		external = r.grant
	}
	r.held[internal] = external
	return external, time.Hour, nil
}

func (r *loopRouter) Unmap(_ context.Context, internal, _ uint16) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.held, internal)
	r.unmapped++
	return nil
}

// mapping is a read-only endpoint behind router that would wait an hour
// for its address to hold, but for a mapping.
func mapping(t *testing.T, seed netip.AddrPort, router *loopRouter) *Endpoint {
	t.Helper()
	e, err := New(Config{
		DHT: member(true), DHTAddr: "127.0.0.1:0", DataIP: net.IPv4(127, 0, 0, 1),
		Promote: true, PromoteAfter: time.Hour, PromoteTrial: time.Minute, PromoteCheck: 50 * time.Millisecond,
		PortMap: true, portmapDiscover: func(context.Context) (portmap.Gateway, error) { return router, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := e.DHT().Bootstrap(ctx, []netip.AddrPort{seed}); err != nil {
		t.Fatal(err)
	}
	return e
}

// A router forwarding the port peers see lets an endpoint try routing at
// once: no hour's wait for its address to hold.
func TestPortMapPromotesAtOnce(t *testing.T) {
	seed := network(t, 8)
	router := &loopRouter{held: map[uint16]uint16{}}
	e := mapping(t, seed, router)
	waitRole(t, e, RoleTrying, 10*time.Second)
	m, ok := e.PortMapping()
	if !ok || m.Internal != e.DHT().Addr().Port() || m.External.Port() != m.Internal {
		t.Fatalf("mapping %+v (held %v), want the DHT port %d forwarded as itself", m, ok, e.DHT().Addr().Port())
	}
}

// A mapping on a port peers don't see us at (the router's, not the one our
// traffic leaves from) doesn't count: the endpoint waits as without one.
func TestPortMapOtherPortWaits(t *testing.T) {
	seed := network(t, 8)
	router := &loopRouter{held: map[uint16]uint16{}, grant: 1}
	e := mapping(t, seed, router)
	// The evidence in: a mapping held, and a quorum on the address.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		_, mapped := e.PortMapping()
		if mapped && quorum(t, e).IsValid() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no mapping, or no quorum on the address")
		}
	}
	time.Sleep(300 * time.Millisecond) // several checks with the evidence in
	if got := e.Role(); got != RoleReadOnly {
		t.Fatalf("role %v with a mapping on another port, want read-only (waiting PromoteAfter)", got)
	}
}

// quorum is the external address the IPv4 node's reflections agree on.
func quorum(t *testing.T, e *Endpoint) netip.Addr {
	t.Helper()
	var ext netip.Addr
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = e.DHT().InspectEach(ctx, func(addr netip.AddrPort, d *dht.Node) {
		if addr.Addr().Is4() {
			ext = d.Reachability().External
		}
	})
	return ext
}

// Close removes the mapping.
func TestPortMapClose(t *testing.T) {
	router := &loopRouter{held: map[uint16]uint16{}}
	e, err := New(Config{DHT: member(true), DHTAddr: "127.0.0.1:0", PortMap: true,
		portmapDiscover: func(context.Context) (portmap.Gateway, error) { return router, nil }})
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, ok := e.PortMapping(); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no mapping")
		}
	}
	e.Close()
	router.mu.Lock()
	defer router.mu.Unlock()
	if len(router.held) != 0 || router.unmapped != 1 {
		t.Fatalf("after Close: held %v, %d unmapped; want none held, 1 unmapped", router.held, router.unmapped)
	}
}

// PortMap refuses RelayOnly, which never lets strangers reach it.
func TestPortMapRelayOnly(t *testing.T) {
	if _, err := New(Config{DHT: member(true), DHTAddr: "127.0.0.1:0", PortMap: true, RelayOnly: true}); err == nil {
		t.Fatal("PortMap with RelayOnly was accepted")
	}
}
