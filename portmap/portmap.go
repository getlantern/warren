// Package portmap asks the local router to forward a UDP port, by NAT-PMP or
// UPnP IGD, so strangers reach a socket behind it: what makes a device on a
// home connection reachable enough to route for an overlay (endpoint's
// Config.PortMap).
//
// It asks for the same external port as the internal one. DHT peers learn a
// node's address from where its packets come from, and a UPnP router
// typically forwards inbound to a mapping but sends outbound traffic through
// ordinary masquerading, which keeps the internal port when it can: only a
// same-port mapping then matches what peers see. A NAT-PMP router (and PCP,
// by RFC 6887) uses the mapping for outbound traffic too, so a different
// port it grants works there.
package portmap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// Gateway is a router that forwards ports.
type Gateway interface {
	// Protocol names how it's asked: "NAT-PMP" or "UPnP".
	Protocol() string
	// Local is this host's address as the router sees it: where its
	// mappings forward to.
	Local() netip.Addr
	// Moved reports whether this host's address toward the router is no
	// longer Local (renumbered): its mappings forward to the old one.
	Moved() bool
	// External is the router's outside address.
	External(ctx context.Context) (netip.Addr, error)
	// Map forwards UDP external to this host's internal port for about
	// lifetime, returning the port granted and for how long (0: until
	// removed). A definite refusal wraps ErrRefused; any other error may
	// have come after the router made the mapping, which Unmap removes.
	Map(ctx context.Context, internal, external uint16, lifetime time.Duration) (granted uint16, life time.Duration, err error)
	// Unmap removes a mapping Map made, succeeding if there was none (a
	// request whose reply was lost may or may not have made it).
	Unmap(ctx context.Context, internal, external uint16) error
}

// Mapping is a port the router forwards.
type Mapping struct {
	Protocol string         // "NAT-PMP" or "UPnP"
	External netip.AddrPort // the router's outside address, and the port it forwards
	Internal uint16         // the local port it forwards to
	Expires  time.Time      // zero if until removed
}

// Config sets up a Mapper.
type Config struct {
	// Addr is the local UDP socket's address, read before each request;
	// invalid while there's none (a socket being replaced). A loopback
	// address is never mapped, and one bound to a specific address is
	// mapped only by a router that forwards to that address.
	Addr func() netip.AddrPort
	// Discover finds the routers to ask, in order; Discover if nil. It's
	// given discoverBound: past it, the attempt fails and is retried.
	Discover func(ctx context.Context) ([]Gateway, error)
	// Lifetime is the lease asked for (two hours if zero, a second at
	// least); a mapping is renewed at half what's granted.
	Lifetime time.Duration
	// Retry is the first wait after a failure (a minute if zero), doubling
	// to MaxRetry (30 minutes if zero): most networks have no router that
	// maps, and asking costs a multicast search.
	Retry, MaxRetry time.Duration
}

const (
	defaultLifetime = 2 * time.Hour
	defaultRetry    = time.Minute
	defaultMaxRetry = 30 * time.Minute
	// renewPermanent is how often a mapping granted until removed is asked
	// for again: routers forget them across reboots.
	renewPermanent = 20 * time.Minute
	callBound      = 10 * time.Second // the requests to a router, after discovery
	discoverBound  = 30 * time.Second // Discover in all (each phase has its own bound)
	unmapBound     = 2 * time.Second
	// maxSweeps bounds the sweeps tried in a run that don't finish: a
	// router that answers the end of its table with some other error
	// never lets one finish, and listing it at every renewal helps no one.
	maxSweeps = 3
)

// grant is a forward the mapper may have made: asked for (answered or
// not: a reply can be lost after the router acted), and not yet removed.
type grant struct {
	gw                 Gateway
	internal, external uint16
}

// Mapper keeps a port mapped while it runs.
type Mapper struct {
	cfg     Config
	refresh chan struct{}
	done    chan struct{}
	close   sync.Once
	wg      sync.WaitGroup

	mu     sync.Mutex
	cur    Mapping
	ok     bool
	gw     Gateway // the one cur came from
	stale  bool    // Refresh: find the router again before renewing
	swept  bool    // an earlier run's leftovers swept from a router (once it finishes)
	sweeps int     // sweeps tried that didn't finish
	last   *grant  // the forward last asked for, until a delete confirms it gone
	// orphan is one whose delete failed when another was asked for (a
	// router unreachable just then), retried at each release.
	orphan *grant
}

// Start maps cfg.Addr's port until Close.
func Start(cfg Config) *Mapper {
	if cfg.Discover == nil {
		cfg.Discover = Discover
	}
	if cfg.Lifetime == 0 {
		cfg.Lifetime = defaultLifetime
	}
	cfg.Lifetime = max(cfg.Lifetime, time.Second)
	if cfg.Retry == 0 {
		cfg.Retry = defaultRetry
	}
	if cfg.MaxRetry == 0 {
		cfg.MaxRetry = defaultMaxRetry
	}
	m := &Mapper{cfg: cfg, refresh: make(chan struct{}, 1), done: make(chan struct{})}
	m.wg.Go(m.run)
	return m
}

// Current is the mapping held now, if any (an expired one isn't).
func (m *Mapper) Current() (Mapping, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ok || (!m.cur.Expires.IsZero() && !time.Now().Before(m.cur.Expires)) {
		return Mapping{}, false
	}
	return m.cur, true
}

// Refresh asks again at once, finding the router afresh: the network
// changed, and with it maybe the router, or this host's address on it.
func (m *Mapper) Refresh() {
	m.mu.Lock()
	m.stale = true
	m.mu.Unlock()
	select {
	case m.refresh <- struct{}{}:
	default:
	}
}

// Close stops, removing the forwards it made (each delete bounded: a
// router gone doesn't hold it up for long; leases end them anyway). It may be called more than
// once, concurrently.
func (m *Mapper) Close() {
	m.close.Do(func() {
		close(m.done)
		m.wg.Wait()
		m.release(context.Background()) // each delete bounded by unmapBound
		m.mu.Lock()
		m.ok = false
		m.mu.Unlock()
	})
}

func (m *Mapper) run() {
	retry := time.Duration(0) // the backoff after the last failure
	wait := time.Duration(0)
	for {
		t := time.NewTimer(wait)
		select {
		case <-m.done:
			t.Stop()
			return
		case <-m.refresh:
			t.Stop()
			retry = 0
		case <-t.C:
		}
		var err error
		wait, err = m.step()
		if err != nil {
			retry = min(max(2*retry, m.cfg.Retry), m.cfg.MaxRetry)
			wait = retry
		} else {
			retry = 0
		}
	}
}

var errNoAddr = errors.New("portmap: no socket to map")

// step asks for the mapping once, returning when to ask again.
func (m *Mapper) step() (time.Duration, error) {
	parent, stop := context.WithCancel(context.Background())
	defer stop()
	go func() { // Close doesn't wait out a router that won't answer
		select {
		case <-m.done:
			stop()
		case <-parent.Done():
		}
	}()
	ctx, cancel := context.WithTimeout(parent, callBound)
	defer cancel()
	addr := m.cfg.Addr()
	m.mu.Lock()
	cur, ok, gw, stale := m.cur, m.ok, m.gw, m.stale
	m.stale = false
	m.mu.Unlock()
	if !addr.IsValid() || addr.Port() == 0 || addr.Addr().IsLoopback() {
		m.set(Mapping{}, false, nil)
		m.release(ctx)
		return 0, errNoAddr
	}
	port := addr.Port()
	bound := addr.Addr().Unmap()
	forwardsHere := func(gw Gateway) bool { return bound.IsUnspecified() || gw.Local() == bound }
	if ok && !stale && gw != nil && cur.Internal == port && !gw.Moved() && forwardsHere(gw) {
		got, next, err := m.ask(ctx, gw, port, cur.External.Port()) // renewing
		if err == nil {
			m.set(got, true, gw)
			return m.sweepOnce(ctx, gw, port, next), nil // an interrupted sweep tried again
		}
		// The router known didn't answer: maybe the network changed.
	}
	// Afresh: whatever was mapped goes (another port, or another router's
	// view of us), and the routers are found again, on discovery's own
	// budget; then the requests get theirs.
	m.set(Mapping{}, false, nil)
	m.release(ctx)
	dctx, dcancel := context.WithTimeout(parent, discoverBound)
	gws, err := m.cfg.Discover(dctx)
	dcancel()
	if err != nil {
		return 0, err
	}
	ctx, cancel = context.WithTimeout(parent, callBound)
	defer cancel()
	var errs []error
	for _, gw := range gws {
		if m.changed(addr) { // the socket or network changed while discovering: start over
			return 0, nil
		}
		if !forwardsHere(gw) {
			errs = append(errs, fmt.Errorf("%s forwards to %v, not the socket's %v", gw.Protocol(), gw.Local(), bound))
			continue
		}
		got, next, err := m.ask(ctx, gw, port, port) // the same port: see the package doc
		if err == nil {
			if m.changed(addr) { // overtaken while asking: not current
				m.release(ctx)
				return 0, nil
			}
			m.set(got, true, gw)
			return m.sweepOnce(ctx, gw, port, next), nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", gw.Protocol(), err))
	}
	if len(errs) == 0 {
		return 0, errors.New("portmap: no router to ask")
	}
	return 0, errors.Join(errs...)
}

// ask asks gw to forward external to port. The forward is recorded as
// last before asking, answered or not: a request whose reply is lost may
// still have taken effect, and deleting one that wasn't made is harmless.
// A different forward recorded before is deleted first.
func (m *Mapper) ask(ctx context.Context, gw Gateway, port, external uint16) (Mapping, time.Duration, error) {
	g := grant{gw, port, external}
	m.mu.Lock()
	prev := m.last
	m.mu.Unlock()
	renewing := prev != nil && *prev == g
	if prev != nil && !renewing {
		m.release(ctx)
		m.mu.Lock()
		stuck := m.last != nil && m.orphan != nil
		if m.last != nil && m.orphan == nil { // its delete failed: kept for the next try, not overwritten
			m.orphan, m.last = m.last, nil
		}
		m.mu.Unlock()
		if stuck { // both slots hold forwards not yet deleted: make no more until they go
			return Mapping{}, 0, errors.New("portmap: earlier forwards not yet deleted")
		}
	}
	m.mu.Lock()
	m.last = &g
	m.mu.Unlock()
	grantedAt := time.Now() // the lease runs from the request (the router starts it on acting), not from before discovery
	granted, life, err := gw.Map(ctx, port, external, m.cfg.Lifetime)
	if err != nil {
		if errors.Is(err, ErrRefused) && !renewing {
			// Nothing was made, and the port may be another host's (UPnP's
			// 718, ConflictInMappingEntry): deleting it by port would take
			// their forward. A refused renewal keeps the record: ours is
			// still there.
			m.mu.Lock()
			if m.last != nil && *m.last == g {
				m.last = nil
			}
			m.mu.Unlock()
		}
		return Mapping{}, 0, err
	}
	if granted == 0 {
		return Mapping{}, 0, errors.New("router granted no port")
	}
	m.mu.Lock()
	m.last = &grant{gw, port, granted}
	m.mu.Unlock()
	ext, err := gw.External(ctx)
	if err != nil {
		m.release(ctx) // unusable without its address: not left forwarding
		return Mapping{}, 0, err
	}
	next, expires := renewPermanent, time.Time{}
	if life > 0 {
		// Half the lease from the grant, less the address lookup's time:
		// well before it lapses, however short.
		next, expires = max(life/2-time.Since(grantedAt), 0), grantedAt.Add(life)
	}
	return Mapping{Protocol: gw.Protocol(), External: netip.AddrPortFrom(ext.Unmap(), granted), Internal: port, Expires: expires}, next, nil
}

// release deletes the forward last asked for, then an orphan, forgetting
// each once the router confirms (or says there was none). Each delete has
// its own unmapBound, the current one first: an unreachable orphan's
// router can't starve it.
func (m *Mapper) release(ctx context.Context) {
	m.mu.Lock()
	last, orphan := m.last, m.orphan
	m.mu.Unlock()
	unmap := func(g *grant) bool {
		dctx, cancel := context.WithTimeout(ctx, unmapBound)
		defer cancel()
		return g.gw.Unmap(dctx, g.internal, g.external) == nil
	}
	if last != nil && unmap(last) {
		m.mu.Lock()
		if m.last == last {
			m.last = nil
		}
		m.mu.Unlock()
	}
	if orphan != nil && unmap(orphan) {
		m.mu.Lock()
		if m.orphan == orphan {
			m.orphan = nil
		}
		m.mu.Unlock()
	}
}

// sweepOnce removes what an earlier run left on gw (a UPnP router:
// NAT-PMP's leases always end, and it can't list its table), until one
// sweep finishes; one cut short is tried again at the next renewal. It
// gets at most half of next, the wait before renewing, and returns that
// wait less the sweep's time, so a short lease is still renewed in time.
func (m *Mapper) sweepOnce(ctx context.Context, gw Gateway, keep uint16, next time.Duration) time.Duration {
	s, ok := gw.(interface {
		sweep(context.Context, uint16) (int, error)
	})
	if !ok || m.swept {
		return next
	}
	start := time.Now()
	sctx, cancel := context.WithTimeout(ctx, next/2)
	defer cancel()
	if _, err := s.sweep(sctx, keep); err == nil {
		m.swept = true
	} else if m.sweeps++; m.sweeps >= maxSweeps {
		m.swept = true // tried enough
	}
	return max(next-time.Since(start), 0)
}

// changed reports whether the socket or network moved on since addr was
// read: another socket's address, or a Refresh.
func (m *Mapper) changed(addr netip.AddrPort) bool {
	m.mu.Lock()
	stale := m.stale
	m.mu.Unlock()
	return stale || m.cfg.Addr() != addr
}

func (m *Mapper) set(cur Mapping, ok bool, gw Gateway) {
	m.mu.Lock()
	m.cur, m.ok, m.gw = cur, ok, gw
	m.mu.Unlock()
}
