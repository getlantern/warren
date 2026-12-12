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
	"net/netip"
	"sync"
	"time"
)

// Gateway is a router that forwards ports.
type Gateway interface {
	// Protocol names how it's asked: "NAT-PMP" or "UPnP".
	Protocol() string
	// External is the router's outside address.
	External(ctx context.Context) (netip.Addr, error)
	// Map forwards UDP external to this host's internal port for about
	// lifetime, returning the port granted and for how long (0: until
	// removed).
	Map(ctx context.Context, internal, external uint16, lifetime time.Duration) (granted uint16, life time.Duration, err error)
	// Unmap removes a mapping Map made.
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
	// Port is the local UDP port to map, read before each request: 0 while
	// there's none (a socket being replaced).
	Port func() uint16
	// Discover finds the router; Discover (NAT-PMP, then UPnP) if nil.
	Discover func(ctx context.Context) (Gateway, error)
	// Lifetime is the lease asked for (two hours if zero); a mapping is
	// renewed at half what's granted.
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
	callBound      = 10 * time.Second
	unmapBound     = 2 * time.Second
)

// minRenew is the soonest a mapping is renewed, however short its lease.
var minRenew = 30 * time.Second

// Mapper keeps a port mapped while it runs.
type Mapper struct {
	cfg     Config
	refresh chan struct{}
	done    chan struct{}
	wg      sync.WaitGroup

	mu  sync.Mutex
	cur Mapping
	ok  bool
	gw  Gateway // loop goroutine only, but read by Close after it stops
}

// Start maps cfg.Port until Close.
func Start(cfg Config) *Mapper {
	if cfg.Discover == nil {
		cfg.Discover = Discover
	}
	if cfg.Lifetime == 0 {
		cfg.Lifetime = defaultLifetime
	}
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

// Current is the mapping held now, if any.
func (m *Mapper) Current() (Mapping, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur, m.ok
}

// Refresh asks again at once, finding the router again if the one known
// no longer answers: the network changed.
func (m *Mapper) Refresh() {
	select {
	case m.refresh <- struct{}{}:
	default:
	}
}

// Close stops, removing the mapping held (bounded: a router gone doesn't
// hold it up; its lease ends the mapping anyway).
func (m *Mapper) Close() {
	select {
	case <-m.done:
		return
	default:
	}
	close(m.done)
	m.wg.Wait()
	m.mu.Lock()
	cur, ok, gw := m.cur, m.ok, m.gw
	m.ok = false
	m.mu.Unlock()
	if ok && gw != nil {
		ctx, cancel := context.WithTimeout(context.Background(), unmapBound)
		defer cancel()
		_ = gw.Unmap(ctx, cur.Internal, cur.External.Port())
	}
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
		wait, err = m.step(time.Now())
		if err != nil {
			retry = min(max(2*retry, m.cfg.Retry), m.cfg.MaxRetry)
			wait = retry
		} else {
			retry = 0
		}
	}
}

var errNoPort = errors.New("portmap: no port to map")

// step asks for the mapping once, returning when to ask again.
func (m *Mapper) step(now time.Time) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), callBound)
	defer cancel()
	go func() { // Close doesn't wait out a router that won't answer
		select {
		case <-m.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	m.mu.Lock()
	cur, ok, gw := m.cur, m.ok, m.gw
	m.mu.Unlock()
	port := m.cfg.Port()
	if ok && port != cur.Internal { // a new socket
		_ = gw.Unmap(ctx, cur.Internal, cur.External.Port())
		m.set(Mapping{}, false, gw)
		ok = false
	}
	if port == 0 {
		return 0, errNoPort
	}
	ask := func(gw Gateway, external uint16) (Mapping, time.Duration, error) {
		granted, life, err := gw.Map(ctx, port, external, m.cfg.Lifetime)
		if err != nil {
			return Mapping{}, 0, err
		}
		if granted == 0 {
			return Mapping{}, 0, errors.New("portmap: router granted no port")
		}
		ext, err := gw.External(ctx)
		if err != nil {
			return Mapping{}, 0, err
		}
		next, expires := renewPermanent, time.Time{}
		if life > 0 {
			next, expires = max(life/2, minRenew), now.Add(life)
		}
		return Mapping{Protocol: gw.Protocol(), External: netip.AddrPortFrom(ext.Unmap(), granted), Internal: port, Expires: expires}, next, nil
	}
	if gw != nil {
		want := port // the same port: see the package doc
		if ok {
			want = cur.External.Port() // renewing
		}
		got, next, err := ask(gw, want)
		if err == nil {
			m.set(got, true, gw)
			return next, nil
		}
		// The router known didn't answer: maybe the network changed. Find
		// it, or a new one, and ask afresh.
	}
	m.set(Mapping{}, false, nil)
	gw, err := m.cfg.Discover(ctx)
	if err != nil {
		return 0, err
	}
	got, next, err := ask(gw, port)
	if err != nil {
		return 0, err
	}
	m.set(got, true, gw)
	return next, nil
}

func (m *Mapper) set(cur Mapping, ok bool, gw Gateway) {
	m.mu.Lock()
	m.cur, m.ok, m.gw = cur, ok, gw
	m.mu.Unlock()
}
