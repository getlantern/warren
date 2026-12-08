package endpoint

import (
	"context"
	crand "crypto/rand"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/natprobe"
)

// Role is what an endpoint's IPv4 DHT node does for its overlay: only uses
// it (read-only, as a phone behind carrier NAT must), tries routing for it,
// or routes and holds records for it (Config.Promote).
type Role int32

const (
	RoleReadOnly Role = iota
	RoleTrying
	RoleRouter
)

func (r Role) String() string {
	switch r {
	case RoleTrying:
		return "trying"
	case RoleRouter:
		return "router"
	}
	return "read-only"
}

// Role reports the IPv4 DHT node's role (Config.Promote): RoleReadOnly
// unless the endpoint promotes itself.
func (e *Endpoint) Role() Role {
	if e.promoter == nil {
		if e.cfg.DHT.ReadOnly {
			return RoleReadOnly
		}
		return RoleRouter
	}
	return Role(e.promoter.role.Load())
}

const (
	defaultPromoteAfter = 10 * time.Minute
	defaultPromoteTrial = 15 * time.Minute
	defaultPromoteCheck = time.Minute
	maxPromoteBackoff   = 6 * time.Hour
	// minTrialSources is how many new IPs must query a node trying out
	// routing, unasked, for it to stay a router: one, any sender's choice,
	// doesn't show strangers reach it.
	minTrialSources = 2
)

// promoter is Config.Promote's policy, as HyperDHT promotes a node it finds
// reachable to persistent: a read-only node whose external address a quorum
// of peers agree on, steady for PromoteAfter behind endpoint-independent
// mapping, tries routing under an ID valid for that address (on the wire, a
// node joining from a new network); it stays a router if queries from at
// least minTrialSources IPs it hasn't contacted arrive within PromoteTrial,
// and goes back to read-only
// if none do (trying again after a backoff: a trial's length, doubling to
// six hours), or once
// promoted when its address changes or loses its quorum (a new network).
type promoter struct {
	e    *Endpoint
	role atomic.Int32

	ext        netip.Addr // the address it's steady at, or promoted for
	extSince   time.Time
	trialStart time.Time
	baseline   int // distinct unsolicited sources when the trial began
	backoff    time.Duration
	nextTry    time.Time
}

func (p *promoter) run() {
	cfg := p.e.cfg
	t := time.NewTicker(cfg.PromoteCheck)
	defer t.Stop()
	for {
		select {
		case <-p.e.done:
			return
		case now := <-t.C:
			p.step(now)
		}
	}
}

// step looks at the IPv4 node's evidence once and acts on it.
func (p *promoter) step(now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var (
		r     dht.Reachability
		eim   bool
		found bool
	)
	if err := p.e.node.InspectEach(ctx, func(addr netip.AddrPort, d *dht.Node) {
		if found || !addr.Addr().Is4() {
			return
		}
		found = true
		r = d.Reachability()
		var obs []natprobe.Observation
		for _, ref := range d.Reflections() {
			obs = append(obs, natprobe.Observation{Order: ref.Order, Local: addr, Dest: ref.From, Mapped: ref.Mapped})
		}
		eim = natprobe.Analyze(addr, obs).Mapping == natprobe.MappingEndpointIndependent
	}); err != nil || !found {
		return
	}
	cfg := p.e.cfg
	switch Role(p.role.Load()) {
	case RoleReadOnly:
		if !r.External.IsValid() || !eim {
			p.ext = netip.Addr{}
			return
		}
		if r.External != p.ext {
			p.ext, p.extSince = r.External, now
		}
		if now.Sub(p.extSince) < cfg.PromoteAfter || now.Before(p.nextTry) {
			return
		}
		if p.e.node.SetRole(ctx, "udp4", p.routerID(p.ext), false) != nil {
			return
		}
		p.trialStart, p.baseline = now, r.UnsolicitedSources
		p.role.Store(int32(RoleTrying))
	case RoleTrying:
		switch {
		case r.External != p.ext || !eim: // moved, or a NAT that maps per destination now
			p.demote(ctx, now, false) // moved: not a failed trial
		case r.UnsolicitedSources >= p.baseline+minTrialSources:
			p.backoff = 0
			p.role.Store(int32(RoleRouter))
		case now.Sub(p.trialStart) >= cfg.PromoteTrial:
			p.demote(ctx, now, true)
		}
	case RoleRouter:
		if r.External != p.ext || !eim {
			p.demote(ctx, now, false)
		}
	}
}

// demote goes back to read-only under the configured ID; after a trial no
// one answered, the next waits out a doubling backoff.
func (p *promoter) demote(ctx context.Context, now time.Time, failed bool) {
	if p.e.node.SetRole(ctx, "udp4", p.e.cfg.DHT.ID, true) != nil {
		return
	}
	p.role.Store(int32(RoleReadOnly))
	p.ext = netip.Addr{}
	if failed {
		p.backoff = min(max(2*p.backoff, p.e.cfg.PromoteTrial), maxPromoteBackoff) // a trial's length at least
		p.nextTry = now.Add(p.backoff)
	}
}

// routerID is an ID peers keep for a node at ext: valid under BEP 42 for
// it, and tagged for the community if the node is a member.
func (p *promoter) routerID(ext netip.Addr) krpc.NodeID {
	if k := p.e.cfg.DHT.Community; k != nil {
		return k.NewID(ext)
	}
	var id krpc.NodeID
	_, _ = crand.Read(id[:])
	return krpc.SecureID(ext, id)
}
