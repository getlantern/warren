package portmap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/huin/goupnp"
	"github.com/huin/goupnp/dcps/internetgateway2"
	natpmp "github.com/jackpal/go-nat-pmp"
	"github.com/libp2p/go-netroute"
)

// discoverBound bounds Discover: a UPnP search waits out its replies.
const discoverBound = 5 * time.Second

// Discover finds the router, asking NAT-PMP at the default gateway and
// searching for UPnP IGD services at once. NAT-PMP is preferred: it maps
// outbound traffic too (see the package doc). Among UPnP services, one on
// the default gateway is preferred, as some relays claim to be routers.
func Discover(ctx context.Context) (Gateway, error) {
	ctx, cancel := context.WithTimeout(ctx, discoverBound)
	defer cancel()
	type found struct {
		gw  Gateway
		err error
	}
	gw, gwErr := defaultGateway()
	pmp := make(chan found, 1)
	if gwErr == nil {
		go func() {
			g, err := discoverNATPMP(ctx, gw)
			pmp <- found{g, err}
		}()
	} else {
		pmp <- found{nil, gwErr}
	}
	igd := make(chan found, 1)
	go func() {
		g, err := discoverUPnP(ctx, gw)
		igd <- found{g, err}
	}()
	p := <-pmp
	if p.err == nil {
		return p.gw, nil
	}
	u := <-igd
	if u.err == nil {
		return u.gw, nil
	}
	return nil, fmt.Errorf("portmap: no router maps ports (NAT-PMP: %v; UPnP: %v)", p.err, u.err)
}

// defaultGateway is the IPv4 default route's next hop.
func defaultGateway() (netip.Addr, error) {
	r, err := netroute.New()
	if err != nil {
		return netip.Addr{}, err
	}
	_, gw, _, err := r.Route(net.IPv4zero)
	if err != nil {
		return netip.Addr{}, err
	}
	a, ok := netip.AddrFromSlice(gw)
	if !ok || !a.Unmap().Is4() {
		return netip.Addr{}, errors.New("portmap: no IPv4 default gateway")
	}
	return a.Unmap(), nil
}

// withContext runs f, returning early when ctx ends: go-nat-pmp takes no
// context (its own timeout bounds f).
func withContext[T any](ctx context.Context, f func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	c := make(chan result, 1)
	go func() {
		v, err := f()
		c <- result{v, err}
	}()
	select {
	case r := <-c:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// natPMP is a router answering NAT-PMP (RFC 6886).
type natPMP struct{ c *natpmp.Client }

func discoverNATPMP(ctx context.Context, gw netip.Addr) (Gateway, error) {
	n := &natPMP{natpmp.NewClientWithTimeout(gw.AsSlice(), 2*time.Second)}
	if _, err := n.External(ctx); err != nil {
		return nil, err
	}
	return n, nil
}

func (n *natPMP) Protocol() string { return "NAT-PMP" }

func (n *natPMP) External(ctx context.Context) (netip.Addr, error) {
	r, err := withContext(ctx, n.c.GetExternalAddress)
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.AddrFrom4(r.ExternalIPAddress), nil
}

func (n *natPMP) Map(ctx context.Context, internal, external uint16, lifetime time.Duration) (uint16, time.Duration, error) {
	r, err := withContext(ctx, func() (*natpmp.AddPortMappingResult, error) {
		return n.c.AddPortMapping("udp", int(internal), int(external), int(lifetime/time.Second))
	})
	if err != nil {
		return 0, 0, err
	}
	return r.MappedExternalPort, time.Duration(r.PortMappingLifetimeInSeconds) * time.Second, nil
}

// Unmap asks for a zero lifetime, which deletes (RFC 6886 §3.4).
func (n *natPMP) Unmap(ctx context.Context, internal, _ uint16) error {
	_, err := withContext(ctx, func() (*natpmp.AddPortMappingResult, error) {
		return n.c.AddPortMapping("udp", int(internal), 0, 0)
	})
	return err
}

// igdClient is what the three IGD connection services have in common.
type igdClient interface {
	AddPortMappingCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string,
		internalPort uint16, internalClient string, enabled bool, description string, lease uint32) error
	DeletePortMappingCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string) error
	GetExternalIPAddressCtx(ctx context.Context) (string, error)
	GetServiceClient() *goupnp.ServiceClient
}

// upnp is a router answering UPnP IGD.
type upnp struct {
	c     igdClient
	local string // this host's address as the router sees it
}

func discoverUPnP(ctx context.Context, gw netip.Addr) (Gateway, error) {
	type found struct {
		clients []igdClient
		err     error
	}
	searches := []func(context.Context) ([]igdClient, error){
		func(ctx context.Context) ([]igdClient, error) {
			cs, _, err := internetgateway2.NewWANIPConnection2ClientsCtx(ctx)
			return asIGD(cs), err
		},
		func(ctx context.Context) ([]igdClient, error) {
			cs, _, err := internetgateway2.NewWANIPConnection1ClientsCtx(ctx)
			return asIGD(cs), err
		},
		func(ctx context.Context) ([]igdClient, error) {
			cs, _, err := internetgateway2.NewWANPPPConnection1ClientsCtx(ctx)
			return asIGD(cs), err
		},
	}
	results := make([]chan found, len(searches))
	for i, search := range searches {
		results[i] = make(chan found, 1)
		go func() {
			cs, err := search(ctx)
			results[i] <- found{cs, err}
		}()
	}
	var all []igdClient
	var errs []error
	for _, r := range results { // in preference order: IPv2, IPv1, PPP
		f := <-r
		all = append(all, f.clients...)
		if f.err != nil {
			errs = append(errs, f.err)
		}
	}
	var pick igdClient
	for _, c := range all {
		if c.GetServiceClient().LocalAddr() == nil {
			continue // no address to forward to
		}
		if pick == nil {
			pick = c
		}
		if loc := c.GetServiceClient().Location; gw.IsValid() && loc != nil && loc.Hostname() == gw.String() {
			pick = c
			break
		}
	}
	if pick == nil {
		if err := errors.Join(errs...); err != nil {
			return nil, err
		}
		return nil, errors.New("no IGD service found")
	}
	return &upnp{c: pick, local: pick.GetServiceClient().LocalAddr().String()}, nil
}

func asIGD[C igdClient](cs []C) []igdClient {
	out := make([]igdClient, len(cs))
	for i, c := range cs {
		out[i] = c
	}
	return out
}

func (u *upnp) Protocol() string { return "UPnP" }

func (u *upnp) External(ctx context.Context) (netip.Addr, error) {
	s, err := u.c.GetExternalIPAddressCtx(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("portmap: router's external address %q: %w", s, err)
	}
	return a, nil
}

// Map asks for external exactly: UPnP grants that port or refuses. An IGDv1
// router that takes only permanent leases (error 725) is asked again for
// one, removed at Close.
func (u *upnp) Map(ctx context.Context, internal, external uint16, lifetime time.Duration) (uint16, time.Duration, error) {
	lease := uint32(lifetime / time.Second)
	err := u.c.AddPortMappingCtx(ctx, "", external, "UDP", internal, u.local, true, "warren", lease)
	if err != nil && strings.Contains(err.Error(), "725") {
		lease = 0
		err = u.c.AddPortMappingCtx(ctx, "", external, "UDP", internal, u.local, true, "warren", lease)
	}
	if err != nil {
		return 0, 0, err
	}
	return external, time.Duration(lease) * time.Second, nil
}

func (u *upnp) Unmap(ctx context.Context, _, external uint16) error {
	return u.c.DeletePortMappingCtx(ctx, "", external, "UDP")
}
