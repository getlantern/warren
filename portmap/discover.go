package portmap

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/huin/goupnp"
	"github.com/huin/goupnp/dcps/internetgateway2"
	"github.com/huin/goupnp/httpu"
	"github.com/huin/goupnp/soap"
	"github.com/huin/goupnp/ssdp"
	natpmp "github.com/jackpal/go-nat-pmp"
	"github.com/libp2p/go-netroute"
)

const (
	// searchWait is how long an SSDP search listens for answers (MX), and
	// searchBound how long it may take in all.
	searchWait  = 2
	searchBound = (searchWait + 1) * time.Second
	// fetchBound bounds fetching one device description.
	fetchBound = 3 * time.Second
)

// ErrRefused marks a router's definite refusal to map, as opposed to a
// request whose answer was lost (which may still have taken effect).
var ErrRefused = errors.New("router refused")

// Discover finds the routers that might forward a port, in the order to
// try them: NAT-PMP at the default gateway first (it maps outbound traffic
// too: see the package doc), then the default gateway's UPnP IGD services
// (WANIPConnection 2, then 1, then WANPPPConnection 1). Answering here
// doesn't mean a router will grant a mapping: the Mapper tries the next
// when one refuses.
//
// Only the default gateway is asked. Any device on the LAN can answer a
// UPnP search, naming a URL for us to fetch; one that isn't the gateway is
// ignored before anything is fetched, descriptions are fetched without
// following redirects, and a service whose control URL is elsewhere is
// dropped, so a neighbour can't steer requests to other hosts (or to this
// one's loopback services).
func Discover(ctx context.Context) ([]Gateway, error) {
	gw, local, err := defaultGateway()
	if err != nil {
		return nil, err
	}
	type found struct {
		gws []Gateway
		err error
	}
	pmp, igd := make(chan found, 1), make(chan found, 1) // buffered: left to finish if ctx ends
	go func() {
		g, err := discoverNATPMP(ctx, gw, local) // bounded by its client's timeout
		if err != nil {
			pmp <- found{nil, err}
			return
		}
		pmp <- found{[]Gateway{g}, nil}
	}()
	go func() {
		gws, err := discoverUPnP(ctx, gw, local) // bounded by searchBound and fetchBound
		igd <- found{gws, err}
	}()
	var p, u found
	for got := 0; got < 2; got++ {
		select {
		case p = <-pmp:
		case u = <-igd:
		case <-ctx.Done(): // Close: don't wait out a search
			return nil, ctx.Err()
		}
	}
	all := append(p.gws, u.gws...)
	if len(all) == 0 {
		return nil, fmt.Errorf("portmap: no router maps ports (NAT-PMP: %v; UPnP: %v)", p.err, u.err)
	}
	return all, nil
}

// defaultGateway is the default route's next hop, and this host's address
// toward it (what a router forwards to). With a VPN's link-scoped default
// route up, 0.0.0.0's route is the tunnel's, with no gateway, while traffic
// to the internet still leaves by the LAN router: then a public address is
// routed instead, as real traffic is (nothing is sent). That one comes
// second because a VPN may route a well-known address like it itself.
func defaultGateway() (gw, local netip.Addr, err error) {
	r, err := netroute.New()
	if err != nil {
		return gw, local, err
	}
	_, ip, _, err := r.Route(net.IPv4zero)
	if err != nil || ip == nil || ip.IsUnspecified() {
		_, ip, _, err = r.Route(net.IPv4(8, 8, 8, 8))
	}
	if err != nil {
		return gw, local, err
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok || !a.Unmap().Is4() {
		return gw, local, errors.New("portmap: no IPv4 default gateway")
	}
	gw = a.Unmap()
	if local, err = localToward(gw); err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	return gw, local, nil
}

// localToward is the address this host sends from to reach gw. Dialing UDP
// only picks a route: nothing is sent.
func localToward(gw netip.Addr) (netip.Addr, error) {
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(gw, 9)))
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

// leaseSeconds converts a lifetime to the whole seconds both protocols
// take, rounding a positive one up: zero means delete to NAT-PMP and
// forever to UPnP.
func leaseSeconds(d time.Duration) uint32 {
	if d <= 0 {
		return 0
	}
	return uint32((d + time.Second - 1) / time.Second)
}

// withContext runs f, returning early when ctx ends: go-nat-pmp takes no
// context (its own timeout bounds f). Only for reads: a request that
// changes the router mustn't be abandoned, since go-nat-pmp keeps retrying
// it and could recreate a forward after Close deleted it.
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

// natPMP is a router answering NAT-PMP (RFC 6886). It forwards to the
// address our requests come from.
type natPMP struct {
	c         *natpmp.Client
	gw, local netip.Addr
}

func discoverNATPMP(ctx context.Context, gw, local netip.Addr) (Gateway, error) {
	n := &natPMP{natpmp.NewClientWithTimeout(gw.AsSlice(), 2*time.Second), gw, local}
	if _, err := n.External(ctx); err != nil {
		return nil, err
	}
	return n, nil
}

func (n *natPMP) Protocol() string  { return "NAT-PMP" }
func (n *natPMP) Local() netip.Addr { return n.local }
func (n *natPMP) Moved() bool       { return moved(n.gw, n.local) }

func (n *natPMP) External(ctx context.Context) (netip.Addr, error) {
	r, err := withContext(ctx, n.c.GetExternalAddress)
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.AddrFrom4(r.ExternalIPAddress), nil
}

func (n *natPMP) Map(_ context.Context, internal, external uint16, lifetime time.Duration) (uint16, time.Duration, error) {
	// Not abandoned on ctx (see withContext): the client's timeout bounds it.
	r, err := n.c.AddPortMapping("udp", int(internal), int(external), int(leaseSeconds(lifetime)))
	if err != nil && strings.HasPrefix(err.Error(), "Non-zero result code") { // go-nat-pmp's only word for a refusal
		return 0, 0, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if err != nil {
		return 0, 0, err
	}
	return r.MappedExternalPort, time.Duration(r.PortMappingLifetimeInSeconds) * time.Second, nil
}

// Unmap asks for a zero lifetime, which deletes whatever maps internal
// (RFC 6886 §3.4): it needs no external port, so it also removes a mapping
// a request canceled before its answer may have made. The router deletes
// for the address the request comes from: after a renumber (Moved), the
// old address's mapping is left to its lease.
func (n *natPMP) Unmap(_ context.Context, internal, _ uint16) error {
	_, err := n.c.AddPortMapping("udp", int(internal), 0, 0) // bounded by the client's timeout, as Map
	return err
}

// igdClient is what the three IGD connection services have in common.
type igdClient interface {
	AddPortMappingCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string,
		internalPort uint16, internalClient string, enabled bool, description string, lease uint32) error
	DeletePortMappingCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string) error
	GetSpecificPortMappingEntryCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string) (
		internalPort uint16, internalClient string, enabled bool, description string, lease uint32, err error)
	GetGenericPortMappingEntryCtx(ctx context.Context, index uint16) (remoteHost string, externalPort uint16, protocol string,
		internalPort uint16, internalClient string, enabled bool, description string, lease uint32, err error)
	GetExternalIPAddressCtx(ctx context.Context) (string, error)
}

// upnp is one UPnP IGD service on the gateway.
type upnp struct {
	c         igdClient
	gw, local netip.Addr // local: this host's address, the mapping's target
}

// igdServices are the connection services that map ports, in preference
// order, each wrapped in its typed client.
var igdServices = []struct {
	urn  string
	wrap func(goupnp.ServiceClient) igdClient
}{
	{internetgateway2.URN_WANIPConnection_2, func(sc goupnp.ServiceClient) igdClient {
		return &internetgateway2.WANIPConnection2{ServiceClient: sc}
	}},
	{internetgateway2.URN_WANIPConnection_1, func(sc goupnp.ServiceClient) igdClient {
		return &internetgateway2.WANIPConnection1{ServiceClient: sc}
	}},
	{internetgateway2.URN_WANPPPConnection_1, func(sc goupnp.ServiceClient) igdClient {
		return &internetgateway2.WANPPPConnection1{ServiceClient: sc}
	}},
}

// discoverUPnP searches for IGD services and returns the gateway's. The
// searches run at once, within searchBound (goupnp's takes no context:
// closing its socket cuts it short), keeping what answered by then; each
// description gets fetchBound.
func discoverUPnP(ctx context.Context, gw, local netip.Addr) ([]Gateway, error) {
	sctx, cancel := context.WithTimeout(ctx, searchBound)
	defer cancel()
	type found struct {
		resps []*http.Response
		err   error
	}
	results := make([]chan found, len(igdServices))
	for i, svc := range igdServices {
		results[i] = make(chan found, 1)
		go func() {
			hc, err := httpu.NewHTTPUClient()
			if err != nil {
				results[i] <- found{nil, err}
				return
			}
			stop := context.AfterFunc(sctx, func() { _ = hc.Close() })
			defer func() {
				if stop() {
					_ = hc.Close()
				}
			}()
			resps, err := ssdp.SSDPRawSearchCtx(sctx, hc, svc.urn, searchWait, 2)
			results[i] <- found{resps, err}
		}()
	}
	var locs []*url.URL
	seen := map[string]bool{}
	var errs []error
	expired := false
	for _, r := range results { // in preference order
		var f found
		if expired { // out of time: take what's already in, wait for nothing
			select {
			case f = <-r:
			default:
				continue
			}
		} else {
			select {
			case f = <-r:
			case <-sctx.Done():
				if ctx.Err() != nil {
					return nil, ctx.Err() // Close
				}
				expired = true
				select {
				case f = <-r:
				default:
					continue
				}
			}
		}
		if f.err != nil {
			errs = append(errs, f.err)
		}
		for _, resp := range f.resps {
			loc, err := url.Parse(resp.Header.Get("Location"))
			if err != nil || seen[loc.String()] || !onGateway(loc, gw) {
				continue // a neighbour's answer, not the gateway's: never fetched
			}
			seen[loc.String()] = true
			locs = append(locs, loc)
		}
	}
	var gws []Gateway
	for _, loc := range locs {
		fctx, fcancel := context.WithTimeout(ctx, fetchBound)
		g, err := upnpAt(fctx, loc, gw, local)
		fcancel()
		gws = append(gws, g...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(gws) == 0 {
		if err := errors.Join(errs...); err != nil {
			return nil, err
		}
		return nil, errors.New("no IGD service on the gateway")
	}
	return gws, nil
}

// onGateway reports whether u is an http URL on the gateway's address.
func onGateway(u *url.URL, gw netip.Addr) bool {
	if u == nil || u.Scheme != "http" {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.Unmap() == gw
}

// noRedirects is how descriptions and control requests are fetched: a
// redirect could point anywhere.
var noRedirects = http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	// Direct, never through a proxy from the environment (HTTP_PROXY): these
	// are requests to the LAN's gateway.
	Transport: &http.Transport{Proxy: nil, MaxIdleConns: 2, IdleConnTimeout: 10 * time.Second},
}

// upnpAt is the IGD services described at loc, a URL on gw, keeping those
// whose control URL is on gw too.
func upnpAt(ctx context.Context, loc *url.URL, gw, local netip.Addr) ([]Gateway, error) {
	root, err := fetchRoot(ctx, loc)
	if err != nil {
		return nil, err
	}
	var gws []Gateway
	for _, svc := range igdServices {
		scs, err := goupnp.NewServiceClientsFromRootDevice(root, loc, svc.urn)
		if err != nil {
			continue // the device hasn't this one
		}
		for _, sc := range scs {
			if !onGateway(&sc.SOAPClient.EndpointURL, gw) {
				continue // a control URL elsewhere
			}
			sc.SOAPClient.HTTPClient = noRedirects
			gws = append(gws, &upnp{c: svc.wrap(sc), gw: gw, local: local})
		}
	}
	if len(gws) == 0 {
		return nil, fmt.Errorf("no usable IGD service at %v", loc)
	}
	return gws, nil
}

// fetchRoot fetches and parses the device description at loc, as
// goupnp.DeviceByURLCtx does, but with noRedirects rather than goupnp's
// shared client.
func fetchRoot(ctx context.Context, loc *url.URL) (*goupnp.RootDevice, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := noRedirects.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device description at %v: %s", loc, resp.Status)
	}
	root := new(goupnp.RootDevice)
	d := xml.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20))
	d.DefaultSpace = goupnp.DeviceXMLNamespace
	d.CharsetReader = goupnp.CharsetReaderDefault
	if err := d.Decode(root); err != nil {
		return nil, fmt.Errorf("device description at %v: %w", loc, err)
	}
	base := loc
	if root.URLBaseStr != "" {
		if base, err = url.Parse(root.URLBaseStr); err != nil {
			return nil, fmt.Errorf("device description at %v: URLBase: %w", loc, err)
		}
	}
	root.SetURLBase(base)
	return root, nil
}

func (u *upnp) Protocol() string  { return "UPnP" }
func (u *upnp) Local() netip.Addr { return u.local }
func (u *upnp) Moved() bool       { return moved(u.gw, u.local) }

// moved reports whether this host's address toward gw is no longer local
// (a DHCP renumber, say): a mapping forwards to the address it was made
// for.
func moved(gw, local netip.Addr) bool {
	now, err := localToward(gw)
	return err != nil || now != local
}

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
// one; Close removes it.
func (u *upnp) Map(ctx context.Context, internal, external uint16, lifetime time.Duration) (uint16, time.Duration, error) {
	lease := leaseSeconds(lifetime)
	err := u.c.AddPortMappingCtx(ctx, "", external, "UDP", internal, u.local.String(), true, description, lease)
	if err != nil && lease > 0 && isOnlyPermanent(err) {
		lease = 0
		err = u.c.AddPortMappingCtx(ctx, "", external, "UDP", internal, u.local.String(), true, description, lease)
	}
	var fault *soap.SOAPFaultError
	if errors.As(err, &fault) {
		return 0, 0, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if err != nil {
		return 0, 0, err
	}
	return external, time.Duration(lease) * time.Second, nil
}

// isOnlyPermanent reports a SOAP fault with UPnP error 725,
// OnlyPermanentLeasesSupported.
func isOnlyPermanent(err error) bool {
	var f *soap.SOAPFaultError
	return errors.As(err, &f) && f.Detail.UPnPError.Errorcode == 725
}

// Unmap deletes the mapping on external if it's ours. UPnP deletes by
// external port alone, and the port may be another host's by now (our
// request refused with 718, the reply lost; or our lease lapsed while we
// slept and someone took it), so the entry is looked up first: one that
// forwards elsewhere is left alone, and one that isn't there (UPnP error
// 714, NoSuchEntryInArray: a lost request that never made it) is already
// gone. A lookup that fails otherwise is an error: the record is kept, to
// try again.
func (u *upnp) Unmap(ctx context.Context, internal, external uint16) error {
	port, client, _, _, _, err := u.c.GetSpecificPortMappingEntryCtx(ctx, "", external, "UDP")
	if isNoSuchEntry(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if a, perr := netip.ParseAddr(strings.TrimSpace(client)); perr != nil || a.Unmap() != u.local || port != internal {
		return nil // another host's (or another socket's) now: not ours to delete
	}
	if err := u.c.DeletePortMappingCtx(ctx, "", external, "UDP"); err != nil && !isNoSuchEntry(err) {
		return err
	}
	return nil
}

// description labels the forwards warren makes, for sweep to find.
const description = "warren"

// maxSweep bounds the entries sweep reads: a router's table is small.
const maxSweep = 128

// sweep deletes forwards an earlier run of warren on this host left behind:
// a run killed before Close, on a router that takes only permanent leases,
// leaves its forward for good, and a later run (on another port, an
// ephemeral one say) has no record of it. An entry is stale if it's UDP,
// labelled warren, forwards to this host on a port other than keep, and
// nothing here holds that port any more: a live run's socket does (another
// warren on this host, a groupdemo router beside a device), so its forward
// is left alone. It returns how many it deleted.
func (u *upnp) sweep(ctx context.Context, keep uint16) (int, error) {
	type entry struct{ external, internal uint16 }
	var stale []entry
	var errs []error
	for i := uint16(0); i < maxSweep; i++ {
		_, ext, proto, port, client, _, desc, _, err := u.c.GetGenericPortMappingEntryCtx(ctx, i)
		if isEndOfTable(err) {
			break
		}
		if err != nil { // the table not fully read: not done, try again later
			errs = append(errs, err)
			break
		}
		a, perr := netip.ParseAddr(strings.TrimSpace(client))
		if !strings.EqualFold(proto, "UDP") || desc != description || perr != nil || a.Unmap() != u.local || port == keep {
			continue
		}
		stale = append(stale, entry{ext, port})
	}
	n := 0
	for _, e := range stale { // after reading: deleting shifts the indexes
		// Held while deleting: a live run can't take the port (and renew
		// its forward) between the check and the delete.
		hold, ok := holdPort(u.local, e.internal)
		if !ok {
			continue // a live socket holds it
		}
		if err := u.Unmap(ctx, e.internal, e.external); err != nil {
			errs = append(errs, err) // left: not done, try again later
		} else {
			n++
		}
		_ = hold.Close()
	}
	if err := ctx.Err(); err != nil {
		errs = append(errs, err)
	}
	return n, errors.Join(errs...)
}

// isEndOfTable reports a GetGenericPortMappingEntry past the last entry:
// UPnP error 713, SpecifiedArrayIndexInvalid (or 714, which some routers
// answer for it).
func isEndOfTable(err error) bool {
	var fault *soap.SOAPFaultError
	return errors.As(err, &fault) && (fault.Detail.UPnPError.Errorcode == 713 || fault.Detail.UPnPError.Errorcode == 714)
}

// holdPort binds UDP port on local, which succeeds only if nothing on this
// host holds it, as after the run that held it died. The caller closes it.
func holdPort(local netip.Addr, port uint16) (*net.UDPConn, bool) {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, port)))
	return c, err == nil
}

// isNoSuchEntry reports UPnP error 714, NoSuchEntryInArray.
func isNoSuchEntry(err error) bool {
	var fault *soap.SOAPFaultError
	return errors.As(err, &fault) && fault.Detail.UPnPError.Errorcode == 714
}
