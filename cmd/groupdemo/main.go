// Command groupdemo runs private groups (group/app) from a terminal, for
// trying them between machines over the real internet: create or join a
// group, post, share and fetch files, and watch what changes.
//
// Devices reach each other through a community overlay's routers: the
// nodes holding a device's signaling record relay offers to it, which
// only overlay members do (an ordinary Mainline node stores the record but
// never forwards), so the overlay needs at least one router where devices
// can reach it. Run one on a host with a public IP:
//
//	groupdemo -router 203.0.113.7 -addr :6881
//
// then devices, read-only as phones are, bootstrapping from it:
//
//	groupdemo -seeds 203.0.113.7:6881 -dir ~/groupdemo-a
//	> create family
//	> invite
//	warren-invite:1:...
//
//	groupdemo -seeds 203.0.113.7:6881 -dir ~/groupdemo-b   (another machine)
//	> join warren-invite:1:... Bob
//	> post hello
//
// Commands come from stdin, one a line (help lists them), so a script can
// drive it too.
package main

import (
	"context"
	crand "crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/driver"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/app"
	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/overlay"
	"github.com/getlantern/warren/portmap"
)

func main() {
	dir := flag.String("dir", "groupdemo-data", "directory holding this device's groups")
	addr := flag.String("addr", ":0", "DHT socket bind address")
	community := flag.String("community", "groupdemo", "the community overlay (overlay.NewKey label) devices and routers share")
	seeds := flag.String("seeds", "", "comma-separated host:port overlay routers to bootstrap from")
	promote := flag.Bool("promote", true, "route for the overlay once this device shows it's reachable (a desktop on an open network, say); the status command shows its role")
	portMap := flag.Bool("portmap", true, "ask the router (NAT-PMP or UPnP) to forward the DHT port, so strangers reach this device; the status command shows the mapping (with -router, only if given: a router usually has a public address)")
	router := flag.String("router", "", "run as an overlay router at this public IPv4 address instead of a device; it must be the address devices see, or they won't count it a member")
	flag.Parse()

	k := overlay.NewKey(*community)
	var seedAddrs []netip.AddrPort
	if *seeds != "" {
		if seedAddrs = resolve(strings.Split(*seeds, ",")); len(seedAddrs) == 0 {
			log.Fatalf("groupdemo: no seed resolved")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *router != "" {
		routerMap := false // a router maps only if asked: most have public addresses
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "portmap" {
				routerMap = *portMap
			}
		})
		if err := runRouter(ctx, *community, *router, *addr, seedAddrs, routerMap); err != nil {
			log.Fatalf("groupdemo: %v", err)
		}
		return
	}
	if len(seedAddrs) == 0 {
		log.Fatalf("groupdemo: -seeds is required: the overlay's routers (ordinary Mainline nodes don't relay)")
	}
	// Read-only: the ID isn't checked against an address, so any one tagged
	// for the community works.
	cfg := dht.Config{ID: k.Tag(randomID()), Community: &k, ReadOnly: true}
	out := newPrinter(os.Stdout)
	s := newSession(out)
	openCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out.printf("bootstrapping...\n")
	a, err := app.Open(openCtx, app.Config{
		Dir:      *dir,
		Endpoint: endpoint.Config{DHT: cfg, DHTAddr: *addr, Promote: *promote, PortMap: *portMap},
		Seeds:    seedAddrs,
		OnEvent:  s.event,
	})
	if errors.Is(err, app.ErrDirInUse) {
		log.Fatalf("groupdemo: %v (give each device its own -dir)", err)
	}
	if err != nil {
		log.Fatalf("groupdemo: %v", err)
	}
	s.attach(a)
	for _, err := range a.LoadErrors() {
		out.printf("! %v\n", err)
	}
	s.list()
	out.printf("type help for commands\n")
	err = s.run(ctx, os.Stdin)
	stop() // a second interrupt kills it while Close waits on the network
	if cerr := a.Close(); cerr != nil {
		out.printf("! closing: %v\n", cerr)
	}
	if err != nil {
		log.Fatalf("groupdemo: %v", err)
	}
}

// runRouter runs an overlay router at ip, the public address devices reach
// it at (its ID must be valid for it under BEP 42), until ctx ends.
func runRouter(ctx context.Context, community, ip, addr string, seeds []netip.AddrPort, portMap bool) error {
	k := overlay.NewKey(community)
	pub, err := netip.ParseAddr(ip)
	if err != nil || !pub.Is4() {
		return fmt.Errorf("-router wants a public IPv4 address, not %q", ip)
	}
	n, err := driver.Listen(addr, dht.Config{ID: k.NewID(pub), Community: &k})
	if err != nil {
		return err
	}
	defer func() { _ = n.Close() }()
	if portMap { // a router behind a home NAT, forwarded
		m := portmap.Start(portmap.Config{Addr: func() netip.AddrPort {
			for _, a := range n.LiveAddrs() {
				if a.Addr().Is4() {
					return a
				}
			}
			return netip.AddrPort{}
		}})
		defer m.Close()
		go func() { // the address devices reach it at is the mapping's, once there is one
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				if cur, ok := m.Current(); ok {
					fmt.Printf("port mapping: %s forwards %v; devices behind other NATs use -seeds %v\n", cur.Protocol, cur.External, cur.External)
					return
				}
			}
		}()
	}
	if len(seeds) > 0 {
		bctx, cancel := context.WithTimeout(ctx, time.Minute)
		_, err := n.Bootstrap(bctx, seeds)
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "groupdemo: bootstrapping from the other routers: %v\n", err)
		}
	}
	fmt.Printf("routing for community %q on %s; devices use -seeds %s:%d\n", community, n.Addr(), pub, n.Addr().Port())
	<-ctx.Done()
	return nil
}

func randomID() krpc.NodeID {
	var id krpc.NodeID
	_, _ = crand.Read(id[:])
	return id
}

func resolve(hosts []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, h := range hosts {
		a, err := net.ResolveUDPAddr("udp4", strings.TrimSpace(h))
		if err != nil {
			fmt.Fprintf(os.Stderr, "groupdemo: resolving %s: %v\n", h, err)
			continue
		}
		if a.Port == 0 {
			fmt.Fprintf(os.Stderr, "groupdemo: seed %s has no port\n", h) // lookups drop port 0
			continue
		}
		out = append(out, a.AddrPort())
	}
	return out
}
