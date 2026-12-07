package endpoint_test

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/driver"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/overlay"
	"github.com/getlantern/warren/transport/hy2"
)

// community is the overlay every node in these examples joins. A deployment
// picks its own label and ships it in the app.
var community = overlay.NewKey("example-community")

// loopback is the address the examples run on, so they need no network.
var loopback = netip.MustParseAddr("127.0.0.1")

// memberConfig is a DHT config for one member of the community whose
// external address is ip. A phone is read-only (BEP 43): it queries but
// never answers, so it works behind any NAT. A router answers queries and
// holds records, so it needs an address others can reach.
func memberConfig(ip netip.Addr, readOnly bool) dht.Config {
	return dht.Config{
		// The ID is BEP 42 compliant for ip and carries the community tag.
		ID:        community.NewID(ip),
		Community: &community,
		ReadOnly:  readOnly,
	}
}

// startRouters runs n community routers on loopback, joined into one DHT,
// and returns their addresses for others to bootstrap from. A deployment
// has routers on reachable addresses instead: its own, and its users' that
// aren't behind a NAT.
func startRouters(ctx context.Context, n int) (seeds []netip.AddrPort, stop func(), err error) {
	var routers []*driver.Node
	stop = func() {
		for _, r := range routers {
			r.Close()
		}
	}
	for range n {
		cfg := memberConfig(loopback, false)
		// Every node here shares one IP, which the routing table's per-IP
		// limits would refuse. Never set this on the public internet.
		cfg.Unrestricted = true
		r, err := driver.Listen("127.0.0.1:0", cfg)
		if err != nil {
			stop()
			return nil, nil, err
		}
		routers = append(routers, r)
		seeds = append(seeds, r.Addr())
	}
	// Twice, so the routers that started first learn of the later ones.
	for range 2 {
		for _, r := range routers {
			if _, err := r.Bootstrap(ctx, seeds); err != nil {
				stop()
				return nil, nil, err
			}
		}
	}
	return seeds, stop, nil
}

// startPhone runs a read-only endpoint on loopback and bootstraps it.
func startPhone(ctx context.Context, seeds []netip.AddrPort) (*endpoint.Endpoint, error) {
	cfg := memberConfig(loopback, true)
	cfg.Unrestricted = true // loopback only, as in startRouters
	e, err := endpoint.New(endpoint.Config{
		DHT:     cfg,
		DHTAddr: "127.0.0.1:0", // ":0" on a device
		DataIP:  net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		return nil, err
	}
	if _, err := e.DHT().Bootstrap(ctx, seeds); err != nil {
		e.Close()
		return nil, err
	}
	return e, nil
}

// announced waits until e's record has reached at least one holder, which
// is when callers can first find it. Listen returns before that.
func announced(ctx context.Context, e *endpoint.Endpoint) error {
	for {
		var holders int
		if err := e.DHT().Inspect(ctx, func(d *dht.Node) { holders = len(d.Holders()) }); err != nil {
			return err
		}
		if holders > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// serveOptions is how a provider serves the one caller on a punched path.
// The receive windows are left at hy2's defaults, 1 MiB a stream and 2.5 MiB
// a connection, which are sized for a mobile network extension.
func serveOptions(secret []byte) hy2.Options {
	opts := hy2.FromSecret(secret, hy2.ObfsUTP)
	opts.SingleConn = true // the socket carries one caller's connection
	opts.MaxStreams = 64   // bound the streams that caller holds open
	return opts
}

// Two peers find each other on a community DHT by public key, punch a
// direct path, and exchange data over it: bootstrap, announce, discover,
// connect, exchange.
func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	seeds, stop, err := startRouters(ctx, 10)
	if err != nil {
		fmt.Println("routers:", err)
		return
	}
	defer stop()

	// Each peer's identity is an Ed25519 key. The caller needs only the
	// provider's public key, learned out of band.
	providerPub, providerKey, _ := ed25519.GenerateKey(crand.Reader)
	_, callerKey, _ := ed25519.GenerateKey(crand.Reader)

	// Bootstrap: both peers join the community DHT.
	provider, err := startPhone(ctx, seeds)
	if err != nil {
		fmt.Println("provider:", err)
		return
	}
	defer provider.Close()
	caller, err := startPhone(ctx, seeds)
	if err != nil {
		fmt.Println("caller:", err)
		return
	}
	defer caller.Close()

	// Announce: the provider publishes a signed record under its key and
	// keeps it fresh for as long as it listens.
	if err := provider.Listen(ctx, providerKey); err != nil {
		fmt.Println("listen:", err)
		return
	}
	if err := announced(ctx, provider); err != nil {
		fmt.Println("announce:", err)
		return
	}
	accepted := make(chan *endpoint.Conn, 1)
	go func() {
		c, _ := provider.Accept(ctx)
		accepted <- c
	}()

	// Discover and connect: the caller looks the record up, signals the
	// provider through the nodes holding it, and both punch.
	out, err := caller.Connect(ctx, callerKey, [32]byte(providerPub))
	if err != nil {
		fmt.Println("connect:", err)
		return
	}
	defer out.Close()
	in := <-accepted
	if in == nil {
		fmt.Println("accept failed")
		return
	}
	defer in.Close()
	fmt.Println("provider sees the caller's key:", in.PeerKey == [32]byte(callerKey.Public().(ed25519.PublicKey)))

	// Exchange data: hysteria2, shaped as BitTorrent uTP, over the punched
	// path. The provider serves streams and the caller opens them.
	server, err := hy2.Serve(ctx, in, providerKey, serveOptions(in.Secret),
		func(stream net.Conn, destination string) {
			defer stream.Close()
			io.Copy(stream, stream) // echo
		})
	if err != nil {
		fmt.Println("serve:", err)
		return
	}
	defer server.Close()
	client, err := hy2.Dial(ctx, out, out.Remote, out.PeerKey, hy2.FromSecret(out.Secret, hy2.ObfsUTP))
	if err != nil {
		fmt.Println("dial:", err)
		return
	}
	defer client.Close()

	stream, err := client.DialConn(ctx, "echo:1")
	if err != nil {
		fmt.Println("stream:", err)
		return
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("hello over a punched path")); err != nil {
		fmt.Println("write:", err)
		return
	}
	reply := make([]byte, 25)
	stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(stream, reply); err != nil {
		fmt.Println("read:", err)
		return
	}
	fmt.Printf("%s\n", reply)

	// Output:
	// provider sees the caller's key: true
	// hello over a punched path
}

// Datagrams can also go straight over the punched path, with no transport
// layered on it.
func ExampleConn_Send() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seeds, stop, err := startRouters(ctx, 10)
	if err != nil {
		fmt.Println("routers:", err)
		return
	}
	defer stop()
	providerPub, providerKey, _ := ed25519.GenerateKey(crand.Reader)
	_, callerKey, _ := ed25519.GenerateKey(crand.Reader)
	provider, err := startPhone(ctx, seeds)
	if err != nil {
		fmt.Println("provider:", err)
		return
	}
	defer provider.Close()
	caller, err := startPhone(ctx, seeds)
	if err != nil {
		fmt.Println("caller:", err)
		return
	}
	defer caller.Close()
	if err := provider.Listen(ctx, providerKey); err != nil {
		fmt.Println("listen:", err)
		return
	}
	if err := announced(ctx, provider); err != nil {
		fmt.Println("announce:", err)
		return
	}
	accepted := make(chan *endpoint.Conn, 1)
	go func() {
		c, _ := provider.Accept(ctx)
		accepted <- c
	}()
	out, err := caller.Connect(ctx, callerKey, [32]byte(providerPub))
	if err != nil {
		fmt.Println("connect:", err)
		return
	}
	defer out.Close()
	in := <-accepted
	if in == nil {
		fmt.Println("accept failed")
		return
	}
	defer in.Close()

	// Recv skips leftover hole-punching datagrams, which start with 'd', so
	// a raw protocol must never start one of its own with 'd'.
	if err := out.Send([]byte("ping")); err != nil {
		fmt.Println("send:", err)
		return
	}
	buf := make([]byte, 1500)
	in.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := in.Recv(buf)
	if err != nil {
		fmt.Println("recv:", err)
		return
	}
	fmt.Printf("%s\n", buf[:n])

	// Output:
	// ping
}

// A host app's memory monitor sheds warren's connections under pressure,
// and its network monitor reports a change of network.
func ExampleEndpoint_SetRefusing() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seeds, stop, err := startRouters(ctx, 4)
	if err != nil {
		fmt.Println("routers:", err)
		return
	}
	defer stop()
	e, err := startPhone(ctx, seeds)
	if err != nil {
		fmt.Println("phone:", err)
		return
	}
	defer e.Close()

	// Soft memory warning: shed the oldest connections.
	e.CloseOldest(2)

	// Hard warning: take no new connections, then close the rest. The DHT
	// node, a fraction of a MiB, keeps running, so the peer stays reachable.
	e.SetRefusing(true)
	e.CloseAll()
	_, callerKey, _ := ed25519.GenerateKey(crand.Reader)
	_, err = e.Connect(ctx, callerKey, [32]byte{})
	fmt.Println(err)

	// Pressure over.
	e.SetRefusing(false)
	fmt.Println("connections:", e.Connections())

	// Output:
	// endpoint: refusing new connections
	// connections: 0
}

// The platform's network-change callback (iOS NWPathMonitor, Android
// ConnectivityManager) calls Rebind.
func ExampleEndpoint_Rebind() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seeds, stop, err := startRouters(ctx, 4)
	if err != nil {
		fmt.Println("routers:", err)
		return
	}
	defer stop()
	e, err := startPhone(ctx, seeds)
	if err != nil {
		fmt.Println("phone:", err)
		return
	}
	defer e.Close()

	// The DHT sockets are replaced, records republished, and outbound
	// connections moved onto freshly punched paths.
	if err := e.Rebind(ctx); err != nil {
		fmt.Println("rebind:", err)
		return
	}
	fmt.Println("rebound")

	// Where the platform reports nothing, poll the default routes' local
	// addresses instead, which sends no packets.
	watching, stopWatching := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		e.WatchNetwork(watching, 5*time.Second)
	}()
	stopWatching()
	<-watched

	// Output:
	// rebound
}

// A node in a censored country: told which addresses are domestic, it
// keeps copies of every record on domestic nodes and notices when the
// border closes.
func ExampleConfig_censored() {
	// The app supplies the country's address ranges; warren ships none.
	domestic := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), // placeholder ranges
		netip.MustParsePrefix("2001:db8::/32"),
	}
	external := netip.MustParseAddr("192.0.2.7") // this node's public IP, if known

	cfg := endpoint.Config{
		DHT: dht.Config{
			ID:        community.NewID(external),
			Community: &community,
			ReadOnly:  true, // a phone behind a NAT
			Domestic: func(a netip.Addr) bool {
				a = a.Unmap()
				for _, p := range domestic {
					if p.Contains(a) {
						return true
					}
				}
				return false
			},
			DomesticCopies:     true,
			PartitionDetection: true,
			IsolationMode:      true,
		},
		DHTAddr: ":0",
	}

	fmt.Println("member of the community:", community.IsMember(cfg.DHT.ID))
	fmt.Println("valid BEP 42 ID:", krpc.IsSecureID(external, cfg.DHT.ID))
	fmt.Println("domestic:", cfg.DHT.Domestic(netip.MustParseAddr("192.0.2.200")), cfg.DHT.Domestic(netip.MustParseAddr("198.51.100.1")))

	// Output:
	// member of the community: true
	// valid BEP 42 ID: true
	// domestic: true false
}
