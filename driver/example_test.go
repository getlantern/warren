package driver_test

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"fmt"
	"net/netip"
	"time"

	"github.com/getlantern/warren/bencode"
	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/driver"
	"github.com/getlantern/warren/overlay"
)

var community = overlay.NewKey("example-community")

// routerConfig is a community router's config for these loopback examples.
func routerConfig() dht.Config {
	return dht.Config{
		ID:        community.NewID(netip.MustParseAddr("127.0.0.1")),
		Community: &community,
		// Every node here shares one IP, which the routing table's per-IP
		// limits would refuse. Never set this on the public internet.
		Unrestricted: true,
	}
}

// startRouters runs n community routers on loopback, joined into one DHT.
func startRouters(ctx context.Context, n int) (routers []*driver.Node, stop func(), err error) {
	stop = func() {
		for _, r := range routers {
			r.Close()
		}
	}
	var seeds []netip.AddrPort
	for range n {
		r, err := driver.Listen("127.0.0.1:0", routerConfig())
		if err != nil {
			stop()
			return nil, nil, err
		}
		routers = append(routers, r)
		seeds = append(seeds, r.Addr())
	}
	for range 2 {
		for _, r := range routers {
			if _, err := r.Bootstrap(ctx, seeds); err != nil {
				stop()
				return nil, nil, err
			}
		}
	}
	return routers, stop, nil
}

// A node saves its routing contacts and, after a restart, rejoins through
// them with no bootstrap server: what a phone does during a shutdown, when
// every seed abroad is unreachable.
func ExampleNode_Snapshot() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	routers, stop, err := startRouters(ctx, 12)
	if err != nil {
		fmt.Println("routers:", err)
		return
	}
	defer stop()
	target, _, err := routers[0].Put(ctx, dht.ImmutableValue([]byte("survives restarts")))
	if err != nil {
		fmt.Println("put:", err)
		return
	}

	// While running: save the snapshot now and then, to durable storage.
	node := routers[11]
	saved, err := node.Snapshot(ctx)
	if err != nil {
		fmt.Println("snapshot:", err)
		return
	}
	node.Close()

	// After a restart: the same ID, and the saved contacts instead of seeds.
	id, contacts, err := dht.ParseSnapshot(saved)
	if err != nil {
		fmt.Println("parse:", err)
		return
	}
	cfg := routerConfig()
	cfg.ID = id
	again, err := driver.Listen("127.0.0.1:0", cfg)
	if err != nil {
		fmt.Println("listen:", err)
		return
	}
	defer again.Close()
	if _, err := again.Rejoin(ctx, contacts); err != nil {
		fmt.Println("rejoin:", err)
		return
	}
	v, err := again.Get(ctx, target)
	if err != nil {
		fmt.Println("get:", err)
		return
	}
	s, _ := bencode.Decode(v)
	fmt.Printf("%s\n", s.Str)

	// Output:
	// survives restarts
}

// An app stores a small signed value under its key (BEP 44), and anyone
// who knows the key and salt reads the newest one.
func ExampleNode_PutMutable() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	routers, stop, err := startRouters(ctx, 10)
	if err != nil {
		fmt.Println("routers:", err)
		return
	}
	defer stop()

	pub, priv, _ := ed25519.GenerateKey(crand.Reader)
	salt := []byte("bridge-list")
	item, err := dht.NewMutable(priv, salt, 1, dht.ImmutableValue([]byte("v1")))
	if err != nil {
		fmt.Println("sign:", err)
		return
	}
	// PutMutable stores it once and reports how many nodes took it. Nodes
	// drop an item two hours after its last put, so a value meant to last
	// goes through PublishMutable instead, which puts it again periodically.
	done, err := routers[0].PutMutable(ctx, item, nil)
	if err != nil {
		fmt.Println("put:", err)
		return
	}
	fmt.Println("stored:", done.Stored > 0)

	got, err := routers[9].GetMutable(ctx, [32]byte(pub), salt)
	if err != nil || got == nil {
		fmt.Println("get:", err)
		return
	}
	v, _ := bencode.Decode(got.V)
	fmt.Printf("seq %d: %s\n", got.Seq, v.Str)

	// Output:
	// stored: true
	// seq 1: v1
}

// A node watches for the events that mark a shutdown.
func ExampleNode_Events() {
	node, err := driver.Listen("127.0.0.1:0", routerConfig())
	if err != nil {
		fmt.Println("listen:", err)
		return
	}
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		// Events are dropped if nothing reads them, and the channel
		// closes when the node does.
		for ev := range node.Events() {
			switch ev := ev.(type) {
			case dht.IsolationChanged:
				// Domestic nodes answer and foreign ones don't
				// (needs Config.IsolationMode): tell the user.
				fmt.Println("isolated:", ev.Isolated)
			case dht.PartitionChanged:
				// Many contacts failed at once (needs
				// Config.PartitionDetection).
				fmt.Println("partition suspected:", ev.Suspected)
			}
		}
	}()
	node.Close()
	<-watched
	fmt.Println("node closed")

	// Output:
	// node closed
}
