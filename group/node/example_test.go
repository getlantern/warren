package node_test

import (
	"context"
	crand "crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/driver"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/join"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/node"
	"github.com/getlantern/warren/group/roster"
	"github.com/getlantern/warren/overlay"
)

var community = overlay.NewKey("example-community")

// memberConfig is a community member's DHT config for this loopback example.
func memberConfig(readOnly bool) dht.Config {
	return dht.Config{
		ID:        community.NewID(netip.MustParseAddr("127.0.0.1")),
		Community: &community,
		ReadOnly:  readOnly,
		// Every node here shares one IP, which the routing table's per-IP
		// limits would refuse. Never set this on the public internet.
		Unrestricted: true,
	}
}

// startRouters runs n community routers on loopback, joined into one DHT.
func startRouters(ctx context.Context, n int) (seeds []netip.AddrPort, stop func(), err error) {
	var routers []*driver.Node
	stop = func() {
		for _, r := range routers {
			r.Close()
		}
	}
	for range n {
		r, err := driver.Listen("127.0.0.1:0", memberConfig(false))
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
	return seeds, stop, nil
}

// startHost runs a group host on a read-only loopback endpoint.
func startHost() (*node.Host, error) {
	return node.NewHost(endpoint.Config{
		DHT:     memberConfig(true),
		DHTAddr: "127.0.0.1:0",
		DataIP:  net.IPv4(127, 0, 0, 1),
	})
}

// inviteAnnounced waits until the record h publishes for iv in the current
// period has reached at least one holder, which is when a joiner can first
// find it.
func inviteAnnounced(ctx context.Context, h *node.Host, iv join.Invite) error {
	for {
		listener, err := iv.Listener(keys.PeriodOf(time.Now()))
		if err != nil {
			return err
		}
		var holders int
		if err := h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) { holders = len(d.HoldersFor(listener)) }); err != nil {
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

// A group's owner issues an invite link, and a newcomer who has nothing but
// the link joins: the link carries the group's name, the key to call the
// owner under, and bootstrap hints, but no group secret.
func ExampleHost_JoinByInvite() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	seeds, stop, err := startRouters(ctx, 10)
	if err != nil {
		fmt.Println("routers:", err)
		return
	}
	defer stop()

	// The owner founds a group and runs it on a host.
	owner, err := keys.NewIdentity(crand.Reader)
	if err != nil {
		fmt.Println("identity:", err)
		return
	}
	r, err := roster.Found(owner, "neighbours", 1)
	if err != nil {
		fmt.Println("found:", err)
		return
	}
	fold, err := r.Fold()
	if err != nil {
		fmt.Println("fold:", err)
		return
	}
	logs := memberlog.NewSet(r.Group())
	if err := logs.Update(fold); err != nil {
		fmt.Println("logs:", err)
		return
	}
	ownerHost, err := startHost()
	if err != nil {
		fmt.Println("host:", err)
		return
	}
	defer ownerHost.Close()
	if _, err := ownerHost.Endpoint().DHT().Bootstrap(ctx, seeds); err != nil {
		fmt.Println("bootstrap:", err)
		return
	}
	group, err := ownerHost.Join(ctx, node.Config{
		Me:     owner,
		Group:  r.Keyring(owner).Secrets[r.Group()],
		Roster: r,
		Logs:   logs,
	})
	if err != nil {
		fmt.Println("join:", err)
		return
	}

	// One use, good for an hour. The hints are DHT nodes the joiner can
	// bootstrap from: here the routers, in a shutdown any reachable
	// domestic node the owner knows.
	issued, err := group.Invite(ctx, 1, time.Hour, seeds[:2])
	if err != nil {
		fmt.Println("invite:", err)
		return
	}
	link := issued.Invite.Link() // hand this over out of band: a message, a QR code

	// Invite returns before the invite's record has reached the DHT, and a
	// join finds no one to call until it has. A link passed by hand takes
	// far longer than that; this example, which uses it at once, waits.
	if err := inviteAnnounced(ctx, ownerHost, issued.Invite); err != nil {
		fmt.Println("announce:", err)
		return
	}

	// The newcomer has only the link. Its host isn't bootstrapped:
	// JoinByInvite does that from the link's hints.
	invite, err := join.ParseLink(link)
	if err != nil {
		fmt.Println("link:", err)
		return
	}
	newcomer, err := keys.NewIdentity(crand.Reader)
	if err != nil {
		fmt.Println("identity:", err)
		return
	}
	newcomerHost, err := startHost()
	if err != nil {
		fmt.Println("host:", err)
		return
	}
	defer newcomerHost.Close()
	joined, err := newcomerHost.JoinByInvite(ctx, invite, newcomer, "newcomer", node.Config{})
	if err != nil {
		fmt.Println("join by invite:", err)
		return
	}

	fmt.Println("invited to:", invite.Name)
	err = joined.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		fold, err := r.Fold()
		if err != nil {
			return err
		}
		fmt.Println("newcomer's role:", fold.Roles[newcomer.Public()])
		fmt.Println("owner's role:", fold.Roles[owner.Public()])
		return nil
	})
	if err != nil {
		fmt.Println("roster:", err)
	}

	// Output:
	// invited to: neighbours
	// newcomer's role: member
	// owner's role: owner
}
