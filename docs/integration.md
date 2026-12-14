# Integrating warren

This guide is for a developer at another circumvention project who wants to
embed warren in a Go application. It covers what the library gives you, a
complete example, how to configure it for a censored network, how to run it
inside a mobile app, and what it doesn't do yet.

It describes the `main` branch. Where a feature isn't built, this guide says
so. [DESIGN.md](../DESIGN.md) holds the reasoning and the measurements behind
each part.

Every Go snippet below is copied from an `Example` function that `go test
./...` compiles and runs over loopback sockets. `docs/snippets_test.go` fails
if a snippet here drifts from the code it names.

## What warren provides

warren lets two devices that hold each other's public keys find each other
and open a direct, encrypted connection, with no server of yours in the path:

- **A DHT that is BitTorrent Mainline on the wire.** Nodes speak unmodified
  Mainline KRPC (BEP 5, 32, 42, 43, 44) and match libtorrent's message shapes.
- **Community overlays.** A deployment runs its own DHT for, say, a language
  community. Members recognize each other from a keyed tag inside the node ID,
  and answer everyone else as an ordinary Mainline node.
- **Shutdown survival.** Records are also stored on nodes inside the country,
  so the domestic half of a community keeps working when the border closes.
  Nodes detect the cut and adapt.
- **Signaling over the DHT.** A peer publishes a signed record under its key.
  The nodes that hold the record forward connection offers to it. There is no
  signaling service.
- **NAT hole punching**, with a strategy chosen per NAT pair, and a fallback
  through a volunteer relay drawn from the DHT when no direct path exists.
- **A data plane.** hysteria2 (QUIC) runs over the punched path, shaped to
  look like encrypted BitTorrent uTP, with both ends authenticated by their
  keys.
- **Private groups.** Small groups whose members reach each other under
  rotating blinded keys, join by invite link, and share signed logs and
  encrypted content.

## Packages and entry points

Most integrations need only the first three rows.

| Package | Use it for | Start at |
|---|---|---|
| `endpoint` | Connecting to a peer by public key: DHT, signaling, punching, relay fallback, network changes | `endpoint.New`, `Endpoint.Listen`, `Endpoint.Accept`, `Endpoint.Connect` |
| `transport/hy2` | Streams over a punched path: hysteria2 with uTP shaping | `hy2.Serve`, `hy2.Dial`, `hy2.FromSecret` |
| `overlay` | A community's key and member node IDs | `overlay.NewKey`, `Key.NewID` |
| `dht` | The DHT core's configuration and events | `dht.Config`, `dht.IsolationChanged`, `dht.ParseSnapshot` |
| `driver` | A DHT node on UDP sockets without the connection layer: routers, storing and reading records | `driver.Listen`, `Node.Bootstrap`, `Node.PutMutable`, `Node.Snapshot` |
| `group/app` | Private groups for an app: each kept in a directory, run, and reported as events | `app.Open`, `App.Create`, `App.Join`, `Group.Post`, `Group.Share` |
| `group/node` | Private groups on an endpoint | `node.NewHost`, `Host.Join`, `Node.Invite`, `Host.JoinByInvite` |
| `group/keys`, `group/roster`, `group/memberlog`, `group/join`, `group/content` | The pieces `group/node` is built from: identities, membership, logs, invites, blobs | `keys.NewIdentity`, `roster.Found`, `join.ParseLink` |
| `utpshape` | uTP shaping for any `net.PacketConn` | `utpshape.New` |
| `punch`, `natprobe`, `krpc`, `bencode` | Lower layers. `endpoint` drives them for you | |
| `sim` | A deterministic virtual network for tests, with modeled NATs and a border you can cut. Its own tests show how to drive it | |

`endpoint.Endpoint.DHT()` returns the endpoint's `*driver.Node`, so one
process uses both APIs on the same sockets.

## Adding it to your module

```sh
go get github.com/getlantern/warren@main
```

The module needs Go 1.26 or later. No version is tagged yet, so pin a commit
and expect the API to change before 1.0.

What you import decides what you link (`go list -deps` on each package):

| Import | Adds, beyond the standard library |
|---|---|
| `dht`, `driver`, `overlay` | nothing |
| `endpoint` | `golang.org/x/sys`, and for port mapping (`Config.PortMap`, linked whether or not it's on) `huin/goupnp`, `jackpal/go-nat-pmp`, `libp2p/go-netroute` (with `google/gopacket`'s routing types), `golang.org/x/net` and `golang.org/x/sync` |
| `transport/hy2` | `sagernet/sing-quic` and `sagernet/sing` (hysteria2), their QUIC, TLS and compression libraries, and the NAT port-mapping libraries `sing` links |
| `group/keys`, `group/roster`, `group/memberlog`, `group/join` | `filippo.io/edwards25519`, `golang.org/x/crypto` |
| `group/content` | those, and `zeebo/blake3` |
| `group/node` | all of the above: it runs its sessions over `transport/hy2` |
| `group/app` | `group/node`'s, and nothing more |

warren is licensed under GPL-3.0-or-later, as `sing` and `sing-quic` are.
An app that links warren must be distributed on terms compatible with that.

## End to end: bootstrap, announce, discover, connect, exchange data

The five steps map onto the API like this:

| Step | Call | What happens |
|---|---|---|
| Bootstrap | `Endpoint.DHT().Bootstrap(ctx, seeds)` | Joins the community DHT from known node addresses |
| Announce | `Endpoint.Listen(ctx, key)` | Publishes a signed record under the key and keeps it fresh |
| Discover and connect | `Endpoint.Connect(ctx, identity, peerKey)` | Looks the record up, signals the peer through the record's holders, and punches a path |
| Accept | `Endpoint.Accept(ctx)` | Returns the inbound connection, with the caller's verified key |
| Exchange data | `hy2.Serve` and `hy2.Dial`, or `Conn.Send` and `Conn.Recv` | Streams, or raw datagrams, over the path |

Discovery is by public key. warren has no "list the peers in this swarm"
call: a peer learns another's key out of band, from an invite, or from a
private group's roster.

The example runs both peers and ten routers in one process on loopback. First,
the shared setup. Every node joins one community:

<!-- snippet: endpoint/example_test.go -->
```go
// community is the overlay every node in these examples joins. A deployment
// picks its own label and ships it in the app.
var community = overlay.NewKey("example-community")
```

<!-- snippet: endpoint/example_test.go -->
```go
func memberConfig(ip netip.Addr, readOnly bool) dht.Config {
	return dht.Config{
		// The ID is BEP 42 compliant for ip and carries the community tag.
		ID:        community.NewID(ip),
		Community: &community,
		ReadOnly:  readOnly,
	}
}
```

A **router** answers queries, holds records and forwards offers, so it needs
an address others can reach. A **phone** is read-only (BEP 43): it queries
but never answers and never enters a routing table, so it works behind any
NAT. A phone can still listen and be called. This is a phone:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

`Unrestricted` turns off the routing table's per-IP limits, which a test
needs because every node shares `127.0.0.1`. Never set it in a deployment.

Then the flow itself. Each peer's identity is an Ed25519 key, and both join
the DHT:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

The provider announces itself and waits for callers:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

`Listen` returns before the record has reached the nodes that will hold it.
A caller that connects in that gap gets `dht.ErrNoRecord`. The example calls
at once, so it waits with this helper. An app would retry `Connect` instead:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

The caller connects by the provider's public key:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

Both ends now hold an `*endpoint.Conn`: a `net.PacketConn` whose only peer is
the other end. The path is authenticated. Only the provider's private key can
read the offer, the answer is signed by that key, and `Conn.PeerKey` on the
provider is the caller's verified key. `Conn.Secret` is known only to the two
ends.

Last, the data. hysteria2 runs over the path, with its password and
obfuscation key derived from `Conn.Secret` and its TLS certificate pinned to
the provider's key:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

The handler gets each stream with the destination string the caller named.
What a destination means is up to your app: a proxy treats it as a host and
port to dial, and the example treats it as a label.

The provider's options bound what one caller can hold:

<!-- snippet: endpoint/example_test.go -->
```go
func serveOptions(secret []byte) hy2.Options {
	opts := hy2.FromSecret(secret, hy2.ObfsUTP)
	opts.SingleConn = true // the socket carries one caller's connection
	opts.MaxStreams = 64   // bound the streams that caller holds open
	return opts
}
```

If you bring your own protocol, send datagrams on the `Conn` directly. Read
with `Recv`, which skips leftover hole-punching datagrams:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

A raw `Conn` is unencrypted and unshaped. Use `Conn.Secret` to key your own
handshake.

### Routers

Signaling depends on the nodes that hold a record running warren, because
they forward offers to the listener. So a community needs routers: nodes
that aren't read-only, on addresses that accept unsolicited UDP. Those are
your own servers plus any users on reachable connections. The example starts
ten on loopback:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

A router's ID must be BEP 42 compliant for its public IP, which
`Key.NewID(ip)` takes care of. Members admit a node to their community
routing table only if its ID is valid for the address it sends from, so a
router must know its public IP before it starts. A router relays for peer pairs that can't
punch, within `dht.Config.RelayRate` and `MaxRelayPairs`. Set `DisableRelay`
to opt out.

A device can also start read-only and promote itself:
`endpoint.Config.Promote` lets an endpoint route once peers show it's
reachable, under an ID made for the address they agree on, and
`Config.PortMap` asks the router to forward its port so it can be
([DESIGN.md](../DESIGN.md), track E). Both are opt-in per device, and cover
the IPv4 node only. Routers you run at known public addresses are
configured as above.

### Storing and reading small records

The DHT also stores BEP 44 items of up to 1000 bytes, which an app can use
for its own signed records:

<!-- snippet: driver/example_test.go -->
```go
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
```

Items are signed but not encrypted. Anyone who knows the key and salt can
read one, so encrypt the value yourself if it is sensitive.

## Configuring for censored environments

### Regional or language communities

A community is a 32-byte key derived from a label with
`overlay.NewKey(label)`. Every node in the community sets
`dht.Config.Community` to it and uses an ID made by `Key.NewID`. Run one
community per language or region, such as one for Farsi speakers, and
include people inside and outside the country: the diaspora's routers serve
the community in normal times, and the domestic ones carry it through a
shutdown.

A member node keeps two routing tables. Queries from tagged IDs are answered
from the community table. Everything else gets ordinary Mainline answers
from a small Mainline table, so a probe without the key sees a BitTorrent
node.

Each community needs its own socket and ID. An app in two communities runs
two endpoints.

The key ships in your app, so a censor who extracts it can test node IDs for
the tag. The tag defeats generic DHT fingerprinting and keyless probing. It
does not hide a community from a censor who targets it specifically.

### Local network ranges

To survive a border cut, a node must know which addresses are inside the
country. You supply that as `dht.Config.Domestic`, and turn on the three
behaviors built on it:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

- `DomesticCopies` sends every record to the closest domestic nodes as well
  as the closest overall, so lookups still find it when foreign holders
  vanish.
- `PartitionDetection` reacts to a sudden rise in failures by evicting dead
  contacts faster, refreshing, and republishing.
- `IsolationMode` detects the durable state where domestic contacts answer
  and foreign ones don't. While isolated, lookups skip foreign candidates and
  holders re-put the records they store, so a record outlives a publisher
  that is abroad or offline. One foreign answer ends isolation.

**Not provided:** warren ships no address ranges for any country and does
not fetch or update them. Your app brings a prefix list (from RIR delegation
data or a GeoIP database, say) and decides how to keep it current. All three
flags are off by default.

A read-only phone never enters a routing table, so its ID is not checked
against its address. If it doesn't know its public IP, any address works as
the argument to `NewID`.

Your app can watch for the cut and tell the user, or change its own
behavior:

<!-- snippet: driver/example_test.go -->
```go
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
```

On an endpoint, the endpoint itself reads `Events()`, so ask for the state
instead: `Endpoint.DHT().Inspect` with `dht.Node.Isolated` and
`dht.Node.PartitionSuspected`.

### Bootstrap snapshots

During a shutdown your seed nodes abroad are unreachable. A node that saved
its routing contacts can rejoin through domestic ones with no bootstrap
server. Save a snapshot now and then while running:

<!-- snippet: driver/example_test.go -->
```go
	// While running: save the snapshot now and then, to durable storage.
	node := routers[11]
	saved, err := node.Snapshot(ctx)
	if err != nil {
		fmt.Println("snapshot:", err)
		return
	}
	node.Close()
```

After a restart, use the saved contacts in place of seeds:

<!-- snippet: driver/example_test.go -->
```go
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
```

On an endpoint these are `Endpoint.DHT().Snapshot` and
`Endpoint.DHT().Rejoin`. Saved contacts are untrusted candidates: each
enters the routing table only after it answers.

Reuse the saved ID only where it is still valid. A router's ID is bound to
its public IP (BEP 42), and members admit a node to their community routing
table only if its ID matches the address it sends from. A router that
restarts on a different public IP must make a new ID with `Key.NewID` for
the new address, and can still pass the saved contacts to `Rejoin`. The
example reuses the ID because loopback addresses are exempt from the check.
A read-only phone is in nobody's routing table, so it can keep its ID.

**What is and isn't built:**

- The snapshot format (libtorrent's saved DHT state, at most 256 contacts)
  and `Rejoin` are built and tested.
- warren does not write the snapshot to disk or load it. Your app stores
  the bytes and decides how often.
- A dual-stack node's snapshot covers only its primary (IPv4) node.
- There is no signed or distributable snapshot, and no tool that builds one
  for shipping inside an app. A new install still needs seed addresses,
  an invite's hints, or a snapshot your app ships by its own means.
- warren ships no seed list for any community and does not resolve host
  names. `Bootstrap` takes addresses, and your app supplies them.

### Invitations

Invitations are built for private groups. An invite link carries the group's
name, an invite key and secret, an expiry, and up to 16 bootstrap hints: addresses of
DHT nodes the joiner can start from. It carries no group secret and no
member key. Because the hints can be domestic nodes the inviter knows, a link
handed over inside the country lets a new user join with no foreign
bootstrap.

A group's owner issues a link:

<!-- snippet: group/node/example_test.go -->
```go
	// One use, good for an hour. The hints are DHT nodes the joiner can
	// bootstrap from: here the routers, in a shutdown any reachable
	// domestic node the owner knows.
	issued, err := group.Invite(ctx, 1, time.Hour, seeds[:2])
	if err != nil {
		fmt.Println("invite:", err)
		return
	}
	link := issued.Invite.Link() // hand this over out of band: a message, a QR code
```

`Invite` returns once the node listens for the invite, before the invite's
record has reached the DHT. A join attempted in that moment fails with
`node.ErrNoListener`. A link passed by hand arrives long after, but a test
that joins at once should wait, as the example does with
`dht.Node.HoldersFor`.

The newcomer, who has only the link, joins. Its host has not been
bootstrapped: `JoinByInvite` does that from the hints:

<!-- snippet: group/node/example_test.go -->
```go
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
```

For the owner's side, the example founds the group and runs it on a host:

<!-- snippet: group/node/example_test.go -->
```go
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
```

<!-- snippet: group/node/example_test.go -->
```go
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
```

`node.Config.Approve` lets the owner's app accept or decline each request.
Invites the node issued survive a restart only if you set `Config.Invites`
and pass them back as `Config.Issued`.

**Not provided:** there is no invitation into a community DHT apart from a
group. A device that isn't joining a group gets into a community with the
community label and at least one node address, both of which your app
delivers. Nothing in warren limits who may join a community.

### Private groups

`group/node` runs groups of up to about 50 members on an endpoint. Members
call each other under per-hour blinded keys that only members can compute,
sync signed per-member logs (`Node.Post`, `Node.SyncAll`), and publish and
fetch encrypted blobs piece by piece (`Node.PublishBlob`, `Node.Fetch`,
`Node.Open`). Removal rekeys the group.
[groups-design.md](groups-design.md) is the specification.

`group/app` runs them for an app. It keeps each group in a directory you
name (the member identity, the roster and logs, the invites it issued, and
its content in a `content.DirStore`), saves every entry this device signs
before a peer can read it, runs each group's ticks and syncs, and reports
what changes as events (`app.Config.OnEvent`). An app that uses
`group/node` directly owns all of that itself: persistence (with
`node.Config.Wrote` and `node.Config.Held` for what this device signs),
and calling `Node.Tick` every few minutes. The human protocol review of the group design
is still open ([a3-review-brief.md](a3-review-brief.md)), so treat the group
protocol as unreviewed.

## Embedding warren in an app

### As a Go module

warren is plain Go. A Go app imports the packages and calls them, as in the
examples. Everything is in-process: there is no daemon, no configuration
file, and nothing written to disk except in a directory you name: by
`group/app`, or by `content.DirStore` if you use it directly.

For private groups there's a gomobile binding, `mobile/groups`, which the
demo app in `mobile/demo` uses on Android, iOS and macOS. Beyond it there
are no C or other language bindings: the API uses types that gomobile
can't export (`[32]byte`, `netip.AddrPort`, `crypto.Signer`, callbacks), so
an app that needs more than the binding offers, and whose core is not Go,
needs a thin wrapper of its own that it exports instead. An app whose tunnel core is already Go, as many
VPN and proxy clients' are, links warren into that core.

`CGO_ENABLED=0 go build ./...` succeeds for `linux/amd64`, `linux/arm`,
`windows/amd64` and `android/arm64` as well as macOS. For `ios/arm64`, the
library packages build without cgo:

```sh
GOOS=ios GOARCH=arm64 go build $(go list ./... | grep -v '/cmd/\|/docs$')
```

The command-line tools in `cmd/` are programs, which Go links for iOS only
with cgo and the iPhoneOS SDK, so a plain `GOOS=ios go build ./...` fails
on them. With cgo enabled and `CC` pointed at the SDK's clang, as
`tools/iossim/run.sh` does for the simulator, everything builds.

The test suite has run on macOS, and the endpoint's memory test in the iOS
simulator (`tools/iossim/run.sh`). The repository has no CI yet.

### Inside a mobile network extension

An iOS Network Extension has about 50 MB before the system kills it, shared
with the tunnel's own datapath. warren is built to fit beside one.

**Memory.** Go heap and stack growth measured in-process
([DESIGN.md](../DESIGN.md), *Data plane*):

| State | macOS | iOS simulator |
|---|---|---|
| Read-only DHT node, bootstrapped, idle | 0.04 MiB | 0.06 MiB |
| Listening as a provider | 0.26 MiB | 0.22 MiB |
| 64 MiB transfer behind a slow reader, both ends | 7.6 MiB peak | 7.4 MiB peak |
| Same, with hysteria2's stock receive windows | 23.6 MiB peak | 26.2 MiB peak |

These figures are what warren allocates. They are not the process's
`phys_footprint`, which the system judges and which also counts the Go
runtime and native memory. That has not been measured on a device.

- Run phones with `ReadOnly: true`. A read-only node stores nothing for
  others.
- Leave `hy2.Options.StreamWindow` and `ConnWindow` at zero. The defaults
  are 1 MiB and 2.5 MiB, set for an extension. hysteria2's stock 8 MiB and
  20 MiB are what the last row of the table measures.
- A connection's memory is mostly its receive buffers, freed when you close
  the `Conn` and the transport above it. The idle DHT is a fraction of a MiB.

Wire your memory monitor to the endpoint's shedding calls:

<!-- snippet: endpoint/example_test.go -->
```go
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
```

**Sockets.** An endpoint holds one UDP socket per address family for the
DHT, and one data socket per connection. While punching through a hard NAT,
a punch can open up to 64 more for a few seconds. `Config.MaxPunchSockets`
caps the extra sockets across all punches in flight. Its default is a
quarter of the process's soft open-file limit, between 16 and 512. A punch
that can't get sockets tries with fewer, then uses its relay. `MaxInbound`
(default 8) caps inbound punches in flight. If your extension shares its
file-descriptor limit with a busy datapath, set both lower.

warren's sockets must not be routed into your own tunnel. The only control
is the bind address: `Config.DHTAddr`, `DataIP` and `DataIP6` bind sockets to
a local IP. **Not provided:** there is no hook to run on each new socket, so
you can't call Android's `VpnService.protect` on warren's sockets or bind
them to an interface by name. On Android, exclude the app from its own VPN
or exclude the routes. A socket hook would be a library change.

**Lifecycle.**

- Create one endpoint when the extension starts and `Close` it when the
  extension stops. `Close` stops the DHT node and listening. Close the
  connections you hold yourself.
- Save a snapshot periodically and before the extension stops, and `Rejoin`
  from it at the next start, falling back to `Bootstrap`.
- When the device changes network, call `Rebind` (next section).
- A listening endpoint polls its record's holders every
  `dht.Config.KeepaliveInterval` (25 seconds by default) to keep its NAT
  mappings open. An extension that the system suspends stops doing this,
  and callers can't reach it until it runs again and republishes. warren has
  no push-notification wake-up path.
- Offers are timestamped, and a listener refuses one signed more than 60
  seconds from its own clock. Records are found under a salt that rotates
  hourly. So a device whose clock is off by more than a minute can't
  connect or be connected to.

## Operational notes

### Runtime requirements

- Go 1.26 or later.
- Outbound UDP. warren uses no TCP, no DNS and no TLS to any server. The
  one exception is port mapping (`endpoint.Config.PortMap`), on the LAN
  only: NAT-PMP is UDP to the default gateway, and UPnP is an SSDP
  multicast search plus HTTP to the gateway for its description and
  control.
- No privileges: it opens ordinary UDP sockets on unprivileged ports and
  needs no TUN device.
- A clock within a minute of the peer's. Connection offers are refused
  beyond 60 seconds of skew.
- For routers: a public address, or a NAT that accepts unsolicited UDP, and
  a node ID made for that address.
- Seed addresses for the community, from your app.

### Network changes

When a device moves between Wi-Fi and cellular, its sockets, NAT mappings
and every holder's forwarding entry point at an address that no longer
works. Call `Endpoint.Rebind` from the platform's notification: iOS
`NWPathMonitor`, Android `ConnectivityManager`.

<!-- snippet: endpoint/example_test.go -->
```go
	// The DHT sockets are replaced, records republished, and outbound
	// connections moved onto freshly punched paths.
	if err := e.Rebind(ctx); err != nil {
		fmt.Println("rebind:", err)
		return
	}
	fmt.Println("rebound")
```

`Rebind` keeps the node's ID along with its routing tables and stored
records. That suits a read-only device, which is in nobody's routing table.
It doesn't suit a router whose public IP has changed: its ID was made for
the old address, and members won't admit it to their community routing
tables under it (see *Bootstrap snapshots*). Close such a router and start
it again with an ID made by `Key.NewID` for the new address, passing its
saved contacts to `Rejoin`.

Outbound connections migrate: each punches a fresh path and moves onto it,
and hysteria2 streams above carry on. An inbound connection can't migrate
itself and resumes when its caller does.

Where the platform reports nothing, `WatchNetwork` polls instead:

<!-- snippet: endpoint/example_test.go -->
```go
	// Where the platform reports nothing, poll the default routes' local
	// addresses instead, which sends no packets.
	watching, stopWatching := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		e.WatchNetwork(watching, 5*time.Second)
	}()
```

A connection also migrates by itself when the peer goes silent for
`Config.StallTimeout` (5 seconds by default) after being sent something.
Silence is measured over datagrams your code reads, so a raw connection that
writes without reading should set `StallTimeout` negative.

### Resource limits

Every resource is bounded. The ones worth knowing:

| Limit | Default | Set by |
|---|---|---|
| Concurrent inbound punches | 8 | `endpoint.Config.MaxInbound` |
| Extra sockets across all punches | ¼ of the open-file limit, 16 to 512 | `endpoint.Config.MaxPunchSockets` |
| Time for one punch | 6 s | `endpoint.Config.PunchDeadline` |
| Keys one node listens under | 64 | `dht.MaxListeners` |
| Concurrent DHT lookups | 16 | `dht.Config.MaxLookups` |
| Items a router stores for others | 4096 | `dht.Config.MaxItems` |
| Stored value size | 1000 bytes | `dht.MaxValueSize` (BEP 44) |
| Signaling payload | 900 bytes | `dht.MaxSignalPayload` |
| Pairs a router relays at once | 16 | `dht.Config.MaxRelayPairs` |
| Relay rate per pair | 512 KiB/s | `dht.Config.RelayRate` |
| Receive window per stream, per connection | 1 MiB, 2.5 MiB | `hy2.Options.StreamWindow`, `ConnWindow` |
| Streams per connection | hysteria2's default, effectively unbounded | `hy2.Options.MaxStreams` |

Past `MaxLookups`, an operation fails with `dht.ErrBusy`. Retry it.

### Who may connect

Anyone who knows a listener's public key can call it. Three controls limit
that:

- `endpoint.Config.Authorize` and `AuthorizeListener` decide which caller
  keys a listener answers. A refused caller gets silence.
- An inbound rate limiter bounds punches per caller key and per probed
  network, so a forged offer can't turn a listener into a packet reflector.
- `endpoint.Config.RelayOnly` never reveals this device's addresses to
  peers: every connection goes through a relay.

A peer you connect to directly learns your IP address. Use `RelayOnly` when
that matters more than speed.

## Known limitations

**Validation**

- Results come from loopback tests and deterministic simulation with modeled
  NATs. There is no field measurement from a censored network yet.
- The shutdown simulation does not model packet loss, provider-level splits
  inside a country, or adversarial nodes.
- Whether a community survives a shutdown depends on how many domestic
  nodes can act as routers. Most mobile users are behind carrier NAT and can
  only be read-only. This supply has not been measured in any target country.

**Detection**

- The community key ships in the app. A censor who extracts it can identify
  members' node IDs.
- Message shapes match libtorrent 2.1.1. Timing (timeouts, retry cadence,
  refresh intervals) has not been compared.
- Offers reach read-only listeners as `put` queries. libtorrent never
  queries read-only nodes, so a stateful observer could notice.
- BEP 51 `sample_infohashes` is answered with "method unknown", which a
  current libtorrent node would not do.
- After a migration the QUIC connection IDs stay the same, so an observer
  on both networks could link the two paths.

**Not built**

- No release is tagged, and the API may change.
- warren is GPL-3.0-or-later, so it can't be linked into an app distributed
  on incompatible terms.
- No bundled seed lists, country address ranges, or shippable snapshots.
- No per-socket hook for VPN protection or interface binding.
- No C bindings (`mobile/groups` is a gomobile binding for private groups).
- Promotion from read-only to router (`endpoint.Config.Promote`) covers the
  IPv4 node only.
- Port mapping (`endpoint.Config.PortMap`: NAT-PMP or UPnP, no PCP) covers
  the IPv4 DHT socket only, not punch sockets.
- Relays run over IPv4 only. A dual-stack node's snapshot covers only its
  IPv4 node.
- No store-and-forward: both peers must be online to connect.
- The configurable traffic-shaping engine in
  [shaping-design.md](shaping-design.md) is a design. uTP shaping is the
  only shaper built.
- Lookup provenance quotas and pre-publishing the next hour's record are
  planned, not built.

**Other**

- A migratable connection does not do path MTU discovery. Packets stay at
  QUIC's 1200-byte initial size.
- Memory on a real iOS device, and the device's open-file limit, have not
  been measured.
- The private-group protocol has had an independent review of its
  cryptography but not yet its human protocol review.

## Further reading

- [DESIGN.md](../DESIGN.md): the architecture, wire formats, NAT strategy
  matrix, and measurements.
- [groups-design.md](groups-design.md): private groups.
- [shaping-design.md](shaping-design.md): the planned shaping engine.
- Package documentation: `go doc github.com/getlantern/warren/endpoint`,
  and likewise for each package.
