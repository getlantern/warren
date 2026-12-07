# warren

Reusable peer-to-peer coordination components, in Go, for circumvention tools
in censored environments. warren lets peers find each other, exchange
connection offers and open direct connections without a central server, and it
is designed to keep working during shutdowns and throttling, when the
international internet and a project's own infrastructure may be unreachable.

It does this by being a [Mainline DHT](https://www.bittorrent.org/beps/bep_0005.html)
node on the wire:

- **Discovery** runs in per-community DHTs (for example one per language) that
  speak unmodified Mainline KRPC. Records are also stored on nodes inside the
  country's address ranges, so the domestic part of a community keeps working
  when the border is cut.
- **Signaling** goes through the DHT itself (BEP 44 signed items), so there is
  no separate signaling service.
- **Connection establishment** is UDP hole punching with a strategy chosen per
  NAT pair, falling back to a blind relay drawn from the swarm.
- **Data** runs over hysteria2 on the punched socket, shaped to look like
  BitTorrent uTP.

Documentation:

- [DESIGN.md](DESIGN.md): the design, the measurements behind it, and the roadmap
- [docs/validation-degraded-connectivity.md](docs/validation-degraded-connectivity.md):
  how peer discovery and connection establishment behave under packet loss,
  latency, partitions, seed loss and network changes
- [docs/integration.md](docs/integration.md): how to embed warren in another
  circumvention tool

## Status

Prototype, pre-1.0. The API can change without notice. The stack is tested
mostly in a deterministic simulator and on loopback, with some live
measurements against public Mainline (see DESIGN.md); it has not been
field-tested in a censored network or deployed in a shipping app. Private
groups (`group/`) are the newest part and are still under review. DESIGN.md's
roadmap and "Next steps" sections say what is built and what is only planned.

## Packages

Coordination:

| Package | What it is |
|---|---|
| `endpoint` | Connects to peers by public key: DHT signaling, then hole punching, and the caller gets a connected UDP socket. The usual entry point |
| `driver` | Runs DHT nodes over real UDP sockets (one node, or an IPv4 and IPv6 pair) and exposes get, put, signaling and snapshots |
| `dht` | The Mainline DHT node as a sans-IO state machine: community overlay alongside an ordinary Mainline personality, BEP 44 storage, signaling, relay binding, isolation mode for shutdowns |
| `overlay` | Community membership carried as a keyed tag inside the node ID, so community DHTs stay separate while looking like ordinary Mainline nodes |
| `punch` | A sans-IO UDP hole-punching engine whose probes are ordinary KRPC pings, with a planner that picks a strategy for each NAT pair |
| `natprobe` | Characterizes the local NAT using public Mainline nodes as reflectors |
| `krpc`, `bencode` | Mainline message encoding (BEP 5, 32, 42, 43, 44) on a small bounded bencode codec |

Data plane:

| Package | What it is |
|---|---|
| `transport/hy2` | hysteria2 over an existing UDP socket, such as one `endpoint` punched, with both ends authenticated against warren keys |
| `utpshape` | Wraps a `net.PacketConn` so its traffic looks like encrypted BitTorrent over uTP (BEP 29). It hides; it does not authenticate |

Private groups (design in [docs/groups-design.md](docs/groups-design.md)):

| Package | What it is |
|---|---|
| `group/node` | A group member's runtime: listens under the member's rendezvous keys, where it admits only roster members, and under the keys of invites it has issued, where a caller who is not yet a member gets the join exchange and nothing else; syncs and moves content |
| `group/keys`, `group/roster`, `group/join` | Group key material and derivations, signed membership operations, and joining by invite |
| `group/memberlog`, `group/sync`, `group/session` | Signed, encrypted per-member logs, the exchange two members run on connect, and the members-only session that carries it |
| `group/content`, `group/swarm`, `group/transfer` | Encrypted blobs verified piece by piece, the fetch scheduler, and piece transfer between members |
| `group/directory` | An encrypted hint in the DHT of which members are online |
| `group/rostermodel` | An executable model of the roster rules, for tests only |

Testing and measurement:

| Package | What it is |
|---|---|
| `sim` | A deterministic virtual network with modeled NATs and a cuttable border between a domestic region and the rest of the world; runs the DHT, signaling and hole punching together |
| `survey`, `cmd/survey` | Measures how many public Mainline nodes in a region answer unsolicited traffic |
| `cmd/natprobe` | Command-line NAT characterization |
| `cmd/dhtbench` | Benchmarks warren's DHT on live Mainline next to libtorrent's |
| `cmd/ltfingerprint` | Compares warren's KRPC wire shape with real libtorrent |

## Build and test

Requires the Go version named in `go.mod`.

`cmd/ltfingerprint`, and `cmd/dhtbench` when it is given `-python` for its
libtorrent comparison (without it only warren runs), also run the Python
scripts under `tools/`. They need a Python 3 interpreter with the libtorrent
bindings: `-python` names it, and `cmd/ltfingerprint` defaults to `python3`.
The interpreter is started in isolated mode (`-I`), which ignores the user
site-packages directory and the `PYTHON*` environment variables, so install
the bindings system-wide or in a virtual environment and pass that
environment's interpreter. By default both commands expect to be run from the
repository root.

```sh
go build ./...
go vet ./...
go test ./...
```

The full test run takes several minutes; the simulations and the group
runtime's tests are the slow part.

To use it from another module:

```sh
go get github.com/getlantern/warren
```

## Acknowledgements

This work is supported by the [Open Technology Fund](https://www.opentech.fund/).

## License

GNU General Public License, version 3 or (at your option) any later version.
See [LICENSE](LICENSE).

This matches warren's GPL dependencies: `transport/hy2` uses
[sing](https://github.com/sagernet/sing) and
[sing-quic](https://github.com/sagernet/sing-quic), which are licensed under
the same terms.
