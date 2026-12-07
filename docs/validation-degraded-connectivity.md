# Validation under degraded connectivity

This document reports how warren's peer discovery and connection
establishment behave when the network is degraded: packet loss, added latency
and jitter, a closed international border, lost seed nodes, and a phone
changing address.

Every number here comes from the deterministic simulator in `sim/`, not from
a field measurement. The simulator runs the library's real DHT, signaling,
NAT-inference and hole-punching code over a modeled network and modeled NATs
in virtual time. Read the [Limitations](#limitations) before relying on any
figure.

- Raw trials: [`docs/validation/*.csv`](validation/), one row per trial.
- Harness: [`sim/degraded_test.go`](../sim/degraded_test.go).
- The tables below are generated from the CSV files by
  [`sim/degraded_report_test.go`](../sim/degraded_report_test.go). A test
  (`TestValidationDocMatchesData`) fails if a table and its CSV disagree.

## Summary

Each condition ran 20 seeded trials per NAT pair, so 40 in all; a row that
adds up several conditions has more. "First dial" is one connection attempt
with no retry. "With redials" lets the caller dial again one second after
each failure, for up to 60 seconds (120 seconds after an address change).

<!-- generated: summary -->
| Scenario | Discovery, first dial | Connection, first dial | Connection with redials |
|---|---|---|---|
| Packet loss 0% | 40/40 | 40/40 | 40/40 |
| Packet loss 5% | 40/40 | 40/40 | 40/40 |
| Packet loss 20% | 28/40 | 28/40 | 40/40 |
| Packet loss 40% | 5/40 | 5/40 | 13/40 |
| 40 ms round trip, with jitter | 40/40 | 40/40 | 40/40 |
| 300 ms round trip, with jitter | 40/40 | 40/40 | 40/40 |
| 1 s round trip, with jitter | 40/40 | 40/40 | 40/40 |
| 300 ms round trip and 20% loss | 31/40 | 30/40 | 40/40 |
| Border closed 1 minute to 3 hours, both phones inside | 160/160 | 160/160 | 160/160 |
| Border closed, new phone that knows only seeds abroad | 0/40 | 0/40 | 0/40 |
| Border closed, phone restarting from a saved snapshot | 40/40 | 40/40 | 40/40 |
| Border reopened 1 minute, provider abroad | 0/40 | 0/40 | 40/40 |
| Border reopened 5 and 30 minutes, provider abroad | 80/80 | 80/80 | 80/80 |
| 2 of 4 seeds offline, cold start | 40/40 | 40/40 | 40/40 |
| All seeds offline, phones already joined | 40/40 | 40/40 | 40/40 |
| All seeds offline, cold start from the seed list | 0/40 | 0/40 | 0/40 |
| All seeds offline, restart from a saved snapshot | 40/40 | 40/40 | 40/40 |
| Provider, caller or both change address, `Rebound` called | 120/120 | 120/120 | 120/120 |
| Provider changes address, `Rebound` not called | 14/40 | 14/40 | 40/40 |
<!-- end generated: summary -->

What the runs show:

- **Loss.** At 5% loss everything still connected on the first dial, in a
  median of 1.39 to 1.60 seconds against 0.53 to 0.69 seconds with no loss.
  At 20% loss the first dial failed in 12 of 40 trials; every trial
  connected within the 60-second redial window. **At 40% loss the library
  mostly fails**: 5 of 40 first dials connected and 13 of 40 connected within
  60 seconds. Every first dial that failed, failed in signaling, not in hole
  punching.
- **Latency and jitter.** Every trial connected at every latency. Time
  grows with the round trip: at 1 second, a connection took a median of 7.5
  to 8.8 seconds.
- **Border closed.** Two phones inside the country kept finding and
  connecting to each other at 1 minute, 10 minutes, 1 hour and 3 hours after
  the cut, in every trial. A phone that restarted during the cut rejoined
  from a snapshot saved before it. A phone with nothing but the addresses
  of seeds abroad could not join at all. After the border reopened, a
  provider abroad was not reachable on the first dial at 1 minute, was
  reached by redialing within a median of 7.0 to 10.0 seconds, and was
  reachable on the first dial at 5 and 30 minutes.
- **Seed loss.** Losing every seed did not affect phones already in the
  network, or a phone restarting from a saved snapshot. A cold start that
  knows only dead seeds fails, as it must.
- **Address change.** After a phone moved to a new address and told the
  library, the next dial, started one second later, connected in every
  trial. The connection was up a median of 1.5 to 4.5 seconds after the move.
  When the provider moved and the library was not told, 14 of 40 first dials
  connected, and redialing connected all 40.

## Method

### What is real and what is modeled

Real library code, unmodified: the DHT node (`dht/`), including community
overlays, BEP 42/43/44, signaling through record holders, relays, domestic
copies, partition detection and isolation mode; passive NAT inference
(`natprobe/`, `endpoint.ProfileOf`); and the hole-punching session (`punch/`).
These are sans-IO state machines, so the same code runs here and over UDP.

Modeled by the simulator (`sim/sim.go`, `sim/nat.go`): the network (latency,
loss, a border between a home region and abroad, hosts that are offline),
NATs (RFC 4787 mapping, filtering and port allocation behaviors), and time.
The harness itself plays the application: it follows the same steps as
`endpoint.Endpoint.Connect` and its inbound side, but it is test code, not
the `endpoint` package.

Three simulator additions were made for this work, all test-harness only:
`Sim.Delay` replaces the built-in latency model so that latency and jitter
can be set, `Sim.Readdress` moves a host behind a NAT to a new public
address with a fresh NAT, and `Session.Closed` stops delivery to a punch
session's sockets. The harness closes a session when it reports that it
connected or failed, because `punch.Runner` stops reading its sockets at
that point: a finished session must not answer a peer's retried packets.

### Topology

- **Routers.** 60 publicly reachable community nodes in the home region (for
  the border scenario, 60 at home and 120 abroad). The first four are the
  seeds (for the border scenario, three seeds, all abroad). Routers
  bootstrap 50 ms apart and the network settles before anything is measured.
- **Phones.** Read-only DHT nodes behind a NAT, as phones run. One is the
  *provider*: it listens under a public key. One is the *caller*: it knows
  only that public key.
- **NAT pairs** (provider/caller). Each scenario runs with two:
  - `cone/cone`: endpoint-independent mapping, address-and-port-dependent
    filtering, port-preserving. A direct path is possible.
  - `cgnat-block/random`: both map per destination, one from a 2048-port
    block and one from the whole port range. No direct path is expected, so
    this pair exercises the relay fallback through a router.
- **Built-in latency** (all scenarios except the latency sweep): 15 to 60 ms
  one way inside a region, 120 to 220 ms across the border, drawn per
  packet.

### What is measured

| Measure | Definition |
|---|---|
| Join | From a phone's `Bootstrap` (or `Rejoin`) call until 3 community contacts have answered it. 3 is what a dial reflects off. |
| Announce | From the provider's `Listen` call until it has a holder for its signed record. The library adopts holders when a publication completes: every store request for the record has resolved (acknowledged, answered with an error, or timed out), and at least one was acknowledged. This is later than the first acknowledgment, and under loss it can include the timeout of a request to another node. |
| Discovery | From the caller's `Signal` call, knowing only the provider's public key, until it holds the provider's answer. This covers the record lookup, the offer forwarded through a holder and the NAT, and the answer's return. It includes up to 1 second in which the provider gathers its own address. |
| Connection | From the start of the dial until both ends report a path (`punch.Connected`), direct or relayed through a router. It includes discovery. |
| Direct / relayed | Of the first dials that connected, how many used a direct path and how many a relay. |
| Recovery | Address change: from the change until a connection is up. Border: from the cut or the reopening until the caller phone enters or leaves isolation mode. |

Success rates are counts of trials. Times are over successful trials only,
as median (p50) and 95th percentile (p95) by nearest rank. Over 20
successes the p95 is the second-slowest. The join columns pool the provider's
and the caller's joins, so they have up to 40 samples per row and the p95 is
then the third-slowest. Join and announce times are read every 10 ms
of virtual time; discovery and connection times are exact to the millisecond.

### Policy the harness plays

A real application decides when to retry. The harness uses one fixed policy
and reports first attempts separately, so the library's own behavior is
visible:

- **Bootstrap** is called again every 10 seconds until the phone has joined,
  for up to 60 seconds. "Joined on first call" counts phones that needed one
  call. The library does not remember seeds or retry a bootstrap that got no
  reply.
- **Dials.** After a failed dial the caller dials again 1 second later, for
  up to 60 seconds from the first dial (120 seconds from the change in the
  address-change scenario).
- **When a dial ends.** A dial ends when the caller's punch session fails,
  or when both sessions have a result. A connection needs both ends to
  report a path and is timed to the later of the two. If the caller reports
  a path and the provider's session then fails, the dial is counted as
  failed at that point, and the 1-second pause before the redial starts
  there. An application would learn of a one-sided path only from the
  failure of the handshake on top of it, which the simulator does not
  model.
- **Timing.** A phone dials 30 seconds after it began to bootstrap. The
  provider has been listening for at least 60 seconds.
- **Waits.** Each side waits up to 1 second to learn its own public address
  (`endpoint`'s default `GatherWait`) and punches with the default 6-second
  deadline. The harness waits up to 60 seconds for signaling to report a
  result and 20 seconds for punching. On every first dial the library
  reported success or failure before either cap; later dials record only
  whether they connected.

### Seeds

Each condition runs 20 seeds per NAT pair: 1 to 20 for `cone/cone` and 1001
to 1020 for `cgnat-block/random`. A trial is a pure function of its seed
(`TestDegradedTrialDeterministic`), so the CSV files regenerate exactly.

## Results

### 1. Packet loss

Routers settle for 5 minutes on a healthy network. Then every datagram, on
every link in both directions, is dropped independently with the given
probability. Five minutes later the two phones start from nothing under that
loss: join, announce, join, dial.

```
WARREN_VALIDATION_SEEDS=20 WARREN_VALIDATION_OUT=$PWD/docs/validation \
  go test ./sim -run 'TestDegradedConnectivity/loss' -count=1 -timeout 60m -v
```

<!-- generated: loss -->
**Peer discovery**

| Condition | NAT (provider/caller) | Joined on first call | Joined within 60 s | Join p50 / p95 | Announced within 120 s | Announce p50 / p95 | Discovered, first dial | Discover p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| 0% loss | cone/cone | 40/40 (100%) | 40/40 (100%) | 80 ms / 100 ms | 20/20 (100%) | 230 ms / 290 ms | 20/20 (100%) | 348 ms / 403 ms |
| 0% loss | cgnat-block/random | 40/40 (100%) | 40/40 (100%) | 80 ms / 100 ms | 20/20 (100%) | 250 ms / 290 ms | 20/20 (100%) | 341 ms / 414 ms |
| 5% loss | cone/cone | 40/40 (100%) | 40/40 (100%) | 90 ms / 100 ms | 20/20 (100%) | 3.20 s / 5.09 s | 20/20 (100%) | 1.22 s / 2.19 s |
| 5% loss | cgnat-block/random | 40/40 (100%) | 40/40 (100%) | 80 ms / 110 ms | 20/20 (100%) | 3.14 s / 4.15 s | 20/20 (100%) | 1.19 s / 1.32 s |
| 20% loss | cone/cone | 38/40 (95%) | 40/40 (100%) | 110 ms / 200 ms | 20/20 (100%) | 4.25 s / 5.22 s | 12/20 (60%) | 2.21 s / 7.30 s |
| 20% loss | cgnat-block/random | 39/40 (98%) | 40/40 (100%) | 100 ms / 170 ms | 20/20 (100%) | 4.18 s / 6.06 s | 16/20 (80%) | 2.26 s / 7.41 s |
| 40% loss | cone/cone | 32/40 (80%) | 40/40 (100%) | 190 ms / 10.25 s | 19/20 (95%) | 6.33 s / 11.40 s | 4/20 (20%) | 3.35 s / 6.30 s |
| 40% loss | cgnat-block/random | 31/40 (78%) | 40/40 (100%) | 150 ms / 11.06 s | 20/20 (100%) | 7.07 s / 25.22 s | 1/20 (5%) | 5.38 s / 5.38 s |

**Connection establishment**

| Condition | NAT (provider/caller) | Connected, first dial | Connect p50 / p95 | Direct / relayed | Connected within the redial window | Time with redials p50 / p95 | Dials (median / max) | First dial failed at |
|---|---|---|---|---|---|---|---|---|
| 0% loss | cone/cone | 20/20 (100%) | 525 ms / 594 ms | 20 / 0 | 20/20 (100%) | 525 ms / 594 ms | 1 / 1 | – |
| 0% loss | cgnat-block/random | 20/20 (100%) | 685 ms / 775 ms | 0 / 20 | 20/20 (100%) | 685 ms / 775 ms | 1 / 1 | – |
| 5% loss | cone/cone | 20/20 (100%) | 1.39 s / 2.47 s | 20 / 0 | 20/20 (100%) | 1.39 s / 2.47 s | 1 / 1 | – |
| 5% loss | cgnat-block/random | 20/20 (100%) | 1.60 s / 2.14 s | 0 / 20 | 20/20 (100%) | 1.60 s / 2.14 s | 1 / 1 | – |
| 20% loss | cone/cone | 12/20 (60%) | 2.37 s / 10.41 s | 10 / 2 | 20/20 (100%) | 5.55 s / 13.23 s | 1 / 3 | signal: dht: no holder delivered an answer ×8 |
| 20% loss | cgnat-block/random | 16/20 (80%) | 2.91 s / 8.55 s | 0 / 16 | 20/20 (100%) | 4.18 s / 14.40 s | 1 / 4 | signal: dht: no holder delivered an answer ×4 |
| 40% loss | cone/cone | 4/20 (20%) | 4.25 s / 10.15 s | 2 / 2 | 6/20 (30%) | 8.44 s / 51.88 s | 6 / 60 | signal: dht: no holder delivered an answer ×14; signal: dht: provider record not found ×2 |
| 40% loss | cgnat-block/random | 1/20 (5%) | 6.68 s / 6.68 s | 0 / 1 | 7/20 (35%) | 25.40 s / 46.00 s | 6 / 8 | signal: dht: no holder delivered an answer ×14; signal: dht: provider record not found ×5 |
<!-- end generated: loss -->

Reading:

- At 5% loss nothing failed. Announcing took a median of about 3 seconds
  instead of a quarter of a second.
- At 20% loss a first dial failed in 12 of 40 trials, each time with
  `no holder delivered an answer`: the offer or its answer was lost on the
  way through a record holder. Redialing connected all 40.
- At 40% loss the phones still joined (every phone within 60 seconds, 63 of
  80 on the first call) and the provider's record was announced in 39 of 40
  trials, but only 5 of 40 first dials and 13 of 40 trials with redials
  connected. A round trip succeeds 36% of the time at this loss rate, and a
  dial needs several in a row.
- No first dial failed at the punching stage in this sweep: loss stopped
  first dials in signaling. Later dials record only whether they connected,
  so the data does not show where a failed redial stopped.

### 2. Added latency and jitter

As for loss, but the impairment is delay: every datagram takes the given
one-way time, plus or minus 20% drawn uniformly per packet, so packets also
arrive out of order. The round trip is twice the one-way time. The last
condition combines 300 ms with 20% loss.

```
WARREN_VALIDATION_SEEDS=20 WARREN_VALIDATION_OUT=$PWD/docs/validation \
  go test ./sim -run 'TestDegradedConnectivity/latency' -count=1 -timeout 60m -v
```

<!-- generated: latency -->
**Peer discovery**

| Condition | NAT (provider/caller) | Joined on first call | Joined within 60 s | Join p50 / p95 | Announced within 120 s | Announce p50 / p95 | Discovered, first dial | Discover p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| 40 ms RTT (20 ± 4 ms one way) | cone/cone | 40/40 (100%) | 40/40 (100%) | 50 ms / 50 ms | 20/20 (100%) | 130 ms / 140 ms | 20/20 (100%) | 195 ms / 205 ms |
| 40 ms RTT (20 ± 4 ms one way) | cgnat-block/random | 40/40 (100%) | 40/40 (100%) | 50 ms / 50 ms | 20/20 (100%) | 130 ms / 140 ms | 20/20 (100%) | 194 ms / 204 ms |
| 300 ms RTT (150 ± 30 ms one way) | cone/cone | 40/40 (100%) | 40/40 (100%) | 300 ms / 330 ms | 20/20 (100%) | 930 ms / 990 ms | 20/20 (100%) | 1.46 s / 1.54 s |
| 300 ms RTT (150 ± 30 ms one way) | cgnat-block/random | 40/40 (100%) | 40/40 (100%) | 310 ms / 330 ms | 20/20 (100%) | 960 ms / 1.13 s | 20/20 (100%) | 1.45 s / 1.54 s |
| 1 s RTT (500 ± 100 ms one way) | cone/cone | 40/40 (100%) | 40/40 (100%) | 1.04 s / 1.12 s | 20/20 (100%) | 3.11 s / 4.16 s | 20/20 (100%) | 4.88 s / 5.80 s |
| 1 s RTT (500 ± 100 ms one way) | cgnat-block/random | 40/40 (100%) | 40/40 (100%) | 1.02 s / 1.13 s | 20/20 (100%) | 3.14 s / 4.10 s | 20/20 (100%) | 4.87 s / 5.91 s |
| 300 ms RTT and 20% loss | cone/cone | 38/40 (95%) | 40/40 (100%) | 350 ms / 640 ms | 20/20 (100%) | 4.55 s / 6.33 s | 16/20 (80%) | 3.13 s / 9.34 s |
| 300 ms RTT and 20% loss | cgnat-block/random | 40/40 (100%) | 40/40 (100%) | 340 ms / 640 ms | 20/20 (100%) | 4.74 s / 6.70 s | 15/20 (75%) | 3.19 s / 7.87 s |

**Connection establishment**

| Condition | NAT (provider/caller) | Connected, first dial | Connect p50 / p95 | Direct / relayed | Connected within the redial window | Time with redials p50 / p95 | Dials (median / max) | First dial failed at |
|---|---|---|---|---|---|---|---|---|
| 40 ms RTT (20 ± 4 ms one way) | cone/cone | 20/20 (100%) | 317 ms / 320 ms | 20 / 0 | 20/20 (100%) | 317 ms / 320 ms | 1 / 1 | – |
| 40 ms RTT (20 ± 4 ms one way) | cgnat-block/random | 20/20 (100%) | 393 ms / 411 ms | 0 / 20 | 20/20 (100%) | 393 ms / 411 ms | 1 / 1 | – |
| 300 ms RTT (150 ± 30 ms one way) | cone/cone | 20/20 (100%) | 2.06 s / 2.18 s | 20 / 0 | 20/20 (100%) | 2.06 s / 2.18 s | 1 / 1 | – |
| 300 ms RTT (150 ± 30 ms one way) | cgnat-block/random | 20/20 (100%) | 2.91 s / 3.00 s | 0 / 20 | 20/20 (100%) | 2.91 s / 3.00 s | 1 / 1 | – |
| 1 s RTT (500 ± 100 ms one way) | cone/cone | 20/20 (100%) | 7.52 s / 9.89 s | 15 / 5 | 20/20 (100%) | 7.52 s / 9.89 s | 1 / 1 | – |
| 1 s RTT (500 ± 100 ms one way) | cgnat-block/random | 20/20 (100%) | 8.82 s / 9.72 s | 0 / 20 | 20/20 (100%) | 8.82 s / 9.72 s | 1 / 1 | – |
| 300 ms RTT and 20% loss | cone/cone | 15/20 (75%) | 3.72 s / 10.05 s | 15 / 0 | 20/20 (100%) | 4.33 s / 21.38 s | 1 / 3 | punch: provider side failed ×1; signal: dht: no holder delivered an answer ×3; signal: dht: provider record not found ×1 |
| 300 ms RTT and 20% loss | cgnat-block/random | 15/20 (75%) | 5.70 s / 9.32 s | 0 / 15 | 20/20 (100%) | 6.10 s / 21.91 s | 1 / 3 | signal: dht: no holder delivered an answer ×5 |
<!-- end generated: latency -->

Reading:

- No trial failed at 40 ms, 300 ms or 1 second.
- Discovery took about five round trips: a median of 1.46 seconds at 300 ms
  and 4.9 seconds at 1 second.
- At a 1-second round trip, 5 of 20 `cone/cone` trials connected through a
  relay, although the same pair connected directly in every trial at lower
  latency.
- With 300 ms and 20% loss together, 30 of 40 first dials connected and all
  40 connected with redials. One first dial failed at the punching stage:
  the caller reported a relayed path, but the provider had timed out
  without one. The harness counts that as a failed dial and redials one
  second later. An application would learn of it only when the handshake
  on top of the path fails, which the simulator does not model.

### 3. International blackhole

The community has 60 routers at home and 120 abroad. All nodes bootstrap
from three seeds abroad and run with domestic copies, partition detection
and isolation mode switched on (`dht.Config`), as an application for a
censored country would configure them. Two phones at home and one provider
phone abroad join and announce. Then the border closes: every datagram
between home and abroad is dropped. The caller dials at fixed times after
the cut. Three hours after the cut the border reopens.

Rows run in the order shown, in one simulation per seed, with the same
caller phone except where a row says otherwise.

```
WARREN_VALIDATION_SEEDS=20 WARREN_VALIDATION_OUT=$PWD/docs/validation \
  go test ./sim -run 'TestDegradedConnectivity/partition' -count=1 -timeout 60m -v
```

<!-- generated: partition -->
**Peer discovery**

| Condition | NAT (provider/caller) | Joined on first call | Joined within 60 s | Join p50 / p95 | Announced within 120 s | Announce p50 / p95 | Discovered, first dial | Discover p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| before the cut, domestic provider | cone/cone | – | – | – | – | – | 20/20 (100%) | 945 ms / 1.66 s |
| before the cut, domestic provider | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 982 ms / 1.50 s |
| before the cut, provider abroad | cone/cone | – | – | – | – | – | 20/20 (100%) | 1.14 s / 1.25 s |
| before the cut, provider abroad | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 1.09 s / 1.22 s |
| cut +1m, domestic provider | cone/cone | – | – | – | – | – | 20/20 (100%) | 1.33 s / 4.26 s |
| cut +1m, domestic provider | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 1.27 s / 3.40 s |
| cut +10m, domestic provider | cone/cone | – | – | – | – | – | 20/20 (100%) | 330 ms / 372 ms |
| cut +10m, domestic provider | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 342 ms / 397 ms |
| cut +1h, domestic provider | cone/cone | – | – | – | – | – | 20/20 (100%) | 318 ms / 397 ms |
| cut +1h, domestic provider | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 338 ms / 395 ms |
| cut +1h, provider abroad (unreachable by construction) | cone/cone | – | – | – | – | – | 0/20 (0%) | – |
| cut +1h, provider abroad (unreachable by construction) | cgnat-block/random | – | – | – | – | – | 0/20 (0%) | – |
| cut +1h, new caller cold-starts from the seeds abroad | cone/cone | 0/20 (0%) | 0/20 (0%) | – | – | – | 0/20 (0%) | – |
| cut +1h, new caller cold-starts from the seeds abroad | cgnat-block/random | 0/20 (0%) | 0/20 (0%) | – | – | – | 0/20 (0%) | – |
| cut +1h, caller restarts from a pre-cut snapshot | cone/cone | 20/20 (100%) | 20/20 (100%) | 90 ms / 1.05 s | – | – | 20/20 (100%) | 332 ms / 409 ms |
| cut +1h, caller restarts from a pre-cut snapshot | cgnat-block/random | 20/20 (100%) | 20/20 (100%) | 120 ms / 1.06 s | – | – | 20/20 (100%) | 343 ms / 416 ms |
| cut +3h, domestic provider | cone/cone | – | – | – | – | – | 20/20 (100%) | 344 ms / 393 ms |
| cut +3h, domestic provider | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 335 ms / 391 ms |
| reopened +1m, provider abroad | cone/cone | – | – | – | – | – | 0/20 (0%) | – |
| reopened +1m, provider abroad | cgnat-block/random | – | – | – | – | – | 0/20 (0%) | – |
| reopened +5m, provider abroad | cone/cone | – | – | – | – | – | 20/20 (100%) | 880 ms / 989 ms |
| reopened +5m, provider abroad | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 912 ms / 1.13 s |
| reopened +30m, provider abroad | cone/cone | – | – | – | – | – | 20/20 (100%) | 879 ms / 966 ms |
| reopened +30m, provider abroad | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 929 ms / 1.11 s |
| reopened +30m, domestic provider (after the dial above) | cone/cone | – | – | – | – | – | 20/20 (100%) | 775 ms / 1.25 s |
| reopened +30m, domestic provider (after the dial above) | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 750 ms / 1.36 s |

**Connection establishment**

| Condition | NAT (provider/caller) | Connected, first dial | Connect p50 / p95 | Direct / relayed | Connected within the redial window | Time with redials p50 / p95 | Dials (median / max) | First dial failed at |
|---|---|---|---|---|---|---|---|---|
| before the cut, domestic provider | cone/cone | 20/20 (100%) | 1.32 s / 2.06 s | 20 / 0 | 20/20 (100%) | 1.32 s / 2.06 s | 1 / 1 | – |
| before the cut, domestic provider | cgnat-block/random | 20/20 (100%) | 2.41 s / 2.96 s | 0 / 20 | 20/20 (100%) | 2.41 s / 2.96 s | 1 / 1 | – |
| before the cut, provider abroad | cone/cone | 20/20 (100%) | 1.65 s / 1.93 s | 20 / 0 | 20/20 (100%) | 1.65 s / 1.93 s | 1 / 1 | – |
| before the cut, provider abroad | cgnat-block/random | 20/20 (100%) | 2.19 s / 2.63 s | 0 / 20 | 20/20 (100%) | 2.19 s / 2.63 s | 1 / 1 | – |
| cut +1m, domestic provider | cone/cone | 20/20 (100%) | 1.52 s / 4.42 s | 20 / 0 | 20/20 (100%) | 1.52 s / 4.42 s | 1 / 1 | – |
| cut +1m, domestic provider | cgnat-block/random | 20/20 (100%) | 1.59 s / 3.69 s | 0 / 20 | 20/20 (100%) | 1.59 s / 3.69 s | 1 / 1 | – |
| cut +10m, domestic provider | cone/cone | 20/20 (100%) | 528 ms / 583 ms | 20 / 0 | 20/20 (100%) | 528 ms / 583 ms | 1 / 1 | – |
| cut +10m, domestic provider | cgnat-block/random | 20/20 (100%) | 680 ms / 748 ms | 0 / 20 | 20/20 (100%) | 680 ms / 748 ms | 1 / 1 | – |
| cut +1h, domestic provider | cone/cone | 20/20 (100%) | 508 ms / 576 ms | 20 / 0 | 20/20 (100%) | 508 ms / 576 ms | 1 / 1 | – |
| cut +1h, domestic provider | cgnat-block/random | 20/20 (100%) | 689 ms / 756 ms | 0 / 20 | 20/20 (100%) | 689 ms / 756 ms | 1 / 1 | – |
| cut +1h, provider abroad (unreachable by construction) | cone/cone | 0/20 (0%) | – | 0 / 0 | 0/20 (0%) | – | 4 / 42 | signal: dht: no holder delivered an answer ×19; signal: dht: provider record not found ×1 |
| cut +1h, provider abroad (unreachable by construction) | cgnat-block/random | 0/20 (0%) | – | 0 / 0 | 0/20 (0%) | – | 4 / 4 | signal: dht: no holder delivered an answer ×20 |
| cut +1h, new caller cold-starts from the seeds abroad | cone/cone | 0/20 (0%) | – | 0 / 0 | 0/20 (0%) | – | 60 / 60 | signal: dht: provider record not found ×20 |
| cut +1h, new caller cold-starts from the seeds abroad | cgnat-block/random | 0/20 (0%) | – | 0 / 0 | 0/20 (0%) | – | 60 / 60 | signal: dht: provider record not found ×20 |
| cut +1h, caller restarts from a pre-cut snapshot | cone/cone | 20/20 (100%) | 515 ms / 590 ms | 20 / 0 | 20/20 (100%) | 515 ms / 590 ms | 1 / 1 | – |
| cut +1h, caller restarts from a pre-cut snapshot | cgnat-block/random | 20/20 (100%) | 702 ms / 791 ms | 0 / 20 | 20/20 (100%) | 702 ms / 791 ms | 1 / 1 | – |
| cut +3h, domestic provider | cone/cone | 20/20 (100%) | 539 ms / 584 ms | 20 / 0 | 20/20 (100%) | 539 ms / 584 ms | 1 / 1 | – |
| cut +3h, domestic provider | cgnat-block/random | 20/20 (100%) | 658 ms / 762 ms | 0 / 20 | 20/20 (100%) | 658 ms / 762 ms | 1 / 1 | – |
| reopened +1m, provider abroad | cone/cone | 0/20 (0%) | – | 0 / 0 | 20/20 (100%) | 7.01 s / 10.86 s | 5 / 8 | signal: dht: provider record not found ×20 |
| reopened +1m, provider abroad | cgnat-block/random | 0/20 (0%) | – | 0 / 0 | 20/20 (100%) | 9.99 s / 10.62 s | 7 / 7 | signal: dht: provider record not found ×20 |
| reopened +5m, provider abroad | cone/cone | 20/20 (100%) | 1.42 s / 1.67 s | 20 / 0 | 20/20 (100%) | 1.42 s / 1.67 s | 1 / 1 | – |
| reopened +5m, provider abroad | cgnat-block/random | 20/20 (100%) | 2.16 s / 2.36 s | 0 / 20 | 20/20 (100%) | 2.16 s / 2.36 s | 1 / 1 | – |
| reopened +30m, provider abroad | cone/cone | 20/20 (100%) | 1.42 s / 1.63 s | 20 / 0 | 20/20 (100%) | 1.42 s / 1.63 s | 1 / 1 | – |
| reopened +30m, provider abroad | cgnat-block/random | 20/20 (100%) | 2.19 s / 2.38 s | 0 / 20 | 20/20 (100%) | 2.19 s / 2.38 s | 1 / 1 | – |
| reopened +30m, domestic provider (after the dial above) | cone/cone | 20/20 (100%) | 1.16 s / 1.48 s | 20 / 0 | 20/20 (100%) | 1.16 s / 1.48 s | 1 / 1 | – |
| reopened +30m, domestic provider (after the dial above) | cgnat-block/random | 20/20 (100%) | 2.19 s / 2.83 s | 0 / 20 | 20/20 (100%) | 2.19 s / 2.83 s | 1 / 1 | – |

**Recovery**

| Condition | NAT (provider/caller) | Recovered | Time to recover p50 / p95 |
|---|---|---|---|
| cut: caller phone enters isolation mode | cone/cone | 20/20 (100%) | 180.59 s / 184.64 s |
| cut: caller phone enters isolation mode | cgnat-block/random | 20/20 (100%) | 183.24 s / 184.09 s |
| reopened: caller phone leaves isolation mode | cone/cone | 20/20 (100%) | 65.03 s / 69.02 s |
| reopened: caller phone leaves isolation mode | cgnat-block/random | 20/20 (100%) | 67.55 s / 68.43 s |
<!-- end generated: partition -->

Reading:

- **Domestic peers keep working.** Every dial between the two phones at
  home connected on the first attempt at 1 minute, 10 minutes, 1 hour and 3
  hours after the cut. One minute after the cut, discovery was slower
  (median about 1.3 seconds, p95 up to 4.3 seconds), which is consistent
  with lookups still trying contacts abroad. From 10 minutes on it was
  faster than before the cut, when some hops crossed the slower border
  links.
- **Isolation mode** began a median of 181 to 183 seconds after the cut on
  the caller phone, and ended a median of 65 to 68 seconds after the border
  reopened.
- **A snapshot is what lets a phone rejoin.** A phone that restarted an hour
  into the cut, on a new address, rejoined from the contacts it had saved
  before the cut and connected in every trial. A new phone that knew only
  the seeds abroad never joined. An application has to ship or save domestic
  contacts for this case; the seeds cannot help.
- **A provider abroad** is unreachable during the cut, as it must be. One
  minute after reopening, the first dial failed in every trial (`provider
  record not found`), and redialing reached the provider within a median of
  7.0 to 10.0 seconds. At 5 and 30 minutes the first dial connected in every
  trial.

### 4. Seed loss

Routers settle for 10 minutes on a healthy network, then seed routers go
offline. The seeds are also ordinary routers, so losing them removes 2 or 4
of the 60 routers as well.

- *2 of 4 seeds offline, cold start*: phones bootstrap with all four seed
  addresses, five minutes after two of them died.
- *All 4 seeds offline, phones already joined*: the phones joined and the
  provider announced while the seeds were up. The caller dials five minutes
  after they all died.
- *All 4 seeds offline, cold start from the seed list*: phones that know
  only the four dead seeds.
- *All 4 seeds offline, restart from a saved snapshot*: each phone ran
  once while the seeds were up and saved `dht.Node.Snapshot`. It restarts on
  a new address after the seeds died and calls `Rejoin` with the saved
  contacts.

```
WARREN_VALIDATION_SEEDS=20 WARREN_VALIDATION_OUT=$PWD/docs/validation \
  go test ./sim -run 'TestDegradedConnectivity/seedloss' -count=1 -timeout 60m -v
```

<!-- generated: seedloss -->
**Peer discovery**

| Condition | NAT (provider/caller) | Joined on first call | Joined within 60 s | Join p50 / p95 | Announced within 120 s | Announce p50 / p95 | Discovered, first dial | Discover p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| 2 of 4 seeds offline, cold start | cone/cone | 40/40 (100%) | 40/40 (100%) | 120 ms / 140 ms | 20/20 (100%) | 240 ms / 310 ms | 20/20 (100%) | 322 ms / 381 ms |
| 2 of 4 seeds offline, cold start | cgnat-block/random | 40/40 (100%) | 40/40 (100%) | 120 ms / 150 ms | 20/20 (100%) | 270 ms / 300 ms | 20/20 (100%) | 352 ms / 398 ms |
| all 4 seeds offline, phones already joined | cone/cone | – | – | – | – | – | 20/20 (100%) | 336 ms / 1.28 s |
| all 4 seeds offline, phones already joined | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 352 ms / 1.25 s |
| all 4 seeds offline, cold start from the seed list | cone/cone | 0/40 (0%) | 0/40 (0%) | – | 0/20 (0%) | – | 0/20 (0%) | – |
| all 4 seeds offline, cold start from the seed list | cgnat-block/random | 0/40 (0%) | 0/40 (0%) | – | 0/20 (0%) | – | 0/20 (0%) | – |
| all 4 seeds offline, restart from a saved snapshot | cone/cone | 40/40 (100%) | 40/40 (100%) | 70 ms / 90 ms | 20/20 (100%) | 260 ms / 320 ms | 20/20 (100%) | 337 ms / 405 ms |
| all 4 seeds offline, restart from a saved snapshot | cgnat-block/random | 40/40 (100%) | 40/40 (100%) | 70 ms / 90 ms | 20/20 (100%) | 250 ms / 310 ms | 20/20 (100%) | 346 ms / 397 ms |

**Connection establishment**

| Condition | NAT (provider/caller) | Connected, first dial | Connect p50 / p95 | Direct / relayed | Connected within the redial window | Time with redials p50 / p95 | Dials (median / max) | First dial failed at |
|---|---|---|---|---|---|---|---|---|
| 2 of 4 seeds offline, cold start | cone/cone | 20/20 (100%) | 505 ms / 566 ms | 20 / 0 | 20/20 (100%) | 505 ms / 566 ms | 1 / 1 | – |
| 2 of 4 seeds offline, cold start | cgnat-block/random | 20/20 (100%) | 688 ms / 742 ms | 0 / 20 | 20/20 (100%) | 688 ms / 742 ms | 1 / 1 | – |
| all 4 seeds offline, phones already joined | cone/cone | 20/20 (100%) | 510 ms / 1.46 s | 20 / 0 | 20/20 (100%) | 510 ms / 1.46 s | 1 / 1 | – |
| all 4 seeds offline, phones already joined | cgnat-block/random | 20/20 (100%) | 707 ms / 1.56 s | 0 / 20 | 20/20 (100%) | 707 ms / 1.56 s | 1 / 1 | – |
| all 4 seeds offline, cold start from the seed list | cone/cone | 0/20 (0%) | – | 0 / 0 | 0/20 (0%) | – | 60 / 60 | signal: dht: provider record not found ×20 |
| all 4 seeds offline, cold start from the seed list | cgnat-block/random | 0/20 (0%) | – | 0 / 0 | 0/20 (0%) | – | 60 / 60 | signal: dht: provider record not found ×20 |
| all 4 seeds offline, restart from a saved snapshot | cone/cone | 20/20 (100%) | 520 ms / 598 ms | 20 / 0 | 20/20 (100%) | 520 ms / 598 ms | 1 / 1 | – |
| all 4 seeds offline, restart from a saved snapshot | cgnat-block/random | 20/20 (100%) | 696 ms / 814 ms | 0 / 20 | 20/20 (100%) | 696 ms / 814 ms | 1 / 1 | – |
<!-- end generated: seedloss -->

Reading:

- Seeds matter only to a node that knows nothing else. Phones already in
  the network, and phones with a saved snapshot, were unaffected by the loss
  of every seed.
- With all seeds dead, a cold start from the seed list fails in every
  trial. This is expected, and it is the case an application must cover with
  snapshots or invitations that carry contacts.

### 5. Network change and recovery

On a healthy network, the phones join, the provider announces, and 120 to
145 seconds pass. The wait is drawn per seed, so that the move falls at
different points of the provider's 25-second keepalive cycle. Then a phone
moves: a new public address, a new local address, and a new NAT of the same
type with no mappings. The library is told with
`dht.Node.Rebound`, as `driver.Node.Rebind` does after replacing its
sockets. The caller starts a fresh dial one second after the move.

The last condition moves the provider without calling `Rebound`, to show
what the call is worth.

```
WARREN_VALIDATION_SEEDS=20 WARREN_VALIDATION_OUT=$PWD/docs/validation \
  go test ./sim -run 'TestDegradedConnectivity/rebind' -count=1 -timeout 60m -v
```

<!-- generated: rebind -->
**Peer discovery**

| Condition | NAT (provider/caller) | Joined on first call | Joined within 60 s | Join p50 / p95 | Announced within 120 s | Announce p50 / p95 | Discovered, first dial | Discover p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| provider changes address | cone/cone | – | – | – | – | – | 20/20 (100%) | 344 ms / 420 ms |
| provider changes address | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 338 ms / 414 ms |
| caller changes address | cone/cone | – | – | – | – | – | 20/20 (100%) | 328 ms / 405 ms |
| caller changes address | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 339 ms / 383 ms |
| both change address | cone/cone | – | – | – | – | – | 20/20 (100%) | 335 ms / 417 ms |
| both change address | cgnat-block/random | – | – | – | – | – | 20/20 (100%) | 339 ms / 425 ms |
| provider changes address, Rebound not called | cone/cone | – | – | – | – | – | 6/20 (30%) | 8.42 s / 12.46 s |
| provider changes address, Rebound not called | cgnat-block/random | – | – | – | – | – | 8/20 (40%) | 12.38 s / 12.45 s |

**Connection establishment**

| Condition | NAT (provider/caller) | Connected, first dial | Connect p50 / p95 | Direct / relayed | Connected within the redial window | Time with redials p50 / p95 | Dials (median / max) | First dial failed at |
|---|---|---|---|---|---|---|---|---|
| provider changes address | cone/cone | 20/20 (100%) | 529 ms / 620 ms | 20 / 0 | 20/20 (100%) | 529 ms / 620 ms | 1 / 1 | – |
| provider changes address | cgnat-block/random | 20/20 (100%) | 677 ms / 744 ms | 0 / 20 | 20/20 (100%) | 677 ms / 744 ms | 1 / 1 | – |
| caller changes address | cone/cone | 20/20 (100%) | 507 ms / 627 ms | 20 / 0 | 20/20 (100%) | 507 ms / 627 ms | 1 / 1 | – |
| caller changes address | cgnat-block/random | 20/20 (100%) | 3.54 s / 3.60 s | 0 / 20 | 20/20 (100%) | 3.54 s / 3.60 s | 1 / 1 | – |
| both change address | cone/cone | 20/20 (100%) | 529 ms / 587 ms | 20 / 0 | 20/20 (100%) | 529 ms / 587 ms | 1 / 1 | – |
| both change address | cgnat-block/random | 20/20 (100%) | 3.53 s / 3.61 s | 0 / 20 | 20/20 (100%) | 3.53 s / 3.61 s | 1 / 1 | – |
| provider changes address, Rebound not called | cone/cone | 6/20 (30%) | 8.59 s / 12.66 s | 6 / 0 | 20/20 (100%) | 17.81 s / 29.75 s | 2 / 2 | signal: dht: no holder delivered an answer ×14 |
| provider changes address, Rebound not called | cgnat-block/random | 8/20 (40%) | 12.70 s / 12.77 s | 0 / 8 | 20/20 (100%) | 17.93 s / 26.11 s | 2 / 2 | signal: dht: no holder delivered an answer ×12 |

**Recovery**

| Condition | NAT (provider/caller) | Recovered | Time to recover p50 / p95 |
|---|---|---|---|
| provider changes address | cone/cone | 20/20 (100%) | 1.53 s / 1.62 s |
| provider changes address | cgnat-block/random | 20/20 (100%) | 1.68 s / 1.74 s |
| caller changes address | cone/cone | 20/20 (100%) | 1.51 s / 1.63 s |
| caller changes address | cgnat-block/random | 20/20 (100%) | 4.54 s / 4.60 s |
| both change address | cone/cone | 20/20 (100%) | 1.53 s / 1.59 s |
| both change address | cgnat-block/random | 20/20 (100%) | 4.53 s / 4.61 s |
| provider changes address, Rebound not called | cone/cone | 20/20 (100%) | 18.81 s / 30.75 s |
| provider changes address, Rebound not called | cgnat-block/random | 20/20 (100%) | 18.93 s / 27.11 s |
<!-- end generated: rebind -->

Reading:

- With `Rebound`, the first dial after the move connected in all 120
  trials, so the provider's re-signed record had reached its holders within
  the one-second wait.
- When the caller moves behind a NAT that maps per destination
  (`cgnat-block/random`), connecting took a median of 3.5 seconds instead of
  0.7, still through a relay. `Rebound` discards what the node had learned
  about the old NAT, so the first dial after a move plans with less
  information; the extra 3 seconds is consistent with trying a direct path
  first and falling back to the relay halfway to the punch deadline.
- Without `Rebound`, the first dial connected in 14 of 40 trials and
  failed in 26 (`no holder delivered an answer`). Every trial connected on
  the second dial at the latest, and the connection was up a median of 18.8
  to 18.9 seconds after the move (p95 27.1 to 30.8 seconds). That is
  consistent with the provider learning its new address only from its
  holders' replies to its keepalives, which it sends every 25 seconds by
  default. Applications should call `Rebind` from the platform's
  network-change notification rather than rely on this.

This scenario measures a **new** connection after a move. Moving a **live**
session to the new path (`endpoint.Conn.Migrate`) is not in the simulator;
see Limitations.

## Reproducing

Everything, in about a minute and a half on a 14-core Apple M4 Pro
(go1.26.1):

```
WARREN_VALIDATION_SEEDS=20 WARREN_VALIDATION_OUT=$PWD/docs/validation \
  go test ./sim -run TestDegradedConnectivity -count=1 -timeout 120m -v
WARREN_VALIDATION_UPDATE_DOC=1 go test ./sim -run TestValidationDocMatchesData -count=1
```

The first command rewrites the CSV files; the second rewrites the tables in
this document from them. `git diff` should then show nothing, unless the
library's behavior has changed since these results were recorded.

A plain `go test ./...` runs the same scenarios with two seeds per NAT pair
and a smaller border world, and checks only that a healthy network
connects. It writes no files.

### CSV columns

One row per trial. `_ok` is `1` or `0`; a blank means the trial did not take
that measurement. Times are virtual milliseconds and are blank on failure.

| Column | Meaning |
|---|---|
| `scenario`, `condition`, `nat`, `seed` | What ran. `nat` is provider/caller. |
| `provider_join_*`, `caller_join_*` | Join: `_ok`, `_ms`, and `_calls`, the number of `Bootstrap` or `Rejoin` calls made. |
| `announce_ok`, `announce_ms` | Announce. |
| `discover_ok`, `discover_ms` | Discovery on the first dial. |
| `connect_ok`, `connect_ms` | Connection on the first dial. |
| `relayed`, `strategy` | The first dial's path: `relayed` is `1` through a relay, and `strategy` is the punch strategy that produced it. |
| `failure_stage` | Where the first dial stopped, if it failed, with the library's error. |
| `redial_ok`, `redial_ms`, `dials` | Whether a dial connected within the redial window, the time from the start of the first dial, and the number of dials made. |
| `recovery_ok`, `recovery_ms` | Recovery, where the scenario measures it. |

## Limitations

**No field measurement.** Nothing here ran on a real network, a real phone,
a real carrier or a real NAT. No run used real sockets under Linux
`tc netem`. `cmd/natprobe` and `cmd/dhtbench` measure real networks and the
live Mainline DHT, but their results depend on the network they run on and
are not seeded, so they are not part of these results.

**The network model is simple.**

- Loss is independent per datagram, uniform, and applies to every link in
  both directions, including between routers. Real loss comes in bursts and
  is often one-directional or aimed at particular flows.
- Throttling is not modeled: there are no bandwidth limits, queues, MTU
  limits, duplicated or corrupted packets. Packets reorder only as a side
  effect of jitter.
- Jitter is uniform and the same on every link.
- The border closes cleanly and all at once. Inside the country every node
  can still reach every other. Splits between domestic providers, partial
  blocking, and blocking by protocol or by deep packet inspection are not
  modeled.
- No node misbehaves. There is no adversary inserting nodes, answering
  falsely or probing.
- IPv4 only.

**NATs are models.** They implement RFC 4787 mapping, filtering and
port-allocation behaviors with a 2-minute mapping timeout. Hairpinning,
double NAT, UPnP and NAT-PMP, and firewalls that drop UDP are not modeled.
These sweeps use two NAT pairs. The wider matrix (seven pairs, in
`sim/fullstack_test.go`, and `punch/matrix_test.go`) runs only on a healthy
network.

**Router supply is assumed.** The border scenario gives the home region 60
publicly reachable routers. Whether a censored country has enough reachable
nodes during a shutdown is the main open risk named in `DESIGN.md`, and
this simulation does not test it.

**The worlds are small.** 60 to 180 routers and three phones. Lookup paths
in a larger network are longer.

**A connection here is a punched path, not a working session.** A trial
ends when both ends report a path. The data plane on top (hysteria2 over
QUIC with uTP shaping, in `transport/hy2` and `utpshape`) is not in the
simulator, so handshake time, throughput under loss, and relay rate limits
are not measured.

**The `endpoint` and `driver` packages are not exercised.** They own the
real sockets, goroutines, wall-clock timeouts and rate limits. The harness
repeats `endpoint`'s connection steps against the `dht` and `punch` state
machines. In particular:

- `endpoint` gives a provider about 9 seconds in all to handle an inbound
  offer. The harness has no such limit, so the slowest connections in the
  1-second-latency rows might not complete through `endpoint` as it is
  configured by default.
- Live-session migration (`Conn.Migrate`), stall detection and
  `WatchNetwork` are covered by `endpoint`'s own tests over loopback
  sockets, on a healthy network, without a seed sweep. They were not measured
  here.
- Socket replacement in `driver.Node.Rebind` is not simulated; only the
  DHT's reaction to it (`Rebound`) is.

**Not covered.**

- An address change on a network that is also lossy or slow.
- Snapshots older than a few minutes. A snapshot taken days earlier would
  hold contacts that have since left.
- Loss or latency during the border scenario.
- Seeds failing while a bootstrap is in flight. Seeds here are offline
  before the phones start.
- Private groups (`group/`) and the Mainline-facing personality.

**Timing is mostly fixed.** Apart from the address change, each step of a
trial happens at a fixed offset from the one before. Seeds vary node IDs,
addresses, latencies and losses, but they do not sample different phases of
the library's periodic timers (keepalives every 25 seconds, refresh every 10
minutes, republish every 30 minutes).

**The retry policy is the harness's.** The join and redial results depend
on calling `Bootstrap` again every 10 seconds and redialing 1 second after a
failure. The first-call and first-dial columns do not.

**Sample size.** 20 trials per NAT pair. A result of 20 out of 20 is
consistent, at 95% confidence, with a true failure rate of up to about 14%.
The seeds are fixed, so these are the same 20 worlds each time, not fresh
samples.
