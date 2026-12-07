package sim

// Degraded-connectivity validation: peer discovery and connection
// establishment between two phones behind modeled NATs, measured under packet
// loss, added latency and jitter, a closed border, lost seed nodes and
// address changes. docs/validation-degraded-connectivity.md reports the
// results; the raw trials are in docs/validation/*.csv.
//
// A normal `go test` runs a small seeded subset. The committed data comes from
//
//	WARREN_VALIDATION_SEEDS=20 WARREN_VALIDATION_OUT=$PWD/docs/validation \
//	    go test ./sim -run TestDegradedConnectivity -count=1 -timeout 120m

import (
	"encoding/csv"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/punch"
)

// The harness's own waits. gatherWait matches endpoint's default GatherWait;
// the caps only bound how long a trial waits for the library to report
// success or failure by itself.
const (
	gatherWait  = time.Second
	joinCap     = 60 * time.Second
	announceCap = 120 * time.Second
	signalCap   = 60 * time.Second
	punchCap    = 20 * time.Second
	recoverCap  = 120 * time.Second
	// The application policy the harness plays: Bootstrap again when a
	// phone has not joined after joinRetry, and redial redialPause after
	// a failed dial, for up to redialCap.
	joinRetry   = 10 * time.Second
	redialCap   = 60 * time.Second
	redialPause = time.Second
	// maxDialsPerPhone is how many dials a simulated phone has ports for.
	maxDialsPerPhone = 190
	// joinContacts is how many community contacts count as joined: a dial
	// reflects off three.
	joinContacts = 3
)

// natPairs are the provider and caller NATs each scenario runs with:
// indexes into phoneNATs.
var natPairs = [][2]int{{0, 0}, {1, 3}}

func pairName(p [2]int) string { return phoneNATs[p[0]].name + "/" + phoneNATs[p[1]].name }

// measure is one optional measurement: whether it was taken, whether it
// succeeded, and how long it took.
type measure struct {
	have, ok bool
	took     time.Duration
}

func took(ok bool, d time.Duration) measure { return measure{have: true, ok: ok, took: d} }

// trial is one row of raw data. discover, connect, relayed, strategy and
// stage describe the first dial; redial is the time from the start of the
// first dial until a dial connected, redialing after each failure.
type trial struct {
	scenario, condition, nat           string
	seed                               uint64
	providerJoin, callerJoin           measure
	providerJoinCalls, callerJoinCalls int // Bootstrap or Rejoin calls made
	announce                           measure
	discover, connect                  measure
	relayed                            bool
	strategy                           string
	stage                              string // where the first dial stopped, if it failed
	redial                             measure
	dials                              int
	recovery                           measure
	// abort is set when the harness, not the library, cut the trial short:
	// its numbers are not a measurement, and the sweep fails instead of
	// writing them.
	abort string
}

var trialHeader = []string{
	"scenario", "condition", "nat", "seed",
	"provider_join_ok", "provider_join_ms", "provider_join_calls",
	"caller_join_ok", "caller_join_ms", "caller_join_calls",
	"announce_ok", "announce_ms", "discover_ok", "discover_ms", "connect_ok", "connect_ms",
	"relayed", "strategy", "failure_stage", "redial_ok", "redial_ms", "dials", "recovery_ok", "recovery_ms",
}

func (t trial) record() []string {
	m := func(m measure) []string {
		switch {
		case !m.have:
			return []string{"", ""}
		case !m.ok:
			return []string{"0", ""}
		}
		return []string{"1", strconv.FormatInt(m.took.Milliseconds(), 10)}
	}
	count := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	r := []string{t.scenario, t.condition, t.nat, strconv.FormatUint(t.seed, 10)}
	r = append(append(r, m(t.providerJoin)...), count(t.providerJoinCalls))
	r = append(append(r, m(t.callerJoin)...), count(t.callerJoinCalls))
	r = append(append(append(r, m(t.announce)...), m(t.discover)...), m(t.connect)...)
	relayed := ""
	if t.connect.have && t.connect.ok {
		relayed = "0"
		if t.relayed {
			relayed = "1"
		}
	}
	r = append(r, relayed, t.strategy, t.stage)
	r = append(append(r, m(t.redial)...), count(t.dials))
	return append(r, m(t.recovery)...)
}

// condition is a network impairment applied to every packet.
type condition struct {
	name string
	loss float64
	// oneWay ± jitter (uniform) replaces the simulator's built-in latency
	// when oneWay is set.
	oneWay, jitter time.Duration
}

func (c condition) apply(s *Sim) {
	s.Loss = c.loss
	if c.oneWay > 0 {
		s.Delay = func(rng *rand.Rand, _, _ *Node) time.Duration {
			return c.oneWay - c.jitter + time.Duration(rng.Int64N(int64(2*c.jitter)+1))
		}
	}
}

// vworld is a community of routers, at home and optionally abroad, to which
// trials add phones behind NATs.
type vworld struct {
	s            *Sim
	home, abroad []*Node
	seeds        []netip.AddrPort
	shutdown     bool // nodes run with the shutdown features on
	phones       int
	onDHT        func(*Node, dht.Event)
	onPunch      func(*Session, punch.Event)
}

// newVWorld builds the routers, bootstraps them 50 ms apart from the seeds
// (the first nseeds routers abroad if there are any, else at home) and lets
// the network settle.
func newVWorld(seed uint64, home, abroad, nseeds int, shutdown bool, settle time.Duration) *vworld {
	w := &vworld{s: New(seed, start), shutdown: shutdown}
	w.s.OnEvent = func(n *Node, e dht.Event) {
		if w.onDHT != nil {
			w.onDHT(n, e)
		}
	}
	w.s.OnPunch = func(ss *Session, e punch.Event) {
		// punch.Runner stops reading once Punch returns, so a session that
		// has connected or failed answers nothing more: not a retried
		// nomination, not a relay probe. Its final sends are already out.
		switch e.(type) {
		case punch.Connected, punch.Failed:
			ss.Closed = true
		}
		if w.onPunch != nil {
			w.onPunch(ss, e)
		}
	}
	for i := range home {
		a := netip.AddrPortFrom(netip.AddrFrom4([4]byte{2, byte(176 + i/200), byte(i), 7}), 6881)
		w.home = append(w.home, w.s.Add(a, true, w.config(a.Addr(), false)))
	}
	for i := range abroad {
		a := netip.AddrPortFrom(netip.AddrFrom4([4]byte{45, byte(i >> 8), byte(i), 7}), 6881)
		w.abroad = append(w.abroad, w.s.Add(a, false, w.config(a.Addr(), false)))
	}
	from := w.home
	if abroad > 0 {
		from = w.abroad
	}
	for _, n := range from[:nseeds] {
		w.seeds = append(w.seeds, n.Addr)
	}
	for i, n := range slices.Concat(w.abroad, w.home) {
		w.s.RunUntil(start.Add(time.Duration(i) * 50 * time.Millisecond))
		w.s.Do(n, func(now time.Time) { n.DHT.Bootstrap(now, w.seeds) })
	}
	w.run(settle)
	return w
}

func (w *vworld) config(ip netip.Addr, readOnly bool) dht.Config {
	c := member(w.s, ip, readOnly)
	if w.shutdown {
		c.Domestic, c.DomesticCopies, c.PartitionDetection, c.IsolationMode = domestic, true, true, true
	}
	return c
}

func (w *vworld) run(d time.Duration) { w.s.RunUntil(w.s.Now.Add(d)) }

// until advances time in 10 ms steps until done reports true or limit
// passes, and reports whether done did.
func (w *vworld) until(limit time.Duration, done func() bool) bool {
	end := w.s.Now.Add(limit)
	for !done() {
		if !w.s.Now.Before(end) {
			return false
		}
		w.run(10 * time.Millisecond)
	}
	return true
}

// addPhone adds a read-only node behind a NAT, at home or abroad, without
// bootstrapping it.
func (w *vworld) addPhone(nt natType, home bool) *Node {
	w.phones++
	public := netip.AddrFrom4([4]byte{2, 190, byte(w.phones), 1})
	if !home {
		public = netip.AddrFrom4([4]byte{46, 10, byte(w.phones), 1})
	}
	local := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 168, byte(w.phones), 10}), 6881)
	return w.s.AddBehindNAT(public, local, nt.cfg, home, w.config(public, true))
}

// move gives a phone a new public address, local address and NAT state.
func (w *vworld) move(n *Node, nt natType) {
	w.phones++
	public := netip.AddrFrom4([4]byte{2, 191, byte(w.phones), 1})
	local := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(w.phones), 10}), 6881)
	w.s.Readdress(n, public, local, nt.cfg)
}

// join starts a bootstrap and measures the time until the phone has
// joinContacts community contacts that answered it, calling boot again
// every joinRetry until then. It also reports how many calls it made.
func (w *vworld) join(n *Node, boot func(now time.Time)) (measure, int) {
	t0 := w.s.Now
	for calls := 1; ; calls++ {
		w.s.Do(n, boot)
		left := joinCap - w.s.Now.Sub(t0)
		if w.until(min(joinRetry, left), func() bool { c, _ := n.DHT.RoutingSize(); return c >= joinContacts }) {
			return took(true, w.s.Now.Sub(t0)), calls
		}
		if left <= joinRetry {
			return took(false, 0), calls
		}
	}
}

func (w *vworld) bootstrap(n *Node) (measure, int) {
	return w.join(n, func(now time.Time) { n.DHT.Bootstrap(now, w.seeds) })
}

// announce starts listening under priv and measures the time until the
// provider has a holder for its record. The node adopts holders when a
// publication completes: every put of the record resolved (acknowledged,
// answered with an error, or timed out) and at least one acknowledged. So
// this is not the time of the first acknowledgment, and under loss it can
// include another put's timeout.
func (w *vworld) announce(n *Node, seed uint64) (measure, [32]byte) {
	priv := key(fmt.Sprint("provider ", seed, " ", n.Addr))
	t0 := w.s.Now
	w.s.Do(n, func(now time.Time) { n.DHT.Listen(now, priv) })
	ok := w.until(announceCap, func() bool { return len(n.DHT.Holders()) > 0 })
	return took(ok, w.s.Now.Sub(t0)), pub(priv)
}

type dial struct {
	discover, connect measure
	relayed           bool
	strategy, stage   string
}

// dial runs endpoint's connection flow in virtual time: the caller gathers a
// reflexive candidate on a fresh data socket, signals its offer to the
// provider's public key through the DHT, the provider gathers and answers,
// and both punch. Discovery is the time from Signal to the provider's answer;
// connection is the time from the start of the dial until both ends report a
// path.
func (w *vworld) dial(caller, provider *Node, providerKey [32]byte) dial {
	s := w.s
	res := dial{stage: "signal"}
	rng := rand.New(rand.NewPCG(s.Rand().Uint64(), 3))
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(rng.Uint32())
	}
	contacts := func(n *Node, k int) []netip.AddrPort {
		var out []netip.AddrPort
		for _, c := range n.DHT.Contacts(k) {
			out = append(out, c.Addr)
		}
		return out
	}
	// As endpoint does: reflect off three contacts, offer eight as relays.
	relays := contacts(caller, 8)
	reflectors := relays[:min(3, len(relays))]
	cs := s.Attach(caller, punch.New(punch.Config{Initiator: true, Secret: secret, Local: inferred(caller), Rand: rng, Relays: relays}))

	var (
		ps                           *Session
		sessions                     []dht.SessionID
		answer                       []byte
		callerOffer                  punch.Offer
		op                           dht.OpID
		reflected, signalFailed      bool
		badAnswer                    bool
		connectedC, connectedP       bool
		failedC, failedP             bool
		signaled, answered, complete time.Time
	)
	// The provider answers once its own socket has a reflexive candidate,
	// or after gatherWait with what it has.
	reply := func() {
		if answer != nil || ps == nil {
			return
		}
		ans := ps.Punch.Offer([]netip.AddrPort{ps.LocalAddr(0)})
		answer = ans.Marshal()
		for _, id := range sessions {
			s.Do(provider, func(now time.Time) { provider.DHT.Answer(now, id, answer) })
		}
		s.DoSession(ps, func(now time.Time) { ps.Punch.Start(now, callerOffer) })
	}
	w.onDHT = func(n *Node, e dht.Event) {
		switch e := e.(type) {
		case dht.Incoming:
			if n != provider {
				return
			}
			o, err := punch.UnmarshalOffer(e.Payload)
			if err != nil || string(o.Secret) != string(secret) {
				return // an earlier dial's offer arriving late
			}
			if ps != nil {
				// The same offer through another holder: same answer.
				if answer != nil {
					s.Do(provider, func(now time.Time) { provider.DHT.Answer(now, e.Session, answer) })
				} else {
					sessions = append(sessions, e.Session)
				}
				return
			}
			callerOffer, sessions = o, append(sessions, e.Session)
			ps = s.Attach(provider, punch.New(punch.Config{Local: inferred(provider), Rand: rand.New(rand.NewPCG(rng.Uint64(), 4))}))
			refl := contacts(provider, 3)
			if len(refl) == 0 {
				reply()
				return
			}
			s.DoSession(ps, func(time.Time) { ps.Punch.Reflect(refl) })
			s.At(s.Now.Add(gatherWait), reply)
		case dht.Answered:
			if n == caller && e.Op == op && answered.IsZero() && !badAnswer {
				o, err := punch.UnmarshalOffer(e.Payload)
				if err != nil {
					// An answer that doesn't decode located nobody.
					badAnswer = true
					res.stage = "signal: bad answer"
					return
				}
				answered = s.Now
				s.DoSession(cs, func(now time.Time) { cs.Punch.Start(now, o) })
			}
		case dht.SignalFailed:
			if n == caller && e.Op == op {
				signalFailed = true
				res.stage = "signal: " + e.Err.Error()
			}
		}
	}
	w.onPunch = func(ss *Session, e punch.Event) {
		switch e := e.(type) {
		case punch.Reflected:
			if ss == cs {
				reflected = true
			}
			if ss == ps {
				reply()
			}
		case punch.Connected:
			if ss == cs {
				connectedC, res.strategy, res.relayed = true, e.Strategy.String(), e.Relayed
			}
			if ss == ps {
				connectedP = true
			}
			if connectedC && connectedP && complete.IsZero() {
				complete = s.Now
			}
		case punch.Failed:
			if ss == cs {
				failedC, res.strategy = true, e.Strategy.String()
				res.stage = "punch: " + e.Err.Error()
			}
			if ss == ps {
				failedP = true
			}
		}
	}
	defer func() { w.onDHT, w.onPunch = nil, nil }()

	began := s.Now
	if len(reflectors) > 0 {
		s.DoSession(cs, func(time.Time) { cs.Punch.Reflect(reflectors) })
		w.until(gatherWait, func() bool { return reflected })
	}
	offer := cs.Punch.Offer([]netip.AddrPort{cs.LocalAddr(0)})
	signaled = s.Now
	var err error
	s.Do(caller, func(now time.Time) {
		op, err = caller.DHT.Signal(now, key("caller"), providerKey, offer.Marshal())
	})
	if err != nil {
		res.stage = "signal: " + err.Error()
		res.discover, res.connect = took(false, 0), took(false, 0)
		return res
	}
	w.until(signalCap, func() bool { return !answered.IsZero() || signalFailed || badAnswer })
	if answered.IsZero() {
		if !signalFailed && !badAnswer {
			res.stage = "signal: no result within the harness cap"
		}
		res.discover, res.connect = took(false, 0), took(false, 0)
		return res
	}
	res.discover = took(true, answered.Sub(signaled))
	res.stage = "punch"
	// A dial ends when the caller's session fails or when both sessions have
	// a result. A provider that failed first tells the caller nothing, so the
	// caller's session runs on. A caller that connected first has a path only
	// if the provider reports one too, so the dial waits for the provider:
	// a connection is timed to the later of the two, and a one-sided one is
	// a failed dial once the provider's session has failed.
	w.until(punchCap, func() bool { return !complete.IsZero() || failedC || (failedP && connectedC) })
	if complete.IsZero() {
		if failedP && connectedC {
			res.stage = "punch: provider side failed"
		} else if !failedC {
			res.stage = "punch: no result within the harness cap"
		}
		res.connect = took(false, 0)
		return res
	}
	res.connect, res.stage = took(true, complete.Sub(began)), ""
	return res
}

// redial dials until a dial connects within limit of the first one
// starting, redialing redialPause after each failure. The trial records the
// first dial and the overall outcome.
func (w *vworld) redial(t *trial, caller, provider *Node, providerKey [32]byte, limit time.Duration) {
	began := w.s.Now
	t.redial = took(false, 0)
	for w.s.Now.Sub(began) < limit {
		// Each dial takes 128 fresh ports on both phones, from 40000 up,
		// and the simulator never releases them.
		if len(caller.sessions) >= maxDialsPerPhone || len(provider.sessions) >= maxDialsPerPhone {
			t.abort = "a phone is out of data-socket ports for another dial"
			return
		}
		at := w.s.Now
		d := w.dial(caller, provider, providerKey)
		if t.dials++; t.dials == 1 {
			t.discover, t.connect, t.relayed, t.strategy, t.stage = d.discover, d.connect, d.relayed, d.strategy, d.stage
		}
		if d.connect.ok {
			if total := at.Add(d.connect.took).Sub(began); total <= limit {
				t.redial = took(true, total)
			}
			return
		}
		w.run(redialPause)
	}
}

// coldStart is the common sequence: a provider phone joins and announces, a
// caller phone joins and, 30 s after it began, dials. boot bootstraps a phone.
func (w *vworld) coldStart(t *trial, pair [2]int, boot func(*Node) (measure, int)) {
	provider := w.addPhone(phoneNATs[pair[0]], true)
	from := w.s.Now
	t.providerJoin, t.providerJoinCalls = boot(provider)
	w.s.RunUntil(maxTime(w.s.Now, from.Add(30*time.Second)))
	from = w.s.Now
	var pk [32]byte
	t.announce, pk = w.announce(provider, t.seed)
	w.s.RunUntil(maxTime(w.s.Now, from.Add(time.Minute)))
	caller := w.addPhone(phoneNATs[pair[1]], true)
	from = w.s.Now
	t.callerJoin, t.callerJoinCalls = boot(caller)
	w.s.RunUntil(maxTime(w.s.Now, from.Add(30*time.Second)))
	w.redial(t, caller, provider, pk, redialCap)
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

const (
	steadyRouters = 60
	steadySeeds   = 4
)

// runImpaired: routers settle on a healthy network, the impairment starts,
// and five minutes later two phones cold-start under it.
func runImpaired(scenario string, c condition, seed uint64, pair [2]int) []trial {
	t := trial{scenario: scenario, condition: c.name, nat: pairName(pair), seed: seed}
	w := newVWorld(seed, steadyRouters, 0, steadySeeds, false, 5*time.Minute)
	c.apply(w.s)
	w.run(5 * time.Minute)
	w.coldStart(&t, pair, w.bootstrap)
	return []trial{t}
}

var lossConditions = []condition{
	{name: "0% loss"}, {name: "5% loss", loss: 0.05}, {name: "20% loss", loss: 0.20}, {name: "40% loss", loss: 0.40},
}

// The round trip is twice the one-way delay; jitter is ±20% of it, drawn
// per packet, so packets also reorder.
var latencyConditions = []condition{
	{name: "40 ms RTT (20 ± 4 ms one way)", oneWay: 20 * time.Millisecond, jitter: 4 * time.Millisecond},
	{name: "300 ms RTT (150 ± 30 ms one way)", oneWay: 150 * time.Millisecond, jitter: 30 * time.Millisecond},
	{name: "1 s RTT (500 ± 100 ms one way)", oneWay: 500 * time.Millisecond, jitter: 100 * time.Millisecond},
	{name: "300 ms RTT and 20% loss", oneWay: 150 * time.Millisecond, jitter: 30 * time.Millisecond, loss: 0.20},
}

var seedLossVariants = []string{
	"2 of 4 seeds offline, cold start",
	"all 4 seeds offline, phones already joined",
	"all 4 seeds offline, cold start from the seed list",
	"all 4 seeds offline, restart from a saved snapshot",
}

// runSeedLoss takes seed routers offline after the network has settled.
func runSeedLoss(variant int, seed uint64, pair [2]int) []trial {
	t := trial{scenario: "seedloss", condition: seedLossVariants[variant], nat: pairName(pair), seed: seed}
	w := newVWorld(seed, steadyRouters, 0, steadySeeds, false, 10*time.Minute)
	kill := func(n int) {
		for _, r := range w.home[:n] {
			r.Offline = true
		}
		w.run(5 * time.Minute)
	}
	switch variant {
	case 0:
		kill(2)
		w.coldStart(&t, pair, w.bootstrap)
	case 1:
		provider, caller := w.addPhone(phoneNATs[pair[0]], true), w.addPhone(phoneNATs[pair[1]], true)
		w.bootstrap(provider)
		w.bootstrap(caller)
		w.run(30 * time.Second)
		_, pk := w.announce(provider, seed)
		w.run(time.Minute)
		kill(steadySeeds)
		w.redial(&t, caller, provider, pk, redialCap)
	case 2:
		kill(steadySeeds)
		w.coldStart(&t, pair, w.bootstrap)
	case 3:
		// An earlier run of the app saved a snapshot while the seeds were
		// up. The app then restarts, on a new address, after they are gone.
		var saved [2][]byte
		for i := range saved {
			old := w.addPhone(phoneNATs[pair[i]], true)
			w.bootstrap(old)
			w.run(time.Minute)
			saved[i] = old.DHT.Snapshot()
			old.Offline = true
		}
		kill(steadySeeds)
		i := 0
		w.coldStart(&t, pair, func(n *Node) (measure, int) {
			_, contacts, err := dht.ParseSnapshot(saved[i])
			i++
			if err != nil {
				panic(err)
			}
			return w.join(n, func(now time.Time) { n.DHT.Rejoin(now, contacts) })
		})
	}
	return []trial{t}
}

var rebindVariants = []string{
	"provider changes address",
	"caller changes address",
	"both change address",
	"provider changes address, Rebound not called",
}

// runRebind moves phones to a new address on a healthy network; the caller
// starts dialing a second later and redials at once after each failure.
func runRebind(variant int, seed uint64, pair [2]int) []trial {
	t := trial{scenario: "rebind", condition: rebindVariants[variant], nat: pairName(pair), seed: seed}
	w := newVWorld(seed, steadyRouters, 0, steadySeeds, false, 10*time.Minute)
	provider, caller := w.addPhone(phoneNATs[pair[0]], true), w.addPhone(phoneNATs[pair[1]], true)
	w.bootstrap(provider)
	w.bootstrap(caller)
	w.run(30 * time.Second)
	_, pk := w.announce(provider, seed)
	// The move falls at a different point of the provider's 25-second
	// keepalive cycle in each trial.
	w.run(2*time.Minute + time.Duration(w.s.Rand().Int64N(int64(25*time.Second))))

	changed := w.s.Now
	moveNode := func(n *Node, nt natType, tell bool) {
		w.move(n, nt)
		if tell {
			w.s.Do(n, func(now time.Time) { n.DHT.Rebound(now) })
		}
	}
	if variant != 1 {
		moveNode(provider, phoneNATs[pair[0]], variant != 3)
	}
	if variant == 1 || variant == 2 {
		moveNode(caller, phoneNATs[pair[1]], true)
	}
	w.run(time.Second)
	wait := w.s.Now.Sub(changed)
	w.redial(&t, caller, provider, pk, recoverCap-wait)
	t.recovery = took(t.redial.ok, wait+t.redial.took)
	return []trial{t}
}

// runPartition closes the border around the home region. Every node,
// phones included, bootstrapped from seeds abroad and runs with domestic
// copies, partition detection and isolation mode.
func runPartition(seed uint64, pair [2]int, homeRouters, abroadRouters int) []trial {
	var out []trial
	nat := pairName(pair)
	w := newVWorld(seed, homeRouters, abroadRouters, 3, true, 20*time.Minute)
	provider := w.addPhone(phoneNATs[pair[0]], true)
	caller := w.addPhone(phoneNATs[pair[1]], true)
	foreign := w.addPhone(phoneNATs[pair[0]], false)
	for _, n := range []*Node{provider, caller, foreign} {
		w.bootstrap(n)
	}
	w.run(30 * time.Second)
	_, pk := w.announce(provider, seed)
	_, fk := w.announce(foreign, seed)
	w.run(2 * time.Minute)
	snapshot := caller.DHT.Snapshot()

	// entered is the caller phone's first move into isolation mode after
	// the cut, and left its first move out of it after the reopening.
	var cut, reopened, entered, left time.Time
	watch := func(n *Node, e dht.Event) {
		c, ok := e.(dht.IsolationChanged)
		if !ok || n != caller {
			return
		}
		switch {
		case c.Isolated && !cut.IsZero() && reopened.IsZero() && entered.IsZero():
			entered = w.s.Now
		case !c.Isolated && !reopened.IsZero() && left.IsZero():
			left = w.s.Now
		}
	}
	w.s.OnEvent = func(n *Node, e dht.Event) {
		watch(n, e)
		if w.onDHT != nil {
			w.onDHT(n, e)
		}
	}
	row := func(label string) *trial {
		out = append(out, trial{scenario: "partition", condition: label, nat: nat, seed: seed})
		return &out[len(out)-1]
	}
	dialRow := func(label string, caller, provider *Node, k [32]byte) {
		w.redial(row(label), caller, provider, k, redialCap)
	}
	dialRow("before the cut, domestic provider", caller, provider, pk)
	dialRow("before the cut, provider abroad", caller, foreign, fk)

	cut = w.s.Now
	w.s.Border = true
	for _, after := range []string{"1m", "10m", "1h"} {
		d, _ := time.ParseDuration(after)
		w.s.RunUntil(cut.Add(d))
		dialRow("cut +"+after+", domestic provider", caller, provider, pk)
	}
	dialRow("cut +1h, provider abroad (unreachable by construction)", caller, foreign, fk)
	r := row("cut: caller phone enters isolation mode")
	r.recovery = took(!entered.IsZero(), entered.Sub(cut))

	// A phone installed during the shutdown knows only the seeds abroad.
	r = row("cut +1h, new caller cold-starts from the seeds abroad")
	fresh := w.addPhone(phoneNATs[pair[1]], true)
	from := w.s.Now
	r.callerJoin, r.callerJoinCalls = w.bootstrap(fresh)
	w.s.RunUntil(maxTime(w.s.Now, from.Add(30*time.Second)))
	w.redial(r, fresh, provider, pk, redialCap)

	// A phone restarting during the shutdown, on a new address, with the
	// snapshot it saved before the cut.
	r = row("cut +1h, caller restarts from a pre-cut snapshot")
	_, contacts, err := dht.ParseSnapshot(snapshot)
	if err != nil {
		panic(err)
	}
	restarted := w.addPhone(phoneNATs[pair[1]], true)
	from = w.s.Now
	r.callerJoin, r.callerJoinCalls = w.join(restarted, func(now time.Time) { restarted.DHT.Rejoin(now, contacts) })
	w.s.RunUntil(maxTime(w.s.Now, from.Add(30*time.Second)))
	w.redial(r, restarted, provider, pk, redialCap)

	// Past the two-hour record lifetime.
	w.s.RunUntil(cut.Add(3 * time.Hour))
	dialRow("cut +3h, domestic provider", caller, provider, pk)

	reopened = w.s.Now
	w.s.Border = false
	for _, after := range []string{"1m", "5m", "30m"} {
		d, _ := time.ParseDuration(after)
		w.s.RunUntil(reopened.Add(d))
		dialRow("reopened +"+after+", provider abroad", caller, foreign, fk)
	}
	dialRow("reopened +30m, domestic provider (after the dial above)", caller, provider, pk)
	r = row("reopened: caller phone leaves isolation mode")
	r.recovery = took(!left.IsZero(), left.Sub(reopened))
	return out
}

type job struct {
	seed uint64
	run  func() []trial
}

// runJobs runs independent simulations on every CPU and returns their
// trials in job order.
func runJobs(jobs []job) []trial {
	results := make([][]trial, len(jobs))
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(len(jobs), max(1, maxProcs())) {
		wg.Go(func() {
			for i := range next {
				results[i] = jobs[i].run()
			}
		})
	}
	for i := range jobs {
		next <- i
	}
	close(next)
	wg.Wait()
	return slices.Concat(results...)
}

func validationSeeds(t *testing.T) int {
	v := os.Getenv("WARREN_VALIDATION_SEEDS")
	if v == "" {
		return 2
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		t.Fatalf("WARREN_VALIDATION_SEEDS=%q", v)
	}
	return n
}

func writeTrials(t *testing.T, scenario string, trials []trial) {
	dir := os.Getenv("WARREN_VALIDATION_OUT")
	if dir == "" {
		return
	}
	f, err := os.Create(filepath.Join(dir, scenario+".csv"))
	if err != nil {
		t.Fatal(err)
	}
	cw := csv.NewWriter(f)
	cw.Write(trialHeader)
	for _, tr := range trials {
		cw.Write(tr.record())
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestDegradedConnectivity measures discovery and connection establishment
// under each degraded condition. By default it runs two seeds per condition
// and checks only that the healthy network connects; set
// WARREN_VALIDATION_SEEDS for the full sweep and WARREN_VALIDATION_OUT to
// write the raw trials as CSV.
func TestDegradedConnectivity(t *testing.T) {
	seeds := validationSeeds(t)
	// Anything written out comes from the full-size border world, however
	// many seeds were asked for: it is the one the document describes.
	full := seeds > 2 || os.Getenv("WARREN_VALIDATION_OUT") != ""
	if testing.Short() && !full {
		t.Skip("minutes of virtual time per trial")
	}
	sweep := func(t *testing.T, scenario string, conditions int, run func(c int, seed uint64, pair [2]int) []trial) []trial {
		var jobs []job
		for c := range conditions {
			for p, pair := range natPairs {
				// Each NAT pair gets its own seeds, so its trials are
				// independent samples of discovery too.
				for i := range seeds {
					seed := uint64(1000*p + i + 1)
					jobs = append(jobs, job{seed, func() []trial { return run(c, seed, pair) }})
				}
			}
		}
		trials := runJobs(jobs)
		for _, tr := range trials {
			if tr.abort != "" {
				t.Fatalf("%s, %s, %s, seed %d: %s; nothing written", scenario, tr.condition, tr.nat, tr.seed, tr.abort)
			}
		}
		writeTrials(t, scenario, trials)
		t.Log("\n" + summarize(trials))
		return trials
	}
	t.Run("loss", func(t *testing.T) {
		t.Parallel()
		trials := sweep(t, "loss", len(lossConditions), func(c int, seed uint64, pair [2]int) []trial {
			return runImpaired("loss", lossConditions[c], seed, pair)
		})
		// The healthy network is the control every other row is read against.
		for _, tr := range trials {
			if tr.condition == lossConditions[0].name && !tr.connect.ok {
				t.Errorf("0%% loss, %s, seed %d: the first dial did not connect (%s)", tr.nat, tr.seed, tr.stage)
			}
		}
	})
	t.Run("latency", func(t *testing.T) {
		t.Parallel()
		sweep(t, "latency", len(latencyConditions), func(c int, seed uint64, pair [2]int) []trial {
			return runImpaired("latency", latencyConditions[c], seed, pair)
		})
	})
	t.Run("seedloss", func(t *testing.T) {
		t.Parallel()
		sweep(t, "seedloss", len(seedLossVariants), runSeedLoss)
	})
	t.Run("rebind", func(t *testing.T) {
		t.Parallel()
		sweep(t, "rebind", len(rebindVariants), runRebind)
	})
	t.Run("partition", func(t *testing.T) {
		t.Parallel()
		home, abroad := 60, 120
		if !full {
			home, abroad = 30, 60 // the full sweep's world is too slow for every test run
		}
		sweep(t, "partition", 1, func(_ int, seed uint64, pair [2]int) []trial {
			return runPartition(seed, pair, home, abroad)
		})
	})
}

// A trial is a pure function of its seed: the committed data can be
// regenerated exactly.
func TestDegradedTrialDeterministic(t *testing.T) {
	if testing.Short() {
		t.Skip("minutes of virtual time per trial")
	}
	run := func() []string { return runImpaired("loss", lossConditions[2], 7, natPairs[1])[0].record() }
	a, b := run(), run()
	if !slices.Equal(a, b) {
		t.Fatalf("the same seed gave different trials:\n%v\n%v", a, b)
	}
}

// Readdress leaves the old address dead and the host reachable at the new one.
func TestReaddress(t *testing.T) {
	w := newVWorld(1, 20, 0, 2, false, 2*time.Minute)
	p := w.addPhone(phoneNATs[0], true)
	if m, _ := w.bootstrap(p); !m.ok {
		t.Fatal("phone did not join")
	}
	old := p.Addr.Addr()
	w.move(p, phoneNATs[0])
	if p.Addr.Addr() == old || w.s.byIP[old] != nil || w.s.byIP[p.Addr.Addr()] != p {
		t.Fatalf("after Readdress: addr %v (was %v)", p.Addr, old)
	}
	if p.NAT.Mappings() != 0 {
		t.Fatalf("new NAT starts with %d mappings", p.NAT.Mappings())
	}
	// Another host's address is refused rather than silently taken over.
	other := w.addPhone(phoneNATs[0], true)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("Readdress onto another host's public IP did not panic")
			}
		}()
		w.s.Readdress(p, other.Addr.Addr(), p.Local, phoneNATs[0].cfg)
	}()
	// So is a router's, which is indexed by address and port rather than IP.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("Readdress onto a router's public IP did not panic")
			}
		}()
		w.s.Readdress(p, w.home[0].Addr.Addr(), p.Local, phoneNATs[0].cfg)
	}()
	moved := p.Addr.Addr()
	if w.s.byIP[other.Addr.Addr()] != other || w.s.byIP[moved] != p || w.s.byAddr[w.home[0].Addr] != w.home[0] {
		t.Fatal("a refused Readdress changed who holds an address")
	}
	// Rebound forgets every earlier reflection, so one that reports the new
	// public IP is a reply that reached the phone at its new address.
	w.s.Do(p, func(now time.Time) { p.DHT.Rebound(now) })
	w.run(time.Minute)
	if !slices.ContainsFunc(p.DHT.Reflections(), func(r dht.Reflection) bool { return r.Mapped.Addr() == moved }) {
		t.Fatalf("no reply reached the phone at its new address: reflections %v", p.DHT.Reflections())
	}
}

// A closed session's sockets take nothing more, and an open one's still do.
func TestClosedSessionReceivesNothing(t *testing.T) {
	w := newVWorld(1, 20, 0, 2, false, 2*time.Minute)
	reflected := map[*Session]bool{}
	w.onPunch = func(ss *Session, e punch.Event) {
		if _, ok := e.(punch.Reflected); ok {
			reflected[ss] = true
		}
	}
	n := w.addPhone(phoneNATs[0], true) // only a host behind a NAT is routed to by port
	open := w.s.Attach(n, punch.New(punch.Config{Secret: make([]byte, 32), Rand: w.s.Rand()}))
	closed := w.s.Attach(n, punch.New(punch.Config{Secret: make([]byte, 32), Rand: w.s.Rand()}))
	for _, ss := range []*Session{open, closed} {
		w.s.DoSession(ss, func(time.Time) { ss.Punch.Reflect([]netip.AddrPort{w.home[0].Addr}) })
	}
	closed.Closed = true
	w.run(time.Second)
	if !reflected[open] || reflected[closed] {
		t.Fatalf("reflection reached the open session: %v, the closed one: %v", reflected[open], reflected[closed])
	}
}

// Delay replaces the latency model.
func TestDelayHook(t *testing.T) {
	s := New(1, start)
	c := condition{oneWay: 500 * time.Millisecond, jitter: 100 * time.Millisecond}
	c.apply(s)
	lo, hi := time.Hour, time.Duration(0)
	for range 1000 {
		d := s.latency(nil, nil)
		lo, hi = min(lo, d), max(hi, d)
	}
	if lo < 400*time.Millisecond || hi > 600*time.Millisecond || hi-lo < 150*time.Millisecond {
		t.Fatalf("one-way delay ranged %v–%v, want it to fill 400–600 ms", lo, hi)
	}
}

// A phone with no ports left for another dial ends the trial as aborted,
// which the sweep refuses to write, rather than panicking in a worker.
func TestRedialAbortsOutOfPorts(t *testing.T) {
	w := newVWorld(1, 20, 0, 2, false, 2*time.Minute)
	provider, caller := w.addPhone(phoneNATs[0], true), w.addPhone(phoneNATs[0], true)
	w.bootstrap(provider)
	w.bootstrap(caller)
	_, pk := w.announce(provider, 1)
	for range maxDialsPerPhone {
		w.s.Attach(caller, punch.New(punch.Config{Secret: make([]byte, 32), Rand: w.s.Rand()}))
	}
	var tr trial
	w.redial(&tr, caller, provider, pk, redialCap)
	if tr.abort == "" || tr.dials != 0 || tr.redial.ok {
		t.Fatalf("out of ports: abort %q, %d dials, redial %+v", tr.abort, tr.dials, tr.redial)
	}
}
