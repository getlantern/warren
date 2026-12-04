package swarm

import (
	"bytes"
	"container/heap"
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"time"
)

// Config tunes a Fetch; zero fields take the defaults below.
type Config struct {
	// PieceSize is the blob's piece size, for sizing pipelines.
	PieceSize uint32
	// QueueTime is how much of a peer's measured throughput to keep
	// requested: its pipeline holds QueueTime's worth of pieces (3s, as
	// libtorrent's request queue time). Any round trip shorter than it
	// is covered.
	QueueTime time.Duration
	// RequestTimeout is how long a request may stay outstanding, beyond
	// the time to send it and those queued ahead of it at MinRate, before
	// it goes back to the other peers (15s); a peer found with any past
	// that earns a strike (one, however many) unless it delivered within
	// RequestTimeout plus one piece's time at MinRate: a peer holding
	// pieces back keeps them no longer, and is out after MaxStrikes. It may
	// still deliver one late.
	RequestTimeout time.Duration
	// MinRate is the slowest a peer may send, in bytes a second, and not be
	// taken for one holding pieces back (64 KiB/s): each request has its
	// pieces' time at it on top of RequestTimeout, so a slow holder of
	// large pieces isn't struck out while it sends. It is fixed, not
	// measured, so a peer can't steer it.
	MinRate int64
	// MinDepth and MaxDepth bound a peer's pipeline (2 and 32 pieces; zero
	// or less takes the default). A
	// peer not yet measured gets MinDepth; a pipeline-limited one measures
	// its depth over its round trip, so QueueTime of that grows its
	// pipeline until its throughput, not the pipeline, is the limit.
	MinDepth, MaxDepth int
	// Window is how many pieces from the playhead are fetched in order
	// when streaming (8).
	Window uint32
	// MaxStrikes is how many strikes a peer may earn, by sending a piece
	// that fails verification or letting requests time out, before it's
	// out of the fetch (3): its requests and holdings go to the rest, and
	// SetPeer refuses it.
	MaxStrikes int
	// Now is the clock (time.Now); Rand breaks ties (seeded randomly).
	Now  func() time.Time
	Rand *rand.Rand
}

func (c Config) withDefaults() Config {
	if c.QueueTime == 0 {
		c.QueueTime = 3 * time.Second
	}
	if c.RequestTimeout == 0 {
		c.RequestTimeout = 15 * time.Second
	}
	if c.MinRate <= 0 {
		c.MinRate = 64 << 10
	}
	if c.MinDepth <= 0 {
		c.MinDepth = 2
	}
	if c.MaxDepth <= 0 {
		c.MaxDepth = 32
	}
	if c.MaxDepth < c.MinDepth {
		c.MaxDepth = c.MinDepth
	}
	if c.Window == 0 {
		c.Window = 8
	}
	if c.MaxStrikes == 0 {
		c.MaxStrikes = 3
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Rand == nil {
		c.Rand = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}
	return c
}

// A peer's throughput is the bytes it delivered over the time it was busy
// (had requests outstanding): measured once that spans minBusy, and both
// halved past maxBusy (twice QueueTime, longer than a distant peer's burst
// cycle, so a burst doesn't read as its rate), so it follows the peer's
// recent rate.
const (
	minBusy = 250 * time.Millisecond
	maxBusy = 6 * time.Second
)

// MaxPieces bounds a fetch's blob: a fetch keeps about 8 bytes a piece of
// accounting (content.MaxPieces is the same bound).
const MaxPieces = 1 << 24

var (
	// ErrTooLarge means a blob has more than MaxPieces pieces.
	ErrTooLarge = errors.New("swarm: blob too large")
	// ErrStruckOut means a peer earned MaxStrikes (failed pieces and
	// stalls), and is out of this fetch.
	ErrStruckOut = errors.New("swarm: peer struck out")
)

// Fetch is one blob's fetch from a set of peers, identified by P: an
// authenticated identity from a bounded set (a group's members), since a
// fetch remembers every peer that struck out. It isn't safe for concurrent
// use: one owner drives it, or callers serialize every call, reads
// included.
type Fetch[P comparable] struct {
	cfg   Config
	have  *Bitfield
	peers map[P]*peer
	// strikes outlive a peer's removal, so leaving and coming back doesn't
	// clear them.
	strikes map[P]int
	// expired is the requests expiry took back from each connected peer,
	// for the caller to cancel there (Cancels).
	expired map[P][]uint32
	// disowns counts each peer's NotHave answers: past freeDisowns, each
	// is a strike, so disowning pieces can't stand in for withholding.
	disowns map[P]int
	// retracts counts each peer's bitfields that dropped a piece it was
	// asked for: past freeRetracts, NotHaves for those are disowns again,
	// so retracting and readvertising can't dodge strikes for good.
	retracts map[P]int
	// avail counts, per piece, the peers holding it; asked how many peers
	// have a piece outstanding.
	avail, asked []int32
	// others and lastFrom are the peers' queues shared with other fetches
	// (Share).
	others   func(P) (int64, uint32)
	lastFrom func(P) time.Time
	// streaming, with the playhead's piece.
	streaming bool
	playhead  uint32
}

type peer struct {
	has *Bitfield
	out map[uint32]time.Time // pieces requested, and when
	due map[uint32]time.Time // when each is overdue by its own queue (ask)
	// shared is when each is overdue counting other fetches' requests
	// queued ahead at the peer too (Share): it holds only while the peer
	// is delivering.
	shared map[uint32]time.Time
	// sets counts its bitfields (SetPeer), and outSet is the count when
	// each outstanding piece was asked: a NotHave for one a newer bitfield
	// retracted is no disown (it stopped serving it, say).
	sets   uint64
	outSet map[uint32]uint64
	// disowned is the pieces it said it doesn't hold after advertising
	// them: a Have for one is ignored until a fresh bitfield (SetPeer).
	disowned map[uint32]bool
	// Throughput: bytes delivered over busy time, plus the busy spell
	// running since busySince while out isn't empty.
	bytes     float64
	busy      time.Duration
	busySince time.Time
	lastAt    time.Time // its last delivery
	// chargedAt is when it was last struck for a stall: requests asked
	// before then that time out later are part of that stall; those asked
	// since are a new one.
	chargedAt time.Time
}

// ask records piece i outstanding at pr; drop removes it. Every request
// goes through both, so busy time counts exactly the spells pr had
// requests out, whatever ended them.
func (f *Fetch[P]) ask(p P, pr *peer, i uint32) {
	now := f.cfg.Now()
	if len(pr.out) == 0 {
		pr.busySince = now
	}
	// Due once RequestTimeout has passed beyond the time at MinRate to
	// send it and those already outstanding, ahead of it, this fetch's and
	// others' sharing the peer's queue (Share): fixed now, so serving
	// others first doesn't hold it off.
	own := int64(len(pr.out)+1) * int64(f.cfg.PieceSize)
	pr.due[i] = now.Add(f.cfg.RequestTimeout + f.rateTime(own))
	pr.shared[i] = pr.due[i]
	if f.others != nil && f.progressing(p, pr, now) {
		// Only while it's delivering: overdue holds a request to its own
		// queue's time again once the peer stops, so one that isn't can't
		// stretch its deadlines with requests it holds elsewhere.
		n, _ := f.others(p)
		pr.shared[i] = now.Add(f.cfg.RequestTimeout + f.rateTime(own+n))
	}
	pr.out[i] = now
	pr.outSet[i] = pr.sets
	f.asked[i]++
}

func (f *Fetch[P]) drop(pr *peer, i uint32) {
	if _, ok := pr.out[i]; !ok {
		return
	}
	delete(pr.out, i)
	delete(pr.outSet, i)
	delete(pr.due, i)
	delete(pr.shared, i)
	f.asked[i]--
	if len(pr.out) == 0 {
		pr.busy += f.cfg.Now().Sub(pr.busySince)
	}
}

// rate is pr's throughput in bytes a second; 0 until it has been busy
// minBusy.
func (f *Fetch[P]) rate(pr *peer) float64 {
	busy := pr.busy
	if len(pr.out) > 0 {
		busy += f.cfg.Now().Sub(pr.busySince)
	}
	if busy < minBusy {
		return 0
	}
	return pr.bytes / busy.Seconds()
}

// NewFetch starts fetching a blob of n pieces, holding have already (nil
// for none; a partial download resumes from it). A have for another piece
// count is refused (ErrBitfield).
func NewFetch[P comparable](n uint32, have *Bitfield, cfg Config) (*Fetch[P], error) {
	if n > MaxPieces {
		return nil, ErrTooLarge
	}
	if have == nil {
		have = NewBitfield(n)
	}
	if have.Len() != n {
		return nil, ErrBitfield
	}
	return &Fetch[P]{cfg: cfg.withDefaults(), have: have.Clone(), peers: map[P]*peer{}, strikes: map[P]int{}, expired: map[P][]uint32{}, disowns: map[P]int{}, retracts: map[P]int{},
		avail: make([]int32, n), asked: make([]int32, n)}, nil
}

// Have is a copy of the pieces held.
func (f *Fetch[P]) Have() *Bitfield { return f.have.Clone() }

// Done reports whether every piece is held.
func (f *Fetch[P]) Done() bool { return f.have.Full() }

// SetPeer sets what peer p holds (a bitfield it sent), adding it if new;
// its outstanding requests stay. A bitfield for another piece count is
// refused (ErrBitfield), as is a peer that struck out (ErrStruckOut).
func (f *Fetch[P]) SetPeer(p P, has *Bitfield) error {
	if has.Len() != f.have.Len() {
		return ErrBitfield
	}
	if f.strikes[p] >= f.cfg.MaxStrikes {
		return ErrStruckOut
	}
	pr := f.peers[p]
	if pr == nil {
		pr = &peer{out: map[uint32]time.Time{}, due: map[uint32]time.Time{}, shared: map[uint32]time.Time{}, outSet: map[uint32]uint64{}, disowned: map[uint32]bool{}}
		f.peers[p] = pr
	} else {
		f.count(pr.has, -1)
	}
	for i := range pr.out {
		if pr.has.Has(i) && !has.Has(i) { // a piece it was asked for, newly retracted
			f.retracts[p]++
			break
		}
	}
	pr.has = has.Clone()
	pr.sets++
	f.count(pr.has, +1)
	clear(pr.disowned)
	return nil
}

// Unchanged reports whether has is what peer p is already known to hold,
// with nothing disowned, so SetPeer(p, has) would change nothing. (A
// repeated bitfield does clear disowned pieces, so then it's a change.)
func (f *Fetch[P]) Unchanged(p P, has *Bitfield) bool {
	pr := f.peers[p]
	return pr != nil && len(pr.disowned) == 0 && pr.has.n == has.n && bytes.Equal(pr.has.b, has.b)
}

func (f *Fetch[P]) count(has *Bitfield, d int32) {
	for i := range has.Len() {
		if has.Has(i) {
			f.avail[i] += d
		}
	}
}

// PeerHas records that peer p now holds piece i (an update after its
// bitfield), and reports whether that's news: an unknown peer, a piece out
// of range, held already or disowned changes nothing, and needs no
// scheduling.
func (f *Fetch[P]) PeerHas(p P, i uint32) bool {
	pr := f.peers[p]
	if pr == nil || i >= f.have.Len() || pr.has.Has(i) || pr.disowned[i] {
		return false
	}
	pr.has.Set(i)
	f.avail[i]++
	return true
}

// RemovePeer drops peer p; its outstanding requests go back to the rest,
// those already past their time (overdue) as strikes, so leaving doesn't
// escape them.
func (f *Fetch[P]) RemovePeer(p P) {
	pr := f.peers[p]
	if pr == nil {
		return
	}
	f.overdue(p, pr)
	f.count(pr.has, -1)
	for i := range pr.out {
		f.drop(pr, i)
	}
	delete(f.peers, p)
	delete(f.expired, p) // nothing to cancel at a peer gone
}

// SetPlayhead streams from piece i: pieces within Window of it are fetched
// first, in order.
func (f *Fetch[P]) SetPlayhead(i uint32) { f.streaming, f.playhead = true, i }

// StopStreaming goes back to rarest first throughout.
func (f *Fetch[P]) StopStreaming() { f.streaming = false }

// depth is peer pr's pipeline: QueueTime of its measured throughput.
func (f *Fetch[P]) depth(pr *peer) int {
	d := f.cfg.MinDepth
	if r := f.rate(pr); r > 0 && f.cfg.PieceSize > 0 {
		// Rounded up, so a pipeline-limited peer at MinDepth 1 can grow.
		d = int(math.Ceil(r * f.cfg.QueueTime.Seconds() / float64(f.cfg.PieceSize)))
	}
	return min(max(d, f.cfg.MinDepth), f.cfg.MaxDepth)
}

// wanted reports whether p could be asked for piece i: missing here, held
// by p, and not already asked of it.
func (f *Fetch[P]) wanted(pr *peer, i uint32) bool {
	_, out := pr.out[i]
	return !f.have.Has(i) && pr.has.Has(i) && !out
}

// Next returns the pieces to request from peer p now, filling its
// pipeline, and records them outstanding. Unrequested pieces come first:
// those within Window of the playhead in order when streaming, then the
// rarest. Once every missing piece some peer holds is asked of someone
// (the endgame; pieces nobody holds don't hold it off), it steals:
// duplicates of the longest outstanding requests to others. First, every
// peer's requests past their time (overdue) go back to the rest.
func (f *Fetch[P]) Next(p P) []uint32 { return f.NextUpTo(p, math.MaxInt) }

// NextUpTo is Next asking for at most limit pieces, for a caller with a
// budget across several fetches.
func (f *Fetch[P]) NextUpTo(p P, limit int) []uint32 {
	f.expire() // first: it may strike p out
	pr := f.peers[p]
	if pr == nil {
		return nil
	}
	slots := min(f.depth(pr)-len(pr.out), limit)
	if slots <= 0 {
		return nil
	}
	var picks []uint32
	ask := func(i uint32) {
		f.ask(p, pr, i)
		picks = append(picks, i)
		slots--
	}
	n := f.have.Len()
	if f.streaming {
		for i := f.playhead; i < n && i-f.playhead < f.cfg.Window && slots > 0; i++ {
			if f.asked[i] == 0 && f.wanted(pr, i) {
				ask(i)
			}
		}
	}
	if slots == 0 {
		return picks
	}
	// One pass: unasked counts the missing pieces some peer holds that no
	// one is asked for (the endgame is when none are left), and rarest
	// keeps the slots rarest p can be asked for, ties falling randomly,
	// in a bounded heap rather than a list the size of the blob.
	rarest := &candidates{}
	unasked := 0
	for i := range n {
		if f.have.Has(i) || f.asked[i] != 0 || f.avail[i] == 0 {
			continue
		}
		unasked++
		if !f.wanted(pr, i) {
			continue
		}
		c := candidate{i: i, avail: f.avail[i], tie: f.cfg.Rand.Uint64()}
		if rarest.Len() < slots {
			heap.Push(rarest, c)
		} else if c.less((*rarest)[0]) {
			(*rarest)[0] = c
			heap.Fix(rarest, 0)
		}
	}
	picked := make([]candidate, rarest.Len())
	for k := len(picked) - 1; k >= 0; k-- {
		picked[k] = heap.Pop(rarest).(candidate)
	}
	for _, c := range picked {
		ask(c.i)
		unasked--
	}
	if slots > 0 && unasked == 0 {
		f.steal(p, pr, ask, slots)
	}
	return picks
}

// candidate is a piece to ask for, ordered rarest first, then by a random
// tie-breaker.
type candidate struct {
	i     uint32
	avail int32
	tie   uint64
}

func (c candidate) less(d candidate) bool {
	return c.avail < d.avail || c.avail == d.avail && c.tie < d.tie
}

// candidates is a max-heap of candidates: its top is the least rare kept,
// the one to drop for a rarer.
type candidates []candidate

func (h candidates) Len() int           { return len(h) }
func (h candidates) Less(a, b int) bool { return h[b].less(h[a]) }
func (h candidates) Swap(a, b int)      { h[a], h[b] = h[b], h[a] }
func (h *candidates) Push(x any)        { *h = append(*h, x.(candidate)) }
func (h *candidates) Pop() any {
	old := *h
	c := old[len(old)-1]
	*h = old[:len(old)-1]
	return c
}

// expire gives requests outstanding past their time back to the rest,
// a strike for each peer that had any, and removes those that struck out.
func (f *Fetch[P]) expire() {
	var out []P
	for p, pr := range f.peers {
		if f.overdue(p, pr) {
			out = append(out, p)
		}
	}
	for _, p := range out {
		f.RemovePeer(p) // struck out
	}
}

// rateTime is how long n bytes take to send at MinRate.
func (f *Fetch[P]) rateTime(n int64) time.Duration {
	return time.Duration(float64(n) / float64(f.cfg.MinRate) * float64(time.Second))
}

// progressing reports whether p delivered a piece, to f or (Share) another
// fetch, within RequestTimeout and the time at MinRate of the largest piece
// outstanding at p, f's or another fetch's: one serving a large piece
// elsewhere isn't taken for stalled while it does.
func (f *Fetch[P]) progressing(p P, pr *peer, now time.Time) bool {
	last := pr.lastAt
	if f.lastFrom != nil {
		if t := f.lastFrom(p); t.After(last) {
			last = t
		}
	}
	largest := int64(f.cfg.PieceSize)
	if f.others != nil {
		if _, l := f.others(p); int64(l) > largest {
			largest = int64(l)
		}
	}
	return !last.Before(now.Add(-f.cfg.RequestTimeout - f.rateTime(largest)))
}

// Share tells f about the other fetches whose requests share a peer's
// queue (one connection serves every blob's requests in order): others
// is the bytes those have outstanding at p, counted ahead of each request
// f asks of p while p is delivering, and the largest of their pieces,
// which sizes how long p may go between deliveries, and lastFrom is when p last
// delivered a piece asked for to any of them, so one serving those isn't
// taken for stalled here (a caller may also report when p's busy spell
// began, so one sending its first piece isn't). Either may be
// nil. They are called with f's own serialization, so must not call f.
func (f *Fetch[P]) Share(others func(P) (bytes int64, largest uint32), lastFrom func(P) time.Time) {
	f.others, f.lastFrom = others, lastFrom
}

// overdue drops pr's requests past their time (RequestTimeout, beyond the
// time at MinRate to send each and those outstanding when it was asked),
// and strikes p once if any were asked since its last stall was charged
// (one stall is one strike, however deep its pipeline or however often
// it's polled), wherever that's noticed: Next, a delivery, a cancellation
// or removal. A peer that delivered within RequestTimeout and one piece's
// time isn't stalled but slow (a rate cap, say): its requests go back to
// the rest, unstruck. It reports whether p has struck out, for the caller
// to remove it.
func (f *Fetch[P]) overdue(p P, pr *peer) bool {
	now := f.cfg.Now()
	fresh := false // a request asked after the last stall was charged
	progressing := f.progressing(p, pr, now)
	for i, due := range pr.due {
		if due.Before(now) && (!progressing || pr.shared[i].Before(now)) {
			at := pr.out[i]
			f.drop(pr, i)
			f.expired[p] = append(f.expired[p], i)
			if !at.Before(pr.chargedAt) { // asked at or after the last charge
				fresh = true
			}
		}
	}
	if fresh && !progressing {
		f.strikes[p]++
		pr.chargedAt = now
	}
	return f.strikes[p] >= f.cfg.MaxStrikes
}

// steal asks p for pieces outstanding at other peers, longest outstanding
// first.
func (f *Fetch[P]) steal(p P, pr *peer, ask func(uint32), slots int) {
	type req struct {
		i  uint32
		at time.Time
	}
	oldest := map[uint32]time.Time{}
	for q, qr := range f.peers {
		if q == p {
			continue
		}
		for i, at := range qr.out {
			if t, ok := oldest[i]; (!ok || at.Before(t)) && f.wanted(pr, i) {
				oldest[i] = at
			}
		}
	}
	var reqs []req
	for i, at := range oldest {
		reqs = append(reqs, req{i, at})
	}
	slices.SortFunc(reqs, func(a, b req) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return int(a.i) - int(b.i)
	})
	for _, r := range reqs[:min(slots, len(reqs))] {
		ask(r.i)
	}
}

// Received records piece i arriving from peer p, size bytes, and whether
// it verified against the blob's tree (the caller checks; only a verified
// piece is kept). A verified piece is held from now on, and the other
// peers it was asked of are returned, for the caller to cancel. A piece
// that failed is a strike against p and goes back to the rest.
func (f *Fetch[P]) Received(p P, i uint32, size int, verified bool) (cancel []P) {
	// A failure is a strike against p whatever the index, and whether or
	// not p is still in the fetch.
	if !verified {
		f.strike(p)
	}
	pr := f.peers[p]
	if pr != nil && f.overdue(p, pr) {
		f.RemovePeer(p)
		pr = nil
	}
	if i >= f.have.Len() {
		return nil
	}
	if pr != nil {
		if _, ok := pr.out[i]; ok {
			now := f.cfg.Now()
			// Halve the history once time has moved past the last
			// delivery, with bytes and busy time both as of then, so the
			// pieces of one burst are weighed alike.
			if now.After(pr.lastAt) && pr.busy > maxBusy {
				pr.bytes, pr.busy = pr.bytes/2, pr.busy/2
			}
			if verified {
				pr.bytes += float64(size)
			}
			f.drop(pr, i)
			// The running spell too, or a pipeline kept full would never
			// decay.
			if len(pr.out) > 0 {
				pr.busy += now.Sub(pr.busySince)
				pr.busySince = now
			}
			pr.lastAt = now
		}
	}
	if !verified || f.have.Has(i) {
		return nil
	}
	f.have.Set(i)
	var out []P
	for q, qr := range f.peers {
		if f.overdue(q, qr) { // before the cancellation clears its request
			out = append(out, q)
		}
		if _, ok := qr.out[i]; ok {
			f.drop(qr, i)
			cancel = append(cancel, q)
		}
	}
	for _, q := range out {
		f.RemovePeer(q)
	}
	return cancel
}

// strike counts a strike against p, and removes it from the fetch once it
// has MaxStrikes.
func (f *Fetch[P]) strike(p P) {
	if f.strikes[p]++; f.strikes[p] >= f.cfg.MaxStrikes {
		f.RemovePeer(p) // its pieces and requests go to the rest
	}
}

// Cancels returns the pieces whose requests to peer p expiry took back
// since the last call, for the caller to cancel at p, so it doesn't send
// them too as well as the peer they went to.
func (f *Fetch[P]) Cancels(p P) []uint32 {
	c := f.expired[p]
	delete(f.expired, p)
	return c
}

// NotHave records peer p saying it doesn't hold piece i after all (its
// bitfield was stale): the request goes back to the rest, and p isn't
// asked for i again until a fresh bitfield says it holds it (a Have for it
// is ignored meanwhile). The first freeDisowns in a fetch are no strike;
// each after is one, so a peer can't dodge timeouts by disowning pieces.
// A NotHave for a piece asked before a newer bitfield that leaves it out
// isn't a disown at all: the peer said so already (it stopped serving,
// say), and the request just crossed that bitfield on the way; that holds
// for freeRetracts such bitfields a fetch, so it can't be cycled.
func (f *Fetch[P]) NotHave(p P, i uint32) {
	pr := f.peers[p]
	if pr == nil || i >= f.have.Len() {
		return
	}
	if set, out := pr.outSet[i]; out && set < pr.sets && !pr.has.Has(i) && f.retracts[p] <= freeRetracts {
		f.drop(pr, i)
		return
	}
	f.drop(pr, i)
	if pr.has.Has(i) {
		pr.has.Clear(i)
		f.avail[i]--
	}
	pr.disowned[i] = true
	if f.disowns[p]++; f.disowns[p] > freeDisowns {
		f.strike(p)
	}
}

// freeDisowns is how many NotHave answers a peer may give in a fetch
// before each is a strike.
const freeDisowns = 8

// freeRetracts is how many bitfields per fetch may retract pieces a peer
// was asked for with their NotHaves free: serving turned off, say, or a
// blob evicted.
const freeRetracts = 2

// Outstanding is how many requests peer p has in flight.
func (f *Fetch[P]) Outstanding(p P) int {
	if pr := f.peers[p]; pr != nil {
		return len(pr.out)
	}
	return 0
}

// Failed strikes peer p for a piece that failed verification but answered
// no request still outstanding (a late reply to one taken back): the
// requests outstanding stand.
func (f *Fetch[P]) Failed(p P) { f.strike(p) }

// StruckOut reports whether peer p has struck out of this fetch.
func (f *Fetch[P]) StruckOut(p P) bool { return f.strikes[p] >= f.cfg.MaxStrikes }

// Strikes is how many strikes peer p has in this fetch (failed pieces and
// timed-out stalls), kept across its removal.
func (f *Fetch[P]) Strikes(p P) int { return f.strikes[p] }
