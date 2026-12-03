// Package transfer moves blobs' pieces between a group's members
// (docs/groups-design.md, *Swarming*): over a stream with each peer, a
// side lists the blobs it holds (an inventory, readable without epoch
// keys), sends a blob's bitfield to a peer interested in it and its new
// pieces after, and serves requested pieces with their proofs; a fetch
// asks every peer holding a blob for pieces as group/swarm schedules,
// verifies each against the blob's ID before keeping it, and cancels what
// the scheduler takes back. It does no networking of its own: the caller
// hands it an authenticated stream per peer.
package transfer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/swarm"
)

// Peer is a member's identity, authenticated by the caller.
type Peer = keys.PublicKey

var (
	// ErrStruckOut means a session ended because its peer struck out of a
	// fetch (pieces failing verification, stalls, or disowned pieces).
	ErrStruckOut = errors.New("transfer: peer struck out")
	// ErrBacklog means a session ended because its peer stopped reading
	// what it was sent.
	ErrBacklog = errors.New("transfer: peer not reading")
	// ErrFlood means a session ended because its peer had more than
	// MaxQueued requests waiting.
	ErrFlood = errors.New("transfer: peer flooding requests")
	// ErrConflict means a fetch named a blob already being fetched with
	// another size or piece size (only one can make its ID).
	ErrConflict = errors.New("transfer: conflicting blob description")
	// ErrDeleted means a fetch's pieces were deleted from the store while
	// it ran, so the blob isn't whole after all.
	ErrDeleted = errors.New("transfer: fetched pieces deleted")
)

const (
	// pieceBudget is how many bytes of frames may wait to be written to a
	// peer before serving another piece waits for it to read them.
	pieceBudget = 8 << 20
	// maxBacklog is how many bytes may wait to be written to a peer at
	// all; past it, the peer isn't reading, and the session ends.
	maxBacklog = 32 << 20
	// maxInventory bounds the blobs a session remembers a peer holding.
	maxInventory = 1 << 16
	// sessionRequests bounds the requests outstanding to a peer across
	// all fetches: half the default MaxQueued, so peers on the defaults
	// never flood each other, however many blobs they fetch.
	sessionRequests = 512
)

// Config configures a Hub; zero fields take the defaults below.
type Config struct {
	// Store holds the pieces served and fetched.
	Store content.Store
	// Swarm configures each fetch's scheduler (its PieceSize is set per
	// blob).
	Swarm swarm.Config
	// Tick is how often a fetch runs its scheduler without an event, so
	// timed-out requests are taken back (500ms).
	Tick time.Duration
	// MaxQueued is how many of a peer's requests may wait to be served;
	// an honest peer's are bounded by its pipelines, so past it the peer
	// is flooding, and the session ends (ErrFlood) (1024).
	MaxQueued int
	// TreeCache is how many blobs' trees are kept for serving (64).
	TreeCache int
	// NoServe starts the hub not serving (SetServing).
	NoServe bool
	// Rate caps what the hub serves, in bytes a second, across its peers;
	// zero is no cap (SetRate).
	Rate int64
	// Served, if set, is told each blob a piece of is served, as it's
	// sent: for a store keeping what's used.
	Served func(id content.ID)
}

// Hub serves and fetches blobs over its peers' sessions.
type Hub struct {
	cfg Config
	// storedMu guards stored, closed and replaced each time a fetched
	// piece is stored, for Wait.
	storedMu sync.Mutex
	stored   chan struct{}
	progress atomic.Uint64 // fetched pieces stored, ever
	mu       sync.Mutex
	peers    map[Peer]*session
	fetch    map[content.ID]*fetch
	// lastPiece is when each peer last showed progress, of any blob: it
	// delivered a good piece we asked for, or a busy spell began (its first
	// request after none outstanding). Kept past its session, so a fetch
	// removing a peer that left still sees it (peers are a bounded set, a
	// group's members).
	lastPiece map[Peer]time.Time
	trees     treeCache
	build     sync.Mutex // one tree rebuild at a time
	put       sync.Mutex // a fetched piece's check-and-store, so one handler stores it
	// bad is the held pieces known not to verify, left out of bitfields
	// until repaired, so a peer is refused each at most once, and refused
	// again without reading it. badMu, a leaf lock, guards it.
	badMu sync.Mutex
	bad   map[content.ID]map[uint32]bool
	nbad  int
	// stores counts stores of pieces, in shards by piece, each bumped
	// under put: a refusal checked outside put is queued only if its
	// shard didn't move meanwhile.
	stores [storeShards]atomic.Uint64
	// adverts counts Advertise calls, bumped under put: they clear what's
	// known bad, so a refusal decided before one is decided again.
	adverts atomic.Uint64
	// off is set while the hub doesn't serve (SetServing): changed under
	// put and mu, read under either.
	off  atomic.Bool
	rate limiter
	// offWake is closed (and replaced) when serving turns off, waking
	// sends waiting on the rate: they're refused instead.
	offWake atomic.Pointer[chan struct{}]
}

const storeShards = 1024

// shard is piece i of id's counter in stores.
func (h *Hub) shard(id content.ID, i uint32) *atomic.Uint64 {
	return &h.stores[(binary.BigEndian.Uint32(id[:4])^i*2654435761)%storeShards]
}

// maxBad caps the pieces remembered bad; past it a bad piece is
// advertised (and refused) as before.
const maxBad = 1 << 16

// New returns a Hub.
func New(cfg Config) *Hub {
	if cfg.Tick == 0 {
		cfg.Tick = 500 * time.Millisecond
	}
	if cfg.MaxQueued == 0 {
		cfg.MaxQueued = 1024
	}
	if cfg.TreeCache == 0 {
		cfg.TreeCache = 64
	}
	h := &Hub{cfg: cfg, peers: map[Peer]*session{}, fetch: map[content.ID]*fetch{}, lastPiece: map[Peer]time.Time{}, bad: map[content.ID]map[uint32]bool{},
		trees: treeCache{max: cfg.TreeCache, trees: map[content.ID]*content.Tree{}, bad: map[content.ID]bool{}}}
	h.off.Store(cfg.NoServe)
	h.rate.set(cfg.Rate)
	wake := make(chan struct{})
	h.offWake.Store(&wake)
	return h
}

// SetServing turns serving on or off. Off, the hub sends each peer
// interested in a blob an empty bitfield (so its fetches stop asking us),
// answers interest with empty bitfields, sends no Have, and refuses
// requests (NotHave) without reading the store; fetching goes on. On
// again, it sends every peer its inventory, which has their fetches ask
// for fresh bitfields.
func (h *Hub) SetServing(on bool) {
	h.put.Lock() // as a bitfield snapshot: none taken before can follow
	defer h.put.Unlock()
	if h.off.Load() == !on {
		return
	}
	var pages [][]byte
	if on {
		// Under put: a blob whose first piece arrives after is announced
		// then, one before is listed here.
		pages = inventoryPages(h.cfg.Store.Blobs())
	}
	var held map[content.ID]content.Blob
	if !on {
		held = map[content.ID]content.Blob{}
		h.mu.Lock()
		var ids []content.ID
		for _, s := range h.peers {
			for id := range s.interested {
				ids = append(ids, id)
			}
		}
		h.mu.Unlock()
		for _, id := range ids { // store calls: outside mu
			if b, ok := h.blob(id); ok {
				held[id] = b
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.off.Store(!on)
	if !on {
		wake := make(chan struct{})
		close(*h.offWake.Swap(&wake)) // sends waiting on the rate: refused now
		for _, s := range h.peers {   // and those waiting on a peer's backlog
			s.wmu.Lock()
			s.wcond.Broadcast()
			s.wmu.Unlock()
		}
	}
	var msgs []out
	for _, s := range h.peers {
		if on {
			for _, page := range pages {
				msgs = append(msgs, out{s, kindInventory, page})
			}
			continue
		}
		for id := range s.interested {
			if b, ok := held[id]; ok {
				n, _ := content.Pieces(b.Size, b.PieceSize)
				msgs = append(msgs, out{s, kindBitfield, append(id[:], swarm.NewBitfield(n).Encode()...)})
			}
		}
	}
	h.send(msgs) // under mu: frames go in the order of the changes they carry
}

// SetRate caps what the hub serves, in bytes a second across its peers;
// zero is no cap. No send waits on it past maxPace, so a cap too low for
// the pieces asked is exceeded rather than have fetchers time out.
func (h *Hub) SetRate(bytesPerSecond int64) { h.rate.set(bytesPerSecond) }

// limiter paces bytes to a rate: a token bucket in bytes, filled at the
// rate up to a second's worth, that may go into debt, at most maxPace's
// worth. A send goes once the bucket isn't in debt, taking all its bytes,
// so every send, large or small, waits for the same thing and none
// starves. Debt past maxPace's worth (a piece too big for the cap) is
// forgiven: no send waits on another's debt more than maxPace, however
// large the pieces or many the sessions, and what goes past the cap is at
// most a piece every maxPace. Nothing is reserved ahead, so a send given
// up holds no one up, and a rate change applies to the bucket at once.
type limiter struct {
	mu     sync.Mutex
	rate   int64 // bytes a second; 0 is no cap
	tokens float64
	last   time.Time // when tokens was last filled
	// changed is closed (and replaced) when the rate changes or bytes are
	// given back: waiters look again.
	changed chan struct{}
}

// maxPace bounds the debt, so the wait behind any one send: a fetcher's
// request (15s by default, a couple queued) needn't time out on a piece
// too big for the cap (pieces go up to 4 MiB).
const maxPace = 5 * time.Second

func (l *limiter) set(rate int64) {
	l.mu.Lock()
	l.fill(time.Now())
	l.rate = rate
	l.clamp() // a lower rate: the debt bounded at its maxPace's worth
	l.wake()
	l.mu.Unlock()
}

// clamp forgives debt past maxPace's worth at the rate. mu held.
func (l *limiter) clamp() {
	if floor := -float64(l.rate) * maxPace.Seconds(); l.rate > 0 && l.tokens < floor {
		l.tokens = floor
	}
}

// wake has waiters look again. mu held.
func (l *limiter) wake() {
	if l.changed != nil {
		close(l.changed)
	}
	l.changed = make(chan struct{})
}

// fill adds the bytes the rate gave since last. mu held.
func (l *limiter) fill(now time.Time) {
	if !l.last.IsZero() && l.rate > 0 {
		l.tokens += now.Sub(l.last).Seconds() * float64(l.rate)
	}
	l.last = now
}

// refund gives back what a send was charged (take's) but didn't send,
// and wakes the waiters to look again: their wait was for those bytes too.
func (l *limiter) refund(charged float64) {
	l.mu.Lock()
	if l.rate > 0 {
		l.tokens = min(l.tokens+charged, float64(l.rate))
	}
	l.wake()
	l.mu.Unlock()
}

// wait returns once n bytes may go (true), taking them, or gone or wake is
// closed first (false).
func (l *limiter) wait(n int, gone, wake <-chan struct{}) bool {
	ok, _ := l.take(n, gone, wake)
	return ok
}

// take is wait, saying what it charged (n, less any debt forgiven), for
// refund.
func (l *limiter) take(n int, gone, wake <-chan struct{}) (bool, float64) {
	for {
		select { // given up already: nothing taken for a frame that won't go
		case <-gone:
			return false, 0
		case <-wake:
			return false, 0
		default:
		}
		l.mu.Lock()
		if l.rate <= 0 {
			l.mu.Unlock()
			return true, 0
		}
		l.fill(time.Now())
		if most := float64(l.rate); l.tokens > most {
			l.tokens = most // a second's burst at most
		}
		if l.tokens >= 0 {
			before := l.tokens
			l.tokens -= float64(n) // into debt, if it's bigger than what's there
			l.clamp()              // past maxPace's worth, forgiven
			charged := before - l.tokens
			l.mu.Unlock()
			return true, charged
		}
		need := time.Duration(-l.tokens / float64(l.rate) * float64(time.Second))
		changed := l.changed
		l.mu.Unlock()
		t := time.NewTimer(need)
		select {
		case <-t.C:
		case <-changed:
		case <-gone:
			t.Stop()
			return false, 0
		case <-wake:
			t.Stop()
			return false, 0
		}
		t.Stop()
	}
}

// fetch is a blob being fetched; mu (the Hub's) held for its fields.
type fetch struct {
	blob    content.Blob
	f       *swarm.Fetch[Peer]
	waiters int
	done    chan struct{}
	err     error // why it failed, if done without the blob whole
}

// finish ends ft, with err if it failed. mu held.
func (ft *fetch) finish(err error) {
	select {
	case <-ft.done:
	default:
		ft.err = err
		close(ft.done)
	}
}

// session is one peer's stream; mu (the Hub's) held for the maps and
// struck.
type session struct {
	h    *Hub
	peer Peer
	conn io.ReadWriteCloser
	gone chan struct{} // closed when the session ends

	// Frames to write, by the writer goroutine, so a reader never blocks
	// on a write (both sides' readers writing at once would deadlock).
	// Control frames go ahead of pieces, so a request isn't timed out for
	// waiting behind megabytes of pieces we're sending the peer.
	wmu        sync.Mutex
	wcond      *sync.Cond
	control    [][]byte
	pending    [][]byte // pieces
	bytes      int      // both queues
	wclosed    bool
	backlogged bool  // the peer stopped reading
	werr       error // the write that failed, if one did

	inventory  map[content.ID]content.Blob // what the peer holds
	capped     bool                        // its inventory reached maxInventory: it may hold blobs not listed
	interested map[content.ID]bool         // blobs it asked us for (Have goes to it)
	next       uint32                      // our next request ID
	reqs       map[uint32]reqKey           // our requests outstanding to it
	byPiece    map[reqKey]uint32
	struck     bool // it struck out of a fetch

	// Its requests waiting to be served, which the reader appends to and
	// never waits on (a reader waiting on a full queue could deadlock two
	// peers serving each other); a withdrawn one is removed at once.
	cmu     sync.Mutex
	ccond   *sync.Cond
	queue   []serveReq
	queued  map[uint32]bool
	qclosed bool
}

type reqKey struct {
	id content.ID
	i  uint32
}

type serveReq struct {
	req uint32
	id  content.ID
	i   uint32
}

// drop takes s, its peer's live session, off the hub: removed from every
// fetch while it still stands, so their stall checks see what it had
// outstanding (Share), then dropped, and the rest asked. mu held; it
// returns the frames to send.
func (h *Hub) drop(s *session) []out {
	for _, ft := range h.fetch {
		ft.f.RemovePeer(s.peer)
	}
	delete(h.peers, s.peer)
	var msgs []out
	for _, ft := range h.fetch {
		msgs = append(msgs, h.pump(ft)...)
	}
	return msgs
}

// live reports whether s is still its peer's session. mu held.
func (s *session) live() bool { return s.h.peers[s.peer] == s }

// strikeOut ends s, its peer having struck out. mu held.
func (s *session) strikeOut() {
	s.struck = true
	_ = s.conn.Close()
}

// send queues a frame for the writer. It never blocks: past maxBacklog the
// peer isn't reading, and the session ends.
func (s *session) send(kind byte, body []byte) {
	f := frame(kind, body)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.enqueue(f, false)
}

// sendPiece queues a piece frame, first waiting while pieceBudget's worth
// already waits, so a peer that doesn't read can't make us hold pieces.
func (s *session) sendPiece(body []byte) bool {
	f := frame(kindPiece, body)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for s.bytes > pieceBudget && !s.wclosed && !s.h.off.Load() {
		s.wcond.Wait() // SetServing(false) wakes it
	}
	if s.wclosed || s.h.off.Load() { // serving turned off while it waited: not sent
		return false
	}
	s.enqueue(f, true)
	return true
}

// enqueue queues f, a piece or a control frame. wmu held.
func (s *session) enqueue(f []byte, piece bool) {
	if s.wclosed {
		return
	}
	if s.bytes+len(f) > maxBacklog {
		s.wclosed, s.backlogged = true, true
		_ = s.conn.Close() // its reader then ends the session
		s.wcond.Broadcast()
		return
	}
	if piece {
		s.pending = append(s.pending, f)
	} else {
		s.control = append(s.control, f)
	}
	s.bytes += len(f)
	s.wcond.Broadcast()
}

func frame(kind byte, body []byte) []byte {
	f := make([]byte, 4+1+len(body))
	binary.BigEndian.PutUint32(f, uint32(1+len(body)))
	f[4] = kind
	copy(f[5:], body)
	return f
}

// write writes queued frames until the session closes.
func (s *session) write() {
	for {
		s.wmu.Lock()
		for len(s.control) == 0 && len(s.pending) == 0 && !s.wclosed {
			s.wcond.Wait()
		}
		var f []byte
		switch {
		case len(s.control) > 0:
			f = s.control[0]
			s.control[0] = nil
			s.control = s.control[1:]
		case len(s.pending) > 0:
			f = s.pending[0]
			s.pending[0] = nil
			s.pending = s.pending[1:]
		default:
			s.wmu.Unlock()
			return
		}
		s.wmu.Unlock()
		_, err := s.conn.Write(f)
		s.wmu.Lock()
		s.bytes -= len(f)
		if err != nil && !s.wclosed {
			s.werr = err
		}
		s.wcond.Broadcast()
		s.wmu.Unlock()
		if err != nil {
			_ = s.conn.Close()
			s.closeWrites()
			return
		}
	}
}

func (s *session) closeWrites() {
	s.wmu.Lock()
	s.wclosed = true
	s.control, s.pending, s.bytes = nil, nil, 0
	s.wcond.Broadcast()
	s.wmu.Unlock()
}

// Serve runs a session with peer over conn until either side ends it or
// ctx does: it serves the peer from the store and draws on it for every
// fetch. A second session with the same peer replaces the first, whose
// requests are taken back. It closes conn, and reports why the session
// ended: nil for the stream's end or ctx's, ErrStruckOut, ErrBacklog,
// ErrFrame, or the stream's error.
func (h *Hub) Serve(ctx context.Context, peer Peer, conn io.ReadWriteCloser) error {
	s := &session{h: h, peer: peer, conn: conn, gone: make(chan struct{}),
		inventory: map[content.ID]content.Blob{}, interested: map[content.ID]bool{},
		reqs: map[uint32]reqKey{}, byPiece: map[reqKey]uint32{},
		queued: map[uint32]bool{}}
	s.wcond = sync.NewCond(&s.wmu)
	s.ccond = sync.NewCond(&s.cmu)
	h.mu.Lock()
	if old := h.peers[peer]; old != nil {
		_ = old.conn.Close()
		for _, ft := range h.fetch {
			ft.f.RemovePeer(peer) // its requests went on the old stream
		}
	}
	h.peers[peer] = s
	h.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	written := make(chan struct{})
	go s.serve()
	go func() {
		defer close(written)
		s.write()
	}()
	// Snapshot and queue under put, as a bitfield is: a Withdraw is either
	// queued after these pages (so the peer drops the blob) or deletes it
	// before the snapshot. Apart from reading, so a store call holding put
	// (a piece being stored) doesn't hold the session's frames up too.
	go func() {
		h.put.Lock()
		defer h.put.Unlock()
		for _, page := range inventoryPages(h.cfg.Store.Blobs()) {
			s.send(kindInventory, page)
		}
	}()
	err := s.read()
	_ = conn.Close()
	close(s.gone)
	s.cmu.Lock()
	s.qclosed = true
	s.ccond.Broadcast()
	s.cmu.Unlock()
	s.closeWrites() // releases a server waiting on the piece budget
	<-written
	// The server isn't waited for: it may be in a store call, and once
	// that returns it finds the session closed and sends nothing.
	h.mu.Lock()
	struck := s.struck
	var msgs []out
	if s.live() {
		msgs = h.drop(s)
	}
	h.send(msgs) // under mu: frames go in the order of the changes they carry
	h.mu.Unlock()
	s.wmu.Lock()
	backlogged, werr := s.backlogged, s.werr
	s.wmu.Unlock()
	switch {
	case struck || errors.Is(err, ErrStruckOut):
		return ErrStruckOut
	case backlogged:
		return ErrBacklog
	case errors.Is(err, ErrFrame), errors.Is(err, ErrFlood):
		return err
	case ctx.Err() != nil:
		return nil
	case werr != nil: // a failed write closed the stream: that's why it ended
		return werr
	case errors.Is(err, io.EOF):
		return nil
	default:
		return err
	}
}

// out is a frame for a session, gathered under mu and queued (h.send)
// before mu is released, so frames go in the order of the changes they
// carry.
type out struct {
	s    *session
	kind byte
	body []byte
}

func (h *Hub) send(msgs []out) {
	for _, m := range msgs {
		m.s.send(m.kind, m.body)
	}
}

// read handles the peer's frames until the stream ends.
func (s *session) read() error {
	for {
		kind, body, err := readFrame(s.conn)
		if err != nil {
			return err
		}
		if err := s.handle(kind, body); err != nil {
			return err
		}
	}
}

func (s *session) handle(kind byte, body []byte) error {
	h := s.h
	switch kind {
	case kindInventory:
		inv, err := decodeInventory(body)
		if err != nil {
			return err
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if !s.live() {
			return nil
		}
		for _, b := range inv { // pages add to what's known
			if _, ok := s.inventory[b.ID]; ok || len(s.inventory) < maxInventory {
				s.inventory[b.ID] = b
			} else {
				s.capped = true
			}
		}
		for _, b := range inv {
			if ft := h.fetch[b.ID]; ft != nil && b == ft.blob {
				s.send(kindInterest, b.ID[:])
			}
		}
	case kindInterest:
		id, rest, err := decodeID(body)
		if err != nil || len(rest) != 0 {
			return ErrFrame
		}
		b, ok := h.blob(id)
		if !ok {
			return nil // not held: no bitfield
		}
		// Snapshot under the put lock, so no piece is stored (and its Have
		// queued) between the snapshot and queueing the bitfield, without
		// holding mu over the store scan.
		h.put.Lock()
		var bf *swarm.Bitfield
		if h.off.Load() { // not serving: nothing to ask us for
			n, _ := content.Pieces(b.Size, b.PieceSize)
			bf = swarm.NewBitfield(n)
		} else {
			bf = h.bitfield(b)
		}
		h.mu.Lock()
		if s.live() {
			s.interested[id] = true
			s.send(kindBitfield, append(id[:], bf.Encode()...))
		}
		h.mu.Unlock()
		h.put.Unlock()
	case kindBitfield:
		id, rest, err := decodeID(body)
		if err != nil {
			return ErrFrame
		}
		h.mu.Lock()
		listed, had := s.inventory[id]
		if had && s.live() {
			// An empty bitfield (a withdrawal, or serving off) takes the blob
			// out of what the peer is known to hold, until an inventory lists
			// it again.
			if n, err := content.Pieces(listed.Size, listed.PieceSize); err == nil {
				if bf, err := swarm.DecodeBitfield(rest, n); err == nil && bf.Count() == 0 {
					if len(s.inventory) >= maxInventory {
						s.capped = true // below the cap after this, but still holding unlisted blobs, perhaps
					}
					delete(s.inventory, id)
				}
			}
		}
		ft := h.fetch[id]
		if ft == nil || !s.live() {
			h.mu.Unlock()
			return nil // no longer fetching it
		}
		if had && listed != ft.blob {
			h.mu.Unlock()
			return nil // about the peer's description, not the one fetched (sent to all on a withdrawal)
		}
		bf, err := swarm.DecodeBitfield(rest, ft.f.Have().Len())
		if err != nil {
			h.mu.Unlock()
			if !had {
				// Unlisted (asked past its inventory's cap, or a withdrawal
				// sent to all): a wrong length is a description other than
				// the one fetched, not a bad frame.
				return nil
			}
			return ErrFrame
		}
		if ft.f.Unchanged(s.peer, bf) { // a repeat buys no whole-blob work under mu
			h.mu.Unlock()
			return nil
		}
		if err := ft.f.SetPeer(s.peer, bf); errors.Is(err, swarm.ErrStruckOut) {
			h.mu.Unlock()
			return ErrStruckOut
		}
		msgs := h.pump(ft)
		h.send(msgs) // under mu: frames go in the order of the changes they carry
		h.mu.Unlock()
	case kindHave:
		id, i, err := decodeHave(body)
		if err != nil {
			return err
		}
		h.mu.Lock()
		var msgs []out
		// Only news is scheduled: a pump can scan the whole blob, which a
		// stream of duplicate Haves mustn't buy.
		if ft := h.fetch[id]; ft != nil && s.live() && ft.f.PeerHas(s.peer, i) {
			msgs = h.pump(ft)
		}
		h.send(msgs) // under mu: frames go in the order of the changes they carry
		h.mu.Unlock()
	case kindRequest:
		req, id, i, err := decodeRequest(body)
		if err != nil {
			return err
		}
		s.cmu.Lock()
		if len(s.queue) >= h.cfg.MaxQueued {
			s.cmu.Unlock()
			return ErrFlood
		}
		s.queued[req] = true
		s.queue = append(s.queue, serveReq{req, id, i})
		s.ccond.Signal()
		s.cmu.Unlock()
	case kindCancel:
		req, err := decodeReq(body)
		if err != nil {
			return err
		}
		s.cmu.Lock()
		if s.queued[req] { // only a request still waiting can be withdrawn: its slot is freed now
			delete(s.queued, req)
			s.queue = slices.DeleteFunc(s.queue, func(q serveReq) bool { return q.req == req })
		}
		s.cmu.Unlock()
	case kindPiece:
		p, err := decodePiece(body)
		if err != nil {
			return err
		}
		return s.piece(p)
	case kindNotHave:
		req, err := decodeReq(body)
		if err != nil {
			return err
		}
		h.mu.Lock()
		var msgs []out
		struck := false
		if k, ok := s.reqs[req]; ok && s.live() {
			s.forget(req, k)
			if ft := h.fetch[k.id]; ft != nil {
				ft.f.NotHave(s.peer, k.i)
				struck = ft.f.StruckOut(s.peer)
				msgs = h.pump(ft)
			}
		}
		h.send(msgs) // under mu: frames go in the order of the changes they carry
		h.mu.Unlock()
		if struck {
			return ErrStruckOut
		}
	default:
		return ErrFrame
	}
	return nil
}

// forget drops our request req (for k) to s. mu held.
func (s *session) forget(req uint32, k reqKey) {
	delete(s.reqs, req)
	if s.byPiece[k] == req {
		delete(s.byPiece, k)
	}
}

// piece handles a piece the peer sent: verified against the blob's ID
// before it's kept, a failure a strike against the peer.
func (s *session) piece(p piece) error {
	h := s.h
	k := reqKey{p.id, p.i}
	h.mu.Lock()
	ft := h.fetch[p.id]
	h.mu.Unlock()
	if ft == nil {
		return nil // not fetching it (any more): unasked, or late
	}
	b := ft.blob
	ok := content.Verify(b.ID, b.Size, b.PieceSize, p.i, p.data, p.proof) == nil
	h.mu.Lock()
	// A good piece settles our outstanding request for it to this peer,
	// whatever ID it came with (so stale entries don't pile up), and a
	// newer retry for it is cancelled; a bad one settles only the request
	// it answers, if that's still outstanding (current).
	current := false
	var retry uint32
	hasRetry := false
	if rk, has := s.reqs[p.req]; has && rk == k {
		s.forget(p.req, k)
		current = s.live() // a replaced session's request is no longer the scheduler's
	}
	if req, has := s.byPiece[k]; has && ok {
		s.forget(req, k)
		retry, hasRetry = req, true
	}
	// Only a good piece we asked for counts as the peer's progress across
	// fetches (lastPiece): a replay of one we hold doesn't.
	settled := ok && (current || hasRetry)
	if hasRetry && s.live() {
		s.send(kindCancel, encodeReq(retry))
	}
	h.mu.Unlock()
	stored := false // newly held: only then does it go out as a Have
	if ok {
		h.put.Lock()
		// A fetch registered since with another description isn't this
		// reply's: it's neither stored nor counted. (Registering needs the
		// put lock, so none can be registered from here until it's stored.)
		h.mu.Lock()
		other := h.fetch[p.id]
		h.mu.Unlock()
		if other != nil && other.blob != b {
			h.put.Unlock()
			return nil
		}
		// Stored unless these very bytes already are, intact: a replay is a
		// no-op, but a verified piece replaces bad bytes, or good bytes
		// held with a bad proof.
		if old, err := h.cfg.Store.Get(b.ID, p.i); err != nil || !bytes.Equal(old, p.data) || !h.intact(b, p.i) {
			_, held := h.blob(b.ID)
			replaced := err == nil // a bad copy repaired: peers may have been refused it
			if err := h.cfg.Store.Put(b, p.i, p.data, p.proof); err != nil {
				// Our store failing isn't the peer's doing: the fetch
				// fails with it, the session goes on.
				h.put.Unlock()
				h.mu.Lock()
				if cur := h.fetch[p.id]; cur == ft { // not a fetch begun since, which may store it yet
					cur.finish(fmt.Errorf("transfer: storing piece %d: %w", p.i, err))
				}
				h.mu.Unlock()
				return nil
			}
			stored = true
			h.wake()
			h.setBad(b.ID, p.i, false)
			if replaced { // a cached tree may have been built from the bad copy
				h.trees.drop(b.ID)
			}
			h.shard(b.ID, p.i).Add(1)
			// Its first piece: peers learn of it by inventory. A repaired one
			// too: a peer we refused it to disowned it, and ignores our Have
			// until an inventory has it ask for a fresh bitfield.
			if !held || replaced {
				h.announce(b)
			}
		}
		h.put.Unlock()
	}
	h.mu.Lock()
	var msgs []out
	if stored {
		msgs = h.haves(p.id, p.i)
	}
	// The fetch may have been released, or released and begun again, or
	// this session replaced by its peer's next, while we verified and
	// stored: a good piece counts for the fetch running now whichever
	// session brought it, and only the fetch we asked for strikes a
	// failure.
	cur := h.fetch[p.id]
	if cur == nil || (cur != ft && (!ok || cur.blob != b)) {
		h.send(msgs) // under mu: frames go in the order of the changes they carry
		h.mu.Unlock()
		return nil
	}
	// Replaced since, or asked again (a tick expired the request and
	// reissued it while we verified): the request outstanding now isn't
	// the one this reply answers.
	_, reissued := s.byPiece[k]
	current = current && h.peers[s.peer] == s && !reissued
	if !ok && !current { // a late bad reply: strike, but the retry stands
		cur.f.Failed(s.peer)
		struck := cur.f.StruckOut(s.peer)
		if struck {
			s.struck = true
		}
		h.send(msgs) // under mu: frames go in the order of the changes they carry
		h.mu.Unlock()
		if struck {
			return ErrStruckOut
		}
		return nil
	}
	for _, q := range cur.f.Received(s.peer, p.i, len(p.data), ok) {
		if qs := h.peers[q]; qs != nil {
			if req, ok := qs.byPiece[k]; ok {
				qs.forget(req, k)
				msgs = append(msgs, out{qs, kindCancel, encodeReq(req)})
			}
		}
	}
	if settled { // after Received checked this fetch's overdue requests
		h.lastPiece[s.peer] = h.now()
	}
	// It also settles a retry this peer was asked while the piece was being
	// stored, on this session or (if it was replaced) its replacement: the
	// scheduler, keyed by peer, just dropped it.
	if ns := h.peers[s.peer]; ok && ns != nil {
		if req, has := ns.byPiece[k]; has {
			ns.forget(req, k)
			msgs = append(msgs, out{ns, kindCancel, encodeReq(req)})
		}
	}
	struck := cur.f.StruckOut(s.peer)
	if cur.f.Done() {
		cur.finish(nil)
	}
	msgs = append(msgs, h.pump(cur)...)
	if struck {
		s.struck = true
	}
	h.send(msgs) // under mu: frames go in the order of the changes they carry
	h.mu.Unlock()
	if struck {
		return ErrStruckOut
	}
	return nil
}

// haves is a Have for piece i of id to each peer interested in it. mu held.
func (h *Hub) haves(id content.ID, i uint32) []out {
	if h.off.Load() {
		return nil
	}
	var msgs []out
	for _, o := range h.peers {
		if o.interested[id] {
			msgs = append(msgs, out{o, kindHave, encodeHave(id, i)})
		}
	}
	return msgs
}

// Known is the blobs the peers' inventories list, by description (peers
// may describe one ID differently, and only the true one fetches), each
// with the peers listing it: what a blind mirror, which reads no
// announcements, learns to fetch from.
func (h *Hub) Known() map[content.Blob][]Peer {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[content.Blob][]Peer{}
	for p, s := range h.peers {
		for _, b := range s.inventory {
			out[b] = append(out[b], p)
		}
	}
	return out
}

// Advertise tells every peer the store now holds blob b (sealed here, say,
// rather than fetched), so a peer's fetch of it can ask us. Sessions begun
// later list it in their inventory anyway.
func (h *Hub) Advertise(b content.Blob) {
	h.put.Lock()
	h.badMu.Lock()
	h.nbad -= len(h.bad[b.ID]) // its pieces may have changed: check them again
	delete(h.bad, b.ID)
	h.badMu.Unlock()
	h.trees.drop(b.ID) // and rebuild, don't recall
	h.adverts.Add(1)   // last: a refusal that sees it sees the rest
	h.put.Unlock()
	h.announce(b)
}

// announce sends every peer an inventory naming b, after its first piece
// arrives.
func (h *Hub) announce(b content.Blob) {
	inv := encodeInventory([]content.Blob{b})
	h.mu.Lock()
	var msgs []out
	for _, s := range h.peers {
		msgs = append(msgs, out{s, kindInventory, inv})
	}
	h.send(msgs) // under mu: frames go in the order of the changes they carry
	h.mu.Unlock()
}

// pump runs ft's scheduler for every peer: the requests to send, and the
// cancellations of what it took back; a peer that struck out meanwhile is
// cut off. mu held; the caller queues the frames before releasing it.
func (h *Hub) pump(ft *fetch) []out {
	var msgs []out
	cancel := func(s *session) {
		for _, i := range ft.f.Cancels(s.peer) {
			k := reqKey{ft.blob.ID, i}
			if req, ok := s.byPiece[k]; ok {
				s.forget(req, k)
				msgs = append(msgs, out{s, kindCancel, encodeReq(req)})
			}
		}
	}
	for _, s := range h.peers {
		picks := ft.f.NextUpTo(s.peer, sessionRequests-len(s.reqs))
		cancel(s) // what expiry took back, before a retry takes its place
		if len(s.reqs) == 0 && len(picks) > 0 {
			// A busy spell begins: the peer's progress is measured from
			// now until it delivers, so one sending its first piece isn't
			// taken for stalled, and one that never does is, a window on.
			if now := h.now(); now.After(h.lastPiece[s.peer]) {
				h.lastPiece[s.peer] = now
			}
		}
		for _, i := range picks {
			k := reqKey{ft.blob.ID, i}
			if old, ok := s.byPiece[k]; ok { // stale: retire it first
				s.forget(old, k)
				msgs = append(msgs, out{s, kindCancel, encodeReq(old)})
			}
			req := s.next
			s.next++
			s.reqs[req] = k
			s.byPiece[k] = req
			msgs = append(msgs, out{s, kindRequest, encodeRequest(req, ft.blob.ID, i)})
		}
	}
	for _, s := range h.peers { // later peers' Next may have expired earlier ones'
		cancel(s)
		if ft.f.StruckOut(s.peer) && !s.struck {
			s.strikeOut()
		}
	}
	return msgs
}

// serve answers the peer's queued requests, in order, skipping withdrawn
// ones.
func (s *session) serve() {
	for {
		s.cmu.Lock()
		for len(s.queue) == 0 && !s.qclosed {
			s.ccond.Wait()
		}
		if s.qclosed {
			s.cmu.Unlock()
			return
		}
		r := s.queue[0]
		s.queue = s.queue[1:]
		delete(s.queued, r.req)
		s.cmu.Unlock()
		for { // until r is answered: sent, or refused
			wake := *s.h.offWake.Load() // before answer: serving turned off during it wakes the wait
			data, proof, ok := s.h.answer(s, r)
			if !ok {
				break // refused
			}
			frame := encodePiece(r.req, r.id, r.i, proof, data)
			// Paced in this goroutine, never the reader. Woken (serving off,
			// or a blob withdrawn) it's refused if serving is off, else looked
			// at again: the piece may be gone.
			if ok, charged := s.h.rate.take(len(frame), s.gone, wake); ok {
				if !s.h.off.Load() && s.sendPiece(frame) {
					if served := s.h.cfg.Served; served != nil {
						served(r.id)
					}
					break
				}
				s.h.rate.refund(charged) // taken, not sent: what it was charged back
			}
			select {
			case <-s.gone:
				return
			default:
			}
			if s.h.refuseOff(s, r) {
				break
			}
		}
	}
}

// answer is the piece r asks for, if it's servable; if not, it queues
// the refusal. The refusal is queued under the put lock, and only if no
// store of the piece (or Advertise) came after it was decided, so it can't follow the
// piece's Have, or a repair's inventory and the bitfield after it, onto
// the wire. Checking a piece is done outside the lock (unless stores keep
// moving its shard, when after a few tries it's done under it), and a
// piece known bad isn't checked at all: requests can't make us hash under
// it.
func (h *Hub) answer(s *session, r serveReq) ([]byte, []content.Hash, bool) {
	if h.off.Load() && h.refuseOff(s, r) { // not serving: refused, the store unread
		return nil, nil, false
	}
	sh := h.shard(r.id, r.i)
	for try := 0; ; try++ {
		locked := try >= 4 // stores keep coming: decide under the lock
		if locked {
			h.put.Lock()
		}
		gen, adv := sh.Load(), h.adverts.Load()
		bad := h.isBad(r.id, r.i)
		if !bad {
			if data, proof, ok := h.servable(r.id, r.i); ok {
				if locked {
					h.put.Unlock()
				}
				return data, proof, true
			}
			b, held := h.blob(r.id)
			bad = held && h.badCopy(b, r.i)
		}
		if !locked {
			h.put.Lock()
			if sh.Load() != gen || h.adverts.Load() != adv {
				h.put.Unlock()
				continue // stored meanwhile: decide again
			}
		}
		if bad {
			h.setBad(r.id, r.i, true)
		}
		s.send(kindNotHave, encodeReq(r.req))
		h.put.Unlock()
		return nil, nil, false
	}
}

// refuseOff refuses r if serving is off, reporting whether it did. The
// refusal is queued under put, as SetServing turns serving off and queues
// its empty bitfields: so it follows them onto the wire, and the peer's
// fetch reads it as for a piece retracted, no disown.
func (h *Hub) refuseOff(s *session, r serveReq) bool {
	h.put.Lock()
	defer h.put.Unlock()
	if !h.off.Load() {
		return false
	}
	s.send(kindNotHave, encodeReq(r.req))
	return true
}

// Withdraw stops offering blob id and runs del, which deletes it from the
// store: every peer is sent an empty bitfield first, under put, so the
// refusals an interested one's requests get after are read as for pieces
// retracted, not disowns, and the rest drop it from what they know this
// side holds (Known).
func (h *Hub) Withdraw(id content.ID, del func() error) error {
	h.put.Lock()
	defer h.put.Unlock()
	if b, held := h.blob(id); held {
		n, _ := content.Pieces(b.Size, b.PieceSize)
		empty := append(id[:], swarm.NewBitfield(n).Encode()...)
		h.mu.Lock()
		var msgs []out
		for _, s := range h.peers {
			msgs = append(msgs, out{s, kindBitfield, empty})
		}
		h.send(msgs) // under mu: frames go in the order of the changes they carry
		h.mu.Unlock()
	}
	err := del()
	if b, held := h.blob(id); err != nil && held && !h.off.Load() {
		h.announce(b) // still held: peers told it's gone learn it isn't (serving on again re-sends it otherwise)
	}
	wake := make(chan struct{})
	close(*h.offWake.Swap(&wake)) // sends waiting on the rate look again: this blob's are refused
	h.trees.drop(id)
	h.badMu.Lock()
	h.nbad -= len(h.bad[id])
	delete(h.bad, id)
	h.badMu.Unlock()
	return err
}

// servable returns piece i of blob id with its proof, if it's held: the
// proof stored with it, or the blob's tree's once the whole blob is held.
// The pair is verified before it's returned, so a piece changed in the
// store (or replaced between reading it and its proof) is refused rather
// than sent, which would make this peer look corrupt; a cached tree it
// fails against is dropped.
func (h *Hub) servable(id content.ID, i uint32) ([]byte, []content.Hash, bool) {
	b, ok := h.blob(id)
	if !ok {
		return nil, nil, false
	}
	data, err := h.cfg.Store.Get(id, i)
	if err != nil {
		return nil, nil, false
	}
	if proof, ok := h.cfg.Store.Proof(id, i); ok {
		if content.Verify(b.ID, b.Size, b.PieceSize, i, data, proof) == nil {
			return data, proof, true
		}
		return nil, nil, false
	}
	t := h.tree(b)
	if t == nil {
		return nil, nil, false
	}
	proof, err := t.Proof(i)
	if err != nil || content.Verify(b.ID, b.Size, b.PieceSize, i, data, proof) != nil {
		h.trees.drop(b.ID)
		return nil, nil, false
	}
	return data, proof, true
}

// tree is blob b's tree, from its stored pieces, if the store holds them
// all and they make b's ID; cached, and a failure remembered, with one
// rebuild at a time, so requests can't make us rebuild trees without
// bound.
func (h *Hub) tree(b content.Blob) *content.Tree {
	if t, known := h.trees.get(b.ID); known {
		return t
	}
	h.build.Lock()
	defer h.build.Unlock()
	if t, known := h.trees.get(b.ID); known {
		return t
	}
	gen := h.trees.generation() // a drop while we read means our result is stale
	n, err := content.Pieces(b.Size, b.PieceSize)
	if err != nil {
		return nil
	}
	var leaves []content.Hash // grows with what's stored: a sparse blob is cheap to refuse
	for i := range n {
		p, err := h.cfg.Store.Get(b.ID, i)
		if err != nil {
			return nil // not whole yet: not remembered as bad
		}
		leaves = append(leaves, content.LeafHash(p))
	}
	t := content.NewTree(leaves)
	if content.BlobID(t.Root(), b.Size, b.PieceSize) != b.ID {
		h.trees.put(b.ID, nil, gen)
		return nil
	}
	h.trees.put(b.ID, t, gen)
	return t
}

// blob is the store's description of blob id, if it holds any of it.
func (h *Hub) blob(id content.ID) (content.Blob, bool) { return h.cfg.Store.Info(id) }

// intact reports whether piece i of b is stored, and verifies against its
// stored proof if it has one.
func (h *Hub) intact(b content.Blob, i uint32) bool {
	if !h.cfg.Store.Has(b.ID, i) {
		return false
	}
	proof, ok := h.cfg.Store.Proof(b.ID, i)
	if !ok {
		return true
	}
	data, err := h.cfg.Store.Get(b.ID, i)
	return err == nil && content.Verify(b.ID, b.Size, b.PieceSize, i, data, proof) == nil
}

// badCopy reports whether piece i of b is stored but fails its stored
// proof.
func (h *Hub) badCopy(b content.Blob, i uint32) bool {
	return h.cfg.Store.Has(b.ID, i) && !h.intact(b, i)
}

// Damaged reports whether any held piece of blob id is known bad (its
// stored proof failed when served or resumed): held whole by count, it
// still needs fetching, which replaces those pieces.
func (h *Hub) Damaged(id content.ID) bool {
	h.badMu.Lock()
	defer h.badMu.Unlock()
	return len(h.bad[id]) > 0
}

// isBad reports whether piece i of id is known bad.
func (h *Hub) isBad(id content.ID, i uint32) bool {
	h.badMu.Lock()
	defer h.badMu.Unlock()
	return h.bad[id][i]
}

// setBad records whether piece i of id is known bad.
func (h *Hub) setBad(id content.ID, i uint32, bad bool) {
	h.badMu.Lock()
	defer h.badMu.Unlock()
	m := h.bad[id]
	switch {
	case bad && !m[i] && h.nbad < maxBad:
		if m == nil {
			m = map[uint32]bool{}
			h.bad[id] = m
		}
		m[i] = true
		h.nbad++
	case !bad && m[i]:
		delete(m, i)
		h.nbad--
		if len(m) == 0 {
			delete(h.bad, id)
		}
	}
}

// bitfield is the pieces of b the store holds, less those known bad.
// It costs what's stored, not the blob's size (Store.Pieces). put held.
func (h *Hub) bitfield(b content.Blob) *swarm.Bitfield {
	n, _ := content.Pieces(b.Size, b.PieceSize)
	bf := swarm.NewBitfield(n)
	for _, i := range h.cfg.Store.Pieces(b.ID) {
		if i < n {
			bf.Set(i)
		}
	}
	h.badMu.Lock()
	for i := range h.bad[b.ID] {
		if i < n {
			bf.Clear(i)
		}
	}
	h.badMu.Unlock()
	return bf
}

// Fetch fetches blob b into the store from the peers holding it, until it's
// whole or ctx ends; every piece is verified against b's ID before it's
// kept. Fetches of the same blob share one.
func (h *Hub) Fetch(ctx context.Context, b content.Blob) error {
	n, err := content.Pieces(b.Size, b.PieceSize)
	if err != nil {
		return err
	}
	h.mu.Lock()
	ft := h.fetch[b.ID]
	if ft == nil {
		// Resume from the pieces held, each checked against its stored
		// proof: a bad one is fetched again (and replaced). A piece with no
		// proof was sealed here, and is taken as it is. The store is read
		// outside mu but under the put lock, held until the fetch is
		// registered: a reply to a just-released fetch is stored either
		// before the scan (and seen) or after (and counted by this fetch).
		h.mu.Unlock()
		h.put.Lock()
		// A description the store holds otherwise is refused before the
		// scan, which would otherwise mark valid pieces bad.
		if sb, held := h.blob(b.ID); held && sb != b {
			h.put.Unlock()
			return fmt.Errorf("%w: %x", ErrConflict, b.ID[:8])
		}
		have := swarm.NewBitfield(n)
		for i := range n {
			if h.intact(b, i) {
				have.Set(i)
			} else if h.cfg.Store.Has(b.ID, i) {
				h.setBad(b.ID, i, true)
			}
		}
		h.mu.Lock()
		ft = h.fetch[b.ID] // another Fetch may have begun it meanwhile
		if ft == nil {
			if ft, err = h.newFetch(b, n, have); err != nil {
				h.mu.Unlock()
				h.put.Unlock()
				return err
			}
		}
		h.put.Unlock()
	}
	if ft.blob != b {
		h.mu.Unlock()
		return fmt.Errorf("%w: %x", ErrConflict, b.ID[:8])
	}
	ft.waiters++
	var msgs []out
	for _, s := range h.peers {
		// A peer whose inventory filled the cap may hold blobs we didn't
		// keep: ask it anyway; it answers only if it holds this one.
		if ib, ok := s.inventory[b.ID]; ok && ib == b || !ok && (s.capped || len(s.inventory) >= maxInventory) {
			msgs = append(msgs, out{s, kindInterest, b.ID[:]})
		}
	}
	h.send(msgs) // under mu: frames go in the order of the changes they carry
	h.mu.Unlock()
	defer h.release(ft)
	tick := time.NewTicker(h.cfg.Tick)
	defer tick.Stop()
	for {
		select {
		case <-ft.done:
			if ft.err != nil {
				return ft.err
			}
			// Pieces counted may have been deleted since (Store.Delete):
			// the blob is whole only if the store still says so.
			for i := range n {
				if !h.cfg.Store.Has(b.ID, i) {
					return fmt.Errorf("%w: piece %d", ErrDeleted, i)
				}
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			h.mu.Lock()
			msgs := h.pump(ft)
			h.send(msgs) // under mu: frames go in the order of the changes they carry
			h.mu.Unlock()
		}
	}
}

// now is the swarm's clock (Config.Swarm.Now), so a session's last piece
// is timed as its fetches' requests are.
func (h *Hub) now() time.Time {
	if h.cfg.Swarm.Now != nil {
		return h.cfg.Swarm.Now()
	}
	return time.Now()
}

// newFetch begins fetching b, holding the pieces in have. mu held.
func (h *Hub) newFetch(b content.Blob, n uint32, have *swarm.Bitfield) (*fetch, error) {
	cfg := h.cfg.Swarm
	cfg.PieceSize = b.PieceSize
	f, err := swarm.NewFetch[Peer](n, have, cfg)
	if err != nil {
		return nil, err
	}
	// A peer serves every blob's requests from one queue: other fetches'
	// requests are ahead of this one's, and their pieces show it isn't
	// stalled. Called from f's methods, under mu like them.
	f.Share(func(p Peer) (int64, uint32) {
		s := h.peers[p]
		if s == nil {
			return 0, 0
		}
		var n int64
		var largest uint32
		for _, k := range s.reqs {
			if k.id != b.ID {
				if o := h.fetch[k.id]; o != nil {
					n += int64(o.blob.PieceSize)
					largest = max(largest, o.blob.PieceSize)
				}
			}
		}
		return n, largest
	}, func(p Peer) time.Time { return h.lastPiece[p] })
	ft := &fetch{blob: b, f: f, done: make(chan struct{})}
	if f.Done() {
		ft.finish(nil)
	}
	h.fetch[b.ID] = ft
	return ft, nil
}

// release ends a waiter on ft; the last withdraws the fetch, cancelling
// its requests.
func (h *Hub) release(ft *fetch) {
	h.mu.Lock()
	ft.waiters--
	if ft.waiters > 0 || h.fetch[ft.blob.ID] != ft {
		h.mu.Unlock()
		return
	}
	delete(h.fetch, ft.blob.ID)
	var msgs []out
	for _, s := range h.peers {
		for req, k := range s.reqs {
			if k.id == ft.blob.ID {
				s.forget(req, k)
				msgs = append(msgs, out{s, kindCancel, encodeReq(req)})
			}
		}
	}
	h.send(msgs) // under mu: frames go in the order of the changes they carry
	h.mu.Unlock()
}

// wake tells Wait's callers a piece was stored.
func (h *Hub) wake() {
	h.progress.Add(1)
	h.storedMu.Lock()
	if h.stored != nil {
		close(h.stored)
		h.stored = nil
	}
	h.storedMu.Unlock()
}

// Verified returns piece i of blob b as stored, verified against b's ID
// (with its stored proof, or the blob's tree once whole, as a piece is
// before it's served), or false if it isn't held so, or the store
// describes the blob otherwise than b. The bytes returned are the ones
// verified: a caller decrypting them reads what the ID commits to.
func (h *Hub) Verified(b content.Blob, i uint32) ([]byte, bool) {
	if held, ok := h.blob(b.ID); !ok || held != b {
		return nil, false
	}
	data, _, ok := h.servable(b.ID, i)
	return data, ok
}

// Progress counts the fetched pieces stored, ever: a fetch's caller can
// tell from it whether its peers are bringing anything.
func (h *Hub) Progress() uint64 { return h.progress.Load() }

// Wait returns once the store holds piece i of blob b intact (verifying
// against its stored proof, if it has one: a corrupt copy a resumed fetch
// is replacing doesn't count), fetched or put there otherwise before Wait
// looks, or ctx ends.
func (h *Hub) Wait(ctx context.Context, b content.Blob, i uint32) error {
	for {
		h.storedMu.Lock()
		if h.stored == nil {
			h.stored = make(chan struct{})
		}
		stored := h.stored // taken before looking, so a store after can't be missed
		h.storedMu.Unlock()
		if h.intact(b, i) {
			return nil
		}
		select {
		case <-stored:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// SetPlayhead streams blob id's fetch from piece i (swarm.Fetch.SetPlayhead).
func (h *Hub) SetPlayhead(id content.ID, i uint32) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ft := h.fetch[id]; ft != nil {
		ft.f.SetPlayhead(i)
	}
}

// treeCache keeps the most recently used blobs' trees, and remembers blobs
// whose stored pieces don't make their ID.
type treeCache struct {
	mu    sync.Mutex
	max   int
	trees map[content.ID]*content.Tree
	bad   map[content.ID]bool
	order []content.ID // least recently used first
	gen   uint64       // drops so far: a rebuild begun before one isn't cached
}

// generation is the count of drops so far, for put.
func (c *treeCache) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// get returns id's tree, and whether it's known (nil if known bad).
func (c *treeCache) get(id content.ID) (*content.Tree, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bad[id] {
		return nil, true
	}
	t := c.trees[id]
	if t != nil {
		c.touch(id)
	}
	return t, t != nil
}

// put caches id's tree, or remembers it bad for nil, unless a drop came
// after generation gen: the pieces it was built from may have changed.
func (c *treeCache) put(id content.ID, t *content.Tree, gen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return
	}
	if t == nil {
		if len(c.bad) >= c.max {
			clear(c.bad)
		}
		c.bad[id] = true
		return
	}
	if _, ok := c.trees[id]; !ok && len(c.trees) >= c.max {
		delete(c.trees, c.order[0])
		c.order = c.order[1:]
	}
	c.trees[id] = t
	c.touch(id)
}

// drop forgets id's tree, or that it was bad, so the next use rebuilds it.
func (c *treeCache) drop(id content.ID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	delete(c.bad, id)
	if _, ok := c.trees[id]; !ok {
		return
	}
	delete(c.trees, id)
	for k, o := range c.order {
		if o == id {
			c.order = append(c.order[:k], c.order[k+1:]...)
			break
		}
	}
}

func (c *treeCache) touch(id content.ID) {
	for k, o := range c.order {
		if o == id {
			c.order = append(c.order[:k], c.order[k+1:]...)
			break
		}
	}
	c.order = append(c.order, id)
}
