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
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/swarm"
)

// Peer is a member's identity, authenticated by the caller.
type Peer = keys.PublicKey

// ErrStruckOut means a session ended because its peer struck out of a
// fetch (pieces failing verification, or stalls).
var ErrStruckOut = errors.New("transfer: peer struck out")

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
	// MaxQueued bounds the requests a peer may have waiting to be served;
	// past it, a request is answered NotHave (64).
	MaxQueued int
	// TreeCache is how many blobs' trees are kept for serving (16).
	TreeCache int
}

// Hub serves and fetches blobs over its peers' sessions.
type Hub struct {
	cfg   Config
	mu    sync.Mutex
	peers map[Peer]*session
	fetch map[content.ID]*fetch
	trees treeCache
}

// New returns a Hub.
func New(cfg Config) *Hub {
	if cfg.Tick == 0 {
		cfg.Tick = 500 * time.Millisecond
	}
	if cfg.MaxQueued == 0 {
		cfg.MaxQueued = 64
	}
	if cfg.TreeCache == 0 {
		cfg.TreeCache = 16
	}
	return &Hub{cfg: cfg, peers: map[Peer]*session{}, fetch: map[content.ID]*fetch{},
		trees: treeCache{max: cfg.TreeCache, trees: map[content.ID]*content.Tree{}}}
}

// fetch is a blob being fetched; mu (the Hub's) held for its fields.
type fetch struct {
	blob    content.Blob
	f       *swarm.Fetch[Peer]
	waiters int
	done    chan struct{}
}

// session is one peer's stream; mu (the Hub's) held for the maps.
type session struct {
	h    *Hub
	peer Peer
	conn io.ReadWriteCloser
	// Frames to write, by the writer goroutine, so a reader never blocks
	// on a write (both sides' readers writing at once would deadlock).
	wmu     sync.Mutex
	wcond   *sync.Cond
	pending [][]byte
	wclosed bool

	inventory  map[content.ID]content.Blob // what the peer holds
	interested map[content.ID]bool         // blobs it asked us for (Have goes to it)
	next       uint32                      // our next request ID
	reqs       map[uint32]reqKey           // our requests outstanding to it
	byPiece    map[reqKey]uint32

	queue     chan serveReq
	cmu       sync.Mutex
	cancelled map[uint32]bool // its requests it withdrew, not yet served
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

// out is a frame to send to a session, gathered under mu and sent after.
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

// maxPending bounds the frames waiting to be written to a peer: one that
// doesn't read them is cut off rather than held in memory without bound.
const maxPending = 4096

// send queues a frame for the writer.
func (s *session) send(kind byte, body []byte) {
	f := make([]byte, 4+1+len(body))
	binary.BigEndian.PutUint32(f, uint32(1+len(body)))
	f[4] = kind
	copy(f[5:], body)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.wclosed {
		return
	}
	if len(s.pending) >= maxPending {
		s.wclosed = true
		_ = s.conn.Close() // its reader then ends the session
		s.wcond.Broadcast()
		return
	}
	s.pending = append(s.pending, f)
	s.wcond.Signal()
}

// write writes queued frames until the session closes.
func (s *session) write() {
	for {
		s.wmu.Lock()
		for len(s.pending) == 0 && !s.wclosed {
			s.wcond.Wait()
		}
		if len(s.pending) == 0 {
			s.wmu.Unlock()
			return
		}
		f := s.pending[0]
		s.pending[0] = nil
		s.pending = s.pending[1:]
		s.wmu.Unlock()
		if _, err := s.conn.Write(f); err != nil {
			_ = s.conn.Close()
			s.closeWrites()
			return
		}
	}
}

func (s *session) closeWrites() {
	s.wmu.Lock()
	s.wclosed = true
	s.pending = nil
	s.wcond.Broadcast()
	s.wmu.Unlock()
}

// Serve runs a session with peer over conn until either side ends it or
// ctx does: it serves the peer from the store and draws on it for every
// fetch. A second session with the same peer replaces the first. It
// closes conn.
func (h *Hub) Serve(ctx context.Context, peer Peer, conn io.ReadWriteCloser) error {
	s := &session{h: h, peer: peer, conn: conn, inventory: map[content.ID]content.Blob{},
		interested: map[content.ID]bool{}, reqs: map[uint32]reqKey{}, byPiece: map[reqKey]uint32{},
		queue: make(chan serveReq, h.cfg.MaxQueued), cancelled: map[uint32]bool{}}
	s.wcond = sync.NewCond(&s.wmu)
	h.mu.Lock()
	if old := h.peers[peer]; old != nil {
		_ = old.conn.Close()
	}
	h.peers[peer] = s
	h.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	served, written := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(served)
		s.serve()
	}()
	go func() {
		defer close(written)
		s.write()
	}()
	s.send(kindInventory, encodeInventory(h.cfg.Store.Blobs()))
	err := s.read()
	_ = conn.Close()
	close(s.queue)
	<-served
	s.closeWrites()
	<-written
	h.mu.Lock()
	var msgs []out
	if h.peers[peer] == s {
		delete(h.peers, peer)
		for _, ft := range h.fetch {
			ft.f.RemovePeer(peer)
			msgs = append(msgs, h.pump(ft)...)
		}
	}
	h.mu.Unlock()
	h.send(msgs)
	if errors.Is(err, io.EOF) || ctx.Err() != nil {
		return nil
	}
	return err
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
		s.inventory = map[content.ID]content.Blob{}
		for _, b := range inv {
			s.inventory[b.ID] = b
		}
		var msgs []out
		for id, ft := range h.fetch {
			if b, ok := s.inventory[id]; ok && b == ft.blob {
				msgs = append(msgs, out{s, kindInterest, id[:]})
			}
		}
		h.mu.Unlock()
		h.send(msgs)
	case kindInterest:
		id, rest, err := decodeID(body)
		if err != nil || len(rest) != 0 {
			return ErrFrame
		}
		b, ok := h.blob(id)
		if !ok {
			return nil // not held: no bitfield
		}
		h.mu.Lock()
		s.interested[id] = true
		h.mu.Unlock()
		s.send(kindBitfield, append(id[:], h.bitfield(b).Encode()...))
	case kindBitfield:
		id, rest, err := decodeID(body)
		if err != nil {
			return ErrFrame
		}
		h.mu.Lock()
		ft := h.fetch[id]
		if ft == nil {
			h.mu.Unlock()
			return nil // no longer fetching it
		}
		bf, err := swarm.DecodeBitfield(rest, ft.f.Have().Len())
		if err != nil {
			h.mu.Unlock()
			return ErrFrame
		}
		if err := ft.f.SetPeer(s.peer, bf); errors.Is(err, swarm.ErrStruckOut) {
			h.mu.Unlock()
			return ErrStruckOut
		}
		msgs := h.pump(ft)
		h.mu.Unlock()
		h.send(msgs)
	case kindHave:
		id, i, err := decodeHave(body)
		if err != nil {
			return err
		}
		h.mu.Lock()
		var msgs []out
		if ft := h.fetch[id]; ft != nil {
			ft.f.PeerHas(s.peer, i)
			msgs = h.pump(ft)
		}
		h.mu.Unlock()
		h.send(msgs)
	case kindRequest:
		req, id, i, err := decodeRequest(body)
		if err != nil {
			return err
		}
		select {
		case s.queue <- serveReq{req, id, i}:
		default:
			s.send(kindNotHave, encodeReq(req)) // too many waiting
		}
	case kindCancel:
		req, err := decodeReq(body)
		if err != nil {
			return err
		}
		s.cmu.Lock()
		if len(s.cancelled) < 4*h.cfg.MaxQueued { // bounded: stale ones are harmless
			s.cancelled[req] = true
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
		if k, ok := s.reqs[req]; ok {
			s.forget(req, k)
			if ft := h.fetch[k.id]; ft != nil {
				ft.f.NotHave(s.peer, k.i)
				msgs = h.pump(ft)
			}
		}
		h.mu.Unlock()
		h.send(msgs)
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
	h.mu.Lock()
	k := reqKey{p.id, p.i}
	if q, ok := s.byPiece[k]; ok && q == p.req {
		s.forget(p.req, k)
	} else if rk, ok := s.reqs[p.req]; ok && rk == k {
		s.forget(p.req, k) // answered after a retry was asked: still ours
	}
	ft := h.fetch[p.id]
	h.mu.Unlock()
	if ft == nil {
		return nil // not fetching it (any more): unasked, or late
	}
	b := ft.blob
	ok := content.Verify(b.ID, b.Size, b.PieceSize, p.i, p.data, p.proof) == nil
	if ok && !h.cfg.Store.Has(b.ID, p.i) {
		_, held := h.blob(b.ID)
		first := !held // its first piece: peers learn of it by inventory
		if err := h.cfg.Store.Put(b, p.i, p.data, p.proof); err != nil {
			return err
		}
		if first {
			h.announce()
		}
	}
	h.mu.Lock()
	var msgs []out
	cancel := ft.f.Received(s.peer, p.i, len(p.data), ok)
	for _, q := range cancel {
		if qs := h.peers[q]; qs != nil {
			if req, ok := qs.byPiece[k]; ok {
				qs.forget(req, k)
				msgs = append(msgs, out{qs, kindCancel, encodeReq(req)})
			}
		}
	}
	if ok {
		for _, o := range h.peers {
			if o.interested[p.id] {
				msgs = append(msgs, out{o, kindHave, encodeHave(p.id, p.i)})
			}
		}
	}
	struck := ft.f.StruckOut(s.peer)
	if ft.f.Done() {
		select {
		case <-ft.done:
		default:
			close(ft.done)
		}
	}
	msgs = append(msgs, h.pump(ft)...)
	h.mu.Unlock()
	h.send(msgs)
	if struck {
		return ErrStruckOut
	}
	return nil
}

// announce sends every peer the inventory, after a blob's first piece
// arrives.
func (h *Hub) announce() {
	inv := encodeInventory(h.cfg.Store.Blobs())
	h.mu.Lock()
	var msgs []out
	for _, s := range h.peers {
		msgs = append(msgs, out{s, kindInventory, inv})
	}
	h.mu.Unlock()
	h.send(msgs)
}

// pump runs ft's scheduler for every peer: the requests to send, and the
// cancellations of what it took back. mu held; the frames are sent after.
func (h *Hub) pump(ft *fetch) []out {
	var msgs []out
	for _, s := range h.peers {
		for _, i := range ft.f.Next(s.peer) {
			req := s.next
			s.next++
			k := reqKey{ft.blob.ID, i}
			s.reqs[req] = k
			s.byPiece[k] = req
			msgs = append(msgs, out{s, kindRequest, encodeRequest(req, ft.blob.ID, i)})
		}
	}
	for _, s := range h.peers { // after every Next: any may expire any peer's
		for _, i := range ft.f.Cancels(s.peer) {
			k := reqKey{ft.blob.ID, i}
			if req, ok := s.byPiece[k]; ok {
				s.forget(req, k)
				msgs = append(msgs, out{s, kindCancel, encodeReq(req)})
			}
		}
	}
	return msgs
}

// serve answers the peer's queued requests, in order, skipping withdrawn
// ones.
func (s *session) serve() {
	for r := range s.queue {
		s.cmu.Lock()
		cancelled := s.cancelled[r.req]
		delete(s.cancelled, r.req)
		s.cmu.Unlock()
		if cancelled {
			continue
		}
		data, proof, ok := s.h.servable(r.id, r.i)
		if !ok {
			s.send(kindNotHave, encodeReq(r.req))
			continue
		}
		s.send(kindPiece, encodePiece(r.req, r.id, r.i, proof, data))
	}
}

// servable returns piece i of blob id with its proof, if it's held: the
// proof stored with it, or the blob's tree's once the whole blob is held.
func (h *Hub) servable(id content.ID, i uint32) ([]byte, []content.Hash, bool) {
	data, err := h.cfg.Store.Get(id, i)
	if err != nil {
		return nil, nil, false
	}
	if proof, ok := h.cfg.Store.Proof(id, i); ok {
		return data, proof, true
	}
	b, ok := h.blob(id)
	if !ok {
		return nil, nil, false
	}
	t := h.tree(b)
	if t == nil {
		return nil, nil, false
	}
	proof, err := t.Proof(i)
	if err != nil {
		return nil, nil, false
	}
	return data, proof, true
}

// tree is blob b's tree, from its stored pieces, if the store holds them
// all and they make b's ID; cached.
func (h *Hub) tree(b content.Blob) *content.Tree {
	if t := h.trees.get(b.ID); t != nil {
		return t
	}
	n, err := content.Pieces(b.Size, b.PieceSize)
	if err != nil {
		return nil
	}
	leaves := make([]content.Hash, 0, n)
	for i := range n {
		p, err := h.cfg.Store.Get(b.ID, i)
		if err != nil {
			return nil
		}
		leaves = append(leaves, content.LeafHash(p))
	}
	t := content.NewTree(leaves)
	if content.BlobID(t.Root(), b.Size, b.PieceSize) != b.ID {
		return nil
	}
	h.trees.put(b.ID, t)
	return t
}

// blob is the store's description of blob id, if it holds any of it.
func (h *Hub) blob(id content.ID) (content.Blob, bool) {
	for _, b := range h.cfg.Store.Blobs() {
		if b.ID == id {
			return b, true
		}
	}
	return content.Blob{}, false
}

// bitfield is the pieces of b the store holds.
func (h *Hub) bitfield(b content.Blob) *swarm.Bitfield {
	n, _ := content.Pieces(b.Size, b.PieceSize)
	bf := swarm.NewBitfield(n)
	for i := range n {
		if h.cfg.Store.Has(b.ID, i) {
			bf.Set(i)
		}
	}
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
		have := swarm.NewBitfield(n)
		for i := range n {
			if h.cfg.Store.Has(b.ID, i) {
				have.Set(i)
			}
		}
		cfg := h.cfg.Swarm
		cfg.PieceSize = b.PieceSize
		f, err := swarm.NewFetch[Peer](n, have, cfg)
		if err != nil {
			h.mu.Unlock()
			return err
		}
		ft = &fetch{blob: b, f: f, done: make(chan struct{})}
		if f.Done() {
			close(ft.done)
		}
		h.fetch[b.ID] = ft
	}
	ft.waiters++
	var msgs []out
	for _, s := range h.peers {
		if ib, ok := s.inventory[b.ID]; ok && ib == b {
			msgs = append(msgs, out{s, kindInterest, b.ID[:]})
		}
	}
	h.mu.Unlock()
	h.send(msgs)
	defer h.release(ft)
	tick := time.NewTicker(h.cfg.Tick)
	defer tick.Stop()
	for {
		select {
		case <-ft.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			h.mu.Lock()
			msgs := h.pump(ft)
			h.mu.Unlock()
			h.send(msgs)
		}
	}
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
	h.mu.Unlock()
	h.send(msgs)
}

// SetPlayhead streams blob id's fetch from piece i (swarm.Fetch.SetPlayhead).
func (h *Hub) SetPlayhead(id content.ID, i uint32) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ft := h.fetch[id]; ft != nil {
		ft.f.SetPlayhead(i)
	}
}

// treeCache keeps the most recently used blobs' trees.
type treeCache struct {
	mu    sync.Mutex
	max   int
	trees map[content.ID]*content.Tree
	order []content.ID // least recently used first
}

func (c *treeCache) get(id content.ID) *content.Tree {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.trees[id]
	if t != nil {
		c.touch(id)
	}
	return t
}

func (c *treeCache) put(id content.ID, t *content.Tree) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.trees[id]; !ok && len(c.trees) >= c.max {
		delete(c.trees, c.order[0])
		c.order = c.order[1:]
	}
	c.trees[id] = t
	c.touch(id)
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
