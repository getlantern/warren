package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/swarm"
)

func peer(b byte) Peer { return keys.IdentityFromSeed([32]byte{b}).Public() }

func data(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func hub(store content.Store, cfg Config) *Hub {
	cfg.Store = store
	if cfg.Tick == 0 {
		cfg.Tick = 20 * time.Millisecond
	}
	return New(cfg)
}

// link runs a session between a (as pa) and b (as pb) over a pipe until
// ctx ends; the returned channels carry each side's Serve result.
func link(ctx context.Context, a *Hub, pa Peer, b *Hub, pb Peer) (chan error, chan error) {
	ca, cb := net.Pipe()
	ea, eb := make(chan error, 1), make(chan error, 1)
	go func() { ea <- a.Serve(ctx, pb, ca) }()
	go func() { eb <- b.Serve(ctx, pa, cb) }()
	return ea, eb
}

// sealed seals data into a new store, returning the store and the blob.
func sealed(t testing.TB, d []byte) (*content.MemStore, *content.Sealed) {
	t.Helper()
	store := content.NewMemStore()
	s, err := content.SealTo(store, bytes.NewReader(d), content.MinPieceSize)
	if err != nil {
		t.Fatal(err)
	}
	return store, s
}

func blobOf(s *content.Sealed) content.Blob {
	return content.Blob{ID: s.ID, Size: s.Size, PieceSize: s.PieceSize}
}

func readBack(t testing.TB, store content.Store, s *content.Sealed) []byte {
	t.Helper()
	var got bytes.Buffer
	if err := content.Read(store, s.Announce(nil), &got); err != nil {
		t.Fatal(err)
	}
	return got.Bytes()
}

// TestFetchFromOne: a blob is fetched whole from a peer that sealed it
// (served by its tree), and reads back.
func TestFetchFromOne(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := data(t, 5*content.MinPieceSize+3)
	seedStore, s := sealed(t, d)
	seed, me := hub(seedStore, Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, blobOf(s)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack(t, me.cfg.Store, s), d) {
		t.Fatal("fetched blob differs")
	}
}

// TestFetchFromPartials: two peers each holding half (put with the proofs
// they'd have fetched them with) together serve the whole.
func TestFetchFromPartials(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := data(t, 8*content.MinPieceSize)
	full, s := sealed(t, d)
	even, odd := content.NewMemStore(), content.NewMemStore()
	b := blobOf(s)
	for i := range uint32(8) {
		p, _ := full.Get(s.ID, i)
		proof, _ := s.Tree.Proof(i)
		dst := even
		if i%2 == 1 {
			dst = odd
		}
		if err := dst.Put(b, i, p, proof); err != nil {
			t.Fatal(err)
		}
	}
	he, ho, me := hub(even, Config{}), hub(odd, Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, he, peer(1), me, peer(3))
	link(ctx, ho, peer(2), me, peer(3))
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack(t, me.cfg.Store, s), d) {
		t.Fatal("fetched blob differs")
	}
}

// TestRelay: a peer serves what it fetched on to another, with the proofs
// it stored.
func TestRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := data(t, 4*content.MinPieceSize)
	seedStore, s := sealed(t, d)
	seed, mid, end := hub(seedStore, Config{}), hub(content.NewMemStore(), Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, seed, peer(1), mid, peer(2))
	if err := mid.Fetch(ctx, blobOf(s)); err != nil {
		t.Fatal(err)
	}
	link(ctx, mid, peer(2), end, peer(3))
	if err := end.Fetch(ctx, blobOf(s)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack(t, end.cfg.Store, s), d) {
		t.Fatal("relayed blob differs")
	}
}

// raw is a scripted peer speaking the protocol by hand.
type raw struct {
	t    testing.TB
	conn net.Conn
}

func (r *raw) send(kind byte, body []byte) {
	if err := writeFrame(r.conn, kind, body); err != nil {
		r.t.Logf("raw send: %v", err)
	}
}

// rawPeer links h (as hp) with a scripted peer, which advertises blob b
// whole and answers each frame with answer.
func rawPeer(ctx context.Context, t *testing.T, h *Hub, hp Peer, rp Peer, b content.Blob, answer func(r *raw, kind byte, body []byte)) chan error {
	ca, cb := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, rp, ca) }()
	r := &raw{t: t, conn: cb}
	exited := make(chan struct{})
	t.Cleanup(func() { // its goroutine doesn't outlive the test
		_ = cb.Close()
		<-exited
	})
	go func() {
		defer close(exited)
		defer cb.Close()
		r.send(kindInventory, encodeInventory([]content.Blob{b}))
		for {
			kind, body, err := readFrame(cb)
			if err != nil {
				return
			}
			if kind == kindInterest {
				n, _ := content.Pieces(b.Size, b.PieceSize)
				bf := swarm.NewBitfield(n)
				for i := range n {
					bf.Set(i)
				}
				r.send(kindBitfield, append(b.ID[:], bf.Encode()...))
				continue
			}
			answer(r, kind, body)
		}
	}()
	_ = hp
	return done
}

// TestCorruptPeerStruckOut: a peer answering with corrupt pieces strikes
// out and is disconnected; the fetch completes from an honest one.
func TestCorruptPeerStruckOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := data(t, 6*content.MinPieceSize)
	seedStore, s := sealed(t, d)
	b := blobOf(s)
	me := hub(content.NewMemStore(), Config{})
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	bad := rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		if kind == kindRequest {
			req, id, i, _ := decodeRequest(body)
			n := content.PieceLen(b.Size, b.PieceSize, i)
			r.send(kindPiece, encodePiece(req, id, i, nil, make([]byte, n)))
		}
	})
	if err := <-bad; !errors.Is(err, ErrStruckOut) {
		t.Fatalf("the corrupt peer's session: %v", err)
	}
	if got := me.cfg.Store.Blobs(); len(got) != 0 {
		t.Fatalf("a corrupt piece was stored: %v", got)
	}
	seed := hub(seedStore, Config{})
	link(ctx, seed, peer(1), me, peer(9))
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack(t, me.cfg.Store, s), d) {
		t.Fatal("fetched blob differs")
	}
}

// TestWithholdingCancelled: requests to a peer that never answers time out
// and are cancelled there; the fetch completes from an honest peer.
func TestWithholdingCancelled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := data(t, 4*content.MinPieceSize)
	seedStore, s := sealed(t, d)
	b := blobOf(s)
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 200 * time.Millisecond}})
	frames := make(chan [2]uint32, 128) // kind, req: in wire order
	rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		switch kind {
		case kindRequest:
			req, _, _, _ := decodeRequest(body)
			frames <- [2]uint32{uint32(kind), req}
		case kindCancel:
			req, _ := decodeReq(body)
			frames <- [2]uint32{uint32(kind), req}
		}
	})
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	asked := map[uint32]bool{}
	for cancelled := false; !cancelled; {
		select {
		case f := <-frames:
			if byte(f[0]) == kindRequest {
				asked[f[1]] = true
			} else if !asked[f[1]] {
				t.Fatalf("cancelled request %d, never asked", f[1])
			} else {
				cancelled = true
			}
		case <-ctx.Done():
			t.Fatal("a withheld request was never cancelled")
		}
	}
	seed := hub(seedStore, Config{})
	link(ctx, seed, peer(1), me, peer(9))
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack(t, me.cfg.Store, s), d) {
		t.Fatal("fetched blob differs")
	}
}

// TestBadFrames: an oversized frame header, an unknown kind or a malformed
// inventory ends the session with ErrFrame.
func TestBadFrames(t *testing.T) {
	for name, frame := range map[string][]byte{
		"oversized": binary.BigEndian.AppendUint32(nil, MaxFrame+1),
		"empty":     binary.BigEndian.AppendUint32(nil, 0),
		"unknown":   append(binary.BigEndian.AppendUint32(nil, 1), 99),
		"inventory": append(binary.BigEndian.AppendUint32(nil, 6), kindInventory, 0, 0, 0, 9, 0),
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		h := hub(content.NewMemStore(), Config{})
		ca, cb := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- h.Serve(ctx, peer(5), ca) }()
		go func() { _, _ = io.Copy(io.Discard, cb) }() // its inventory
		if _, err := cb.Write(frame); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := <-done; !errors.Is(err, ErrFrame) {
			t.Errorf("%s: %v", name, err)
		}
		_ = cb.Close()
		cancel()
	}
}

// TestFloodEnds: more requests waiting than MaxQueued is a flood, which
// ends the session, rather than making its reader wait.
func TestFloodEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mem, s := sealed(t, data(t, 2*content.MinPieceSize))
	store := &stuckStore{MemStore: mem, release: make(chan struct{})}
	h := hub(store, Config{MaxQueued: 2})
	ca, cb := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, peer(5), ca) }()
	// Serving stalls (Get waits) while the requests pile up, until the
	// session closes our end, so teardown (which waits for serving) can
	// finish. Nothing but the inventory reaches us meanwhile.
	go func() {
		_, _ = io.Copy(io.Discard, cb)
		close(store.release)
	}()
	go func() {
		for k := range uint32(50) {
			if writeFrame(cb, kindRequest, encodeRequest(k, s.ID, k%2)) != nil {
				return
			}
		}
	}() // serving is stalled, so requests pile up
	if err := <-done; !errors.Is(err, ErrFlood) {
		t.Fatalf("a flood of requests: %v", err)
	}
}

// stuckStore's Get waits until released, so serving stalls and requests
// pile up.
type stuckStore struct {
	*content.MemStore
	release chan struct{}
}

func (s *stuckStore) Get(id content.ID, i uint32) ([]byte, error) {
	<-s.release
	return s.MemStore.Get(id, i)
}

// TestServeEachOther: two hubs fetching from each other at once both
// finish. (Honest pipelines stay under MaxQueued, so this can't fill both
// queues; the reader not waiting on its queue is what rules the deadlock
// out.)
func TestServeEachOther(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sa, blobA := sealed(t, data(t, 64*content.MinPieceSize))
	sb, blobB := sealed(t, data(t, 64*content.MinPieceSize))
	a, b := hub(sa, Config{MaxQueued: 64}), hub(sb, Config{MaxQueued: 64})
	link(ctx, a, peer(1), b, peer(2))
	errs := make(chan error, 2)
	go func() { errs <- a.Fetch(ctx, blobOf(blobB)) }()
	go func() { errs <- b.Fetch(ctx, blobOf(blobA)) }()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// TestFrames: messages round-trip.
func TestFrames(t *testing.T) {
	var buf bytes.Buffer
	b := content.Blob{ID: content.ID{1}, Size: 3, PieceSize: content.MinPieceSize}
	if err := writeFrame(&buf, kindInventory, encodeInventory([]content.Blob{b})); err != nil {
		t.Fatal(err)
	}
	kind, body, err := readFrame(&buf)
	if err != nil || kind != kindInventory {
		t.Fatalf("%d %v", kind, err)
	}
	inv, err := decodeInventory(body)
	if err != nil || len(inv) != 1 || inv[0] != b {
		t.Fatalf("inventory %v %v", inv, err)
	}
	p := encodePiece(7, b.ID, 2, []content.Hash{{3}}, []byte("data"))
	got, err := decodePiece(p)
	if err != nil || got.req != 7 || got.id != b.ID || got.i != 2 || len(got.proof) != 1 || got.proof[0] != (content.Hash{3}) || string(got.data) != "data" {
		t.Fatalf("piece %+v %v", got, err)
	}
	if req, id, i, err := decodeRequest(encodeRequest(4, b.ID, 9)); err != nil || req != 4 || id != b.ID || i != 9 {
		t.Fatal("request")
	}
	if id, i, err := decodeHave(encodeHave(b.ID, 5)); err != nil || id != b.ID || i != 5 {
		t.Fatal("have")
	}
	if _, err := decodeInventory(encodeInventory([]content.Blob{{Size: 1, PieceSize: 3}})); err == nil {
		t.Fatal("an inventory naming an impossible blob")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(encodePiece(1, content.ID{2}, 3, []content.Hash{{4}}, []byte("x")))
	f.Add(encodeInventory([]content.Blob{{ID: content.ID{1}, Size: 1, PieceSize: content.MinPieceSize}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = decodePiece(b)
		_, _ = decodeInventory(b)
		_, _, _, _ = decodeRequest(b)
		_, _, _ = decodeHave(b)
		_, _ = decodeReq(b)
		if p, err := decodePiece(b); err == nil && len(p.proof) > maxProof {
			t.Fatal("a proof past maxProof")
		}
	})
}

// TestRelayWhileFetching: a peer linked only to one that's itself still
// fetching gets the blob through it: the inventory sent with its first
// piece, a bitfield of what it holds by then, and a Have for each after.
// The seed holds its later pieces back until the downstream peer has
// subscribed at the relay, so those can only reach it by Have.
func TestRelayWhileFetching(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := data(t, 6*content.MinPieceSize)
	seedStore, s := sealed(t, d)
	b := blobOf(s)
	seed := hub(seedStore, Config{})
	mid, end := hub(content.NewMemStore(), Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, mid, peer(2), end, peer(3))
	endDone := make(chan error, 1)
	go func() { endDone <- end.Fetch(ctx, b) }()
	subscribed := make(chan struct{})
	go func() { // end has subscribed at mid: mid queued it a partial bitfield
		for ctx.Err() == nil {
			mid.mu.Lock()
			sess := mid.peers[peer(3)]
			ok := sess != nil && sess.interested[b.ID]
			mid.mu.Unlock()
			if ok {
				close(subscribed)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	first := true
	rawPeer(ctx, t, mid, peer(2), peer(1), b, func(r *raw, kind byte, body []byte) {
		if kind != kindRequest {
			return
		}
		req, id, i, _ := decodeRequest(body)
		if !first {
			select {
			case <-subscribed:
			case <-ctx.Done():
				return
			}
		}
		first = false
		p, proof, _ := seed.servable(id, i)
		r.send(kindPiece, encodePiece(req, id, i, proof, p))
	})
	if err := mid.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := <-endDone; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack(t, end.cfg.Store, s), d) {
		t.Fatal("relayed blob differs")
	}
}

// TestNoServingAWrongTree: a whole blob whose stored pieces no longer make
// its ID (a piece changed on disk) isn't served with proofs from them,
// which would make this peer look corrupt; it's refused instead.
func TestNoServingAWrongTree(t *testing.T) {
	store, s := sealed(t, data(t, 3*content.MinPieceSize))
	h := hub(store, Config{})
	if _, _, ok := h.servable(s.ID, 1); !ok {
		t.Fatal("an intact blob isn't servable")
	}
	h.trees = treeCache{max: 16, trees: map[content.ID]*content.Tree{}, bad: map[content.ID]bool{}}
	if err := store.Put(blobOf(s), 0, make([]byte, content.PieceLen(s.Size, s.PieceSize, 0)), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := h.servable(s.ID, 1); ok {
		t.Fatal("a blob whose pieces don't make its ID was served")
	}
}

// TestExpiryCancelsTheOld: with one peer holding a one-piece blob, expiry
// takes the request back and asks again; the Cancel names the old request,
// not its retry.
func TestExpiryCancelsTheOld(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, s := sealed(t, data(t, 100))
	b := blobOf(s)
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 150 * time.Millisecond, MaxStrikes: 10}})
	frames := make(chan [2]uint32, 64) // kind, req
	rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		switch kind {
		case kindRequest:
			req, _, _, _ := decodeRequest(body)
			frames <- [2]uint32{uint32(kind), req}
		case kindCancel:
			req, _ := decodeReq(body)
			frames <- [2]uint32{uint32(kind), req}
		}
	})
	go func() { _ = me.Fetch(ctx, b) }()
	var asked []uint32
	for {
		select {
		case f := <-frames:
			if byte(f[0]) == kindRequest {
				asked = append(asked, f[1])
				continue
			}
			if len(asked) == 0 || f[1] != asked[0] {
				t.Fatalf("the first cancel names %d; requests so far %v", f[1], asked)
			}
			// And the piece is asked again, under a new request.
			for {
				select {
				case f := <-frames:
					if byte(f[0]) == kindRequest && f[1] != asked[0] {
						return
					}
				case <-ctx.Done():
					t.Fatal("no retry after the cancel")
				}
			}
		case <-ctx.Done():
			t.Fatal("no cancel")
		}
	}
}

// TestMismatchedReplies: pieces sent under the wrong request IDs still
// settle the requests for them, so outstanding entries stay within the
// pipeline rather than piling up one per piece.
func TestMismatchedReplies(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 64*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{})
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{MinDepth: 2, MaxDepth: 4}})
	peak := 0
	rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		if kind == kindRequest {
			me.mu.Lock()
			if sess := me.peers[peer(8)]; sess != nil {
				peak = max(peak, len(sess.reqs))
			}
			me.mu.Unlock()
			req, id, i, _ := decodeRequest(body)
			d, proof, _ := seed.servable(id, i)
			r.send(kindPiece, encodePiece(req+1000, id, i, proof, d))
		}
	})
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	if peak > 8 {
		t.Fatalf("%d requests outstanding at once, with a pipeline of 4", peak)
	}
}

// TestReplacedSessionForgotten: a peer reconnecting replaces its session,
// and the requests sent on the old one don't wait out their timeout on the
// new.
func TestReplacedSessionForgotten(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 4*content.MinPieceSize))
	b := blobOf(s)
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: time.Hour}})
	asked := make(chan struct{}, 64)
	rawPeer(ctx, t, me, peer(9), peer(1), b, func(r *raw, kind byte, body []byte) {
		if kind == kindRequest {
			asked <- struct{}{} // and never answer
		}
	})
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	select {
	case <-asked:
	case <-ctx.Done():
		t.Fatal("never asked")
	}
	seed := hub(seedStore, Config{})
	link(ctx, seed, peer(1), me, peer(9)) // the same identity, honest now
	select {
	case err := <-fetched:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the replaced session's requests held the fetch up")
	}
}

// TestBacklogBounded: a peer that floods requests and never reads can't
// make us hold more than the piece budget in frames.
func TestBacklogBounded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, s := sealed(t, data(t, 8*content.MinPieceSize))
	h := hub(store, Config{})
	ca, cb := net.Pipe()
	go func() { _ = h.Serve(ctx, peer(5), ca) }()
	go func() {
		for k := range uint32(1000) { // under MaxQueued: no flood
			if writeFrame(cb, kindRequest, encodeRequest(k, s.ID, k%8)) != nil {
				return
			}
		}
	}()
	// It reads nothing: wait until a backlog of pieces has built up, then
	// a little longer, and measure it.
	var sess *session
	for held := 0; held < pieceBudget/2; {
		if ctx.Err() != nil {
			t.Fatal("no backlog ever built up")
		}
		h.mu.Lock()
		sess = h.peers[peer(5)]
		h.mu.Unlock()
		if sess != nil {
			sess.wmu.Lock()
			held = sess.bytes
			sess.wmu.Unlock()
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	sess.wmu.Lock()
	held := sess.bytes
	sess.wmu.Unlock()
	if held > pieceBudget+2*(content.MinPieceSize+1024) {
		t.Fatalf("holding %d bytes for a peer that doesn't read", held)
	}
	_ = cb.Close()
}

// TestLateCancelsForgotten: a Cancel for a request not waiting to be served
// leaves nothing behind.
func TestLateCancelsForgotten(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := hub(content.NewMemStore(), Config{})
	ca, cb := net.Pipe()
	go func() { _ = h.Serve(ctx, peer(5), ca) }()
	go func() { _, _ = io.Copy(io.Discard, cb) }()
	for k := range uint32(1000) {
		if err := writeFrame(cb, kindCancel, encodeReq(k)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	h.mu.Lock()
	sess := h.peers[peer(5)]
	h.mu.Unlock()
	sess.cmu.Lock()
	n := len(sess.queued) + len(sess.queue)
	sess.cmu.Unlock()
	if n != 0 {
		t.Fatalf("%d records for requests never queued", n)
	}
	_ = cb.Close()
}

// TestInventoryPages: more blobs than one inventory frame holds all reach
// the peer, in pages it adds up.
func TestInventoryPages(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store := content.NewMemStore()
	const n = MaxInventory + 5
	for k := range n {
		var id content.ID
		binary.BigEndian.PutUint32(id[:], uint32(k))
		if err := store.Put(content.Blob{ID: id, Size: 1, PieceSize: content.MinPieceSize}, 0, []byte{1}, nil); err != nil {
			t.Fatal(err)
		}
	}
	a, b := hub(store, Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, a, peer(1), b, peer(2))
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.mu.Lock()
		got := 0
		if sess := b.peers[peer(1)]; sess != nil {
			got = len(sess.inventory)
		}
		b.mu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the peer knows %d of %d blobs", got, n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestStallStrikeOut: a peer that strikes out through stalls alone is
// disconnected.
func TestStallStrikeOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, s := sealed(t, data(t, 4*content.MinPieceSize))
	b := blobOf(s)
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 100 * time.Millisecond, MaxStrikes: 1}})
	done := rawPeer(ctx, t, me, peer(9), peer(8), b, func(*raw, byte, []byte) {})
	go func() { _ = me.Fetch(ctx, b) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStruckOut) {
			t.Fatalf("a stalling peer's session ended with %v", err)
		}
	case <-ctx.Done():
		t.Fatal("a peer struck out by stalls stayed connected")
	}
}

// TestReplayNoHave: a peer re-sending a piece already held makes no new
// Have for the peers interested in it.
func TestReplayNoHave(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 8*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{})
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{MinDepth: 1, MaxDepth: 1}})
	// A watcher, interested once the blob's first piece is held, counts
	// the Haves it gets.
	ca, cb := net.Pipe()
	go func() { _ = me.Serve(ctx, peer(7), ca) }()
	haves := make(chan uint32, 1000)
	subscribed := make(chan struct{})
	var once sync.Once
	asked := false
	go func() {
		for {
			kind, body, err := readFrame(cb)
			if err != nil {
				return
			}
			switch kind {
			case kindInventory: // it may hear of the blob twice: ask once
				if inv, _ := decodeInventory(body); !asked && slices.ContainsFunc(inv, func(x content.Blob) bool { return x.ID == b.ID }) {
					asked = true
					_ = writeFrame(cb, kindInterest, b.ID[:])
				}
			case kindBitfield:
				once.Do(func() { close(subscribed) })
			case kindHave:
				_, i, _ := decodeHave(body)
				haves <- i
			}
		}
	}()
	var first []byte
	var firstProof []content.Hash
	var firstI uint32
	replayed := false
	rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		if kind != kindRequest {
			return
		}
		req, id, i, _ := decodeRequest(body)
		d, proof, _ := seed.servable(id, i)
		switch {
		case first == nil:
			first, firstProof, firstI = d, proof, i
		case !replayed: // at the second request, replay the first piece
			replayed = true
			select {
			case <-subscribed:
				for range 20 {
					r.send(kindPiece, encodePiece(req, id, firstI, firstProof, first))
				}
			case <-time.After(2 * time.Second):
				t.Error("the watcher never subscribed")
			}
		}
		r.send(kindPiece, encodePiece(req, id, i, proof, d))
	})
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	// Frames arrive in order, so once every other piece's Have is in, any
	// Haves the replays caused are in too.
	n, _ := content.Pieces(b.Size, b.PieceSize)
	count := map[uint32]int{}
	for others := 0; others < int(n)-1; {
		select {
		case i := <-haves:
			if count[i]++; i != firstI && count[i] == 1 {
				others++
			}
		case <-ctx.Done():
			t.Fatalf("the watcher got Haves for %d of %d other pieces", others, n-1)
		}
	}
	// Once, perhaps, for its first arrival, if the watcher subscribed
	// before that Have was queued; never for the replays.
	if count[firstI] > 1 {
		t.Fatalf("a replayed piece went out as a Have %d times", count[firstI])
	}
}

// pausingStore pauses Put until released, the first time it's told to.
type pausingStore struct {
	*content.MemStore
	pause   chan struct{} // closed: pause the next Put
	paused  chan struct{} // closed when a Put has paused
	release chan struct{}
	once    bool
	at      uint32 // the piece it paused on
}

func (s *pausingStore) Put(b content.Blob, i uint32, piece []byte, proof []content.Hash) error {
	select {
	case <-s.pause:
		if !s.once {
			s.once, s.at = true, i
			close(s.paused)
			<-s.release
		}
	default:
	}
	return s.MemStore.Put(b, i, piece, proof)
}

// TestStoredDuringReplacement: a piece stored while its peer's session is
// being replaced still counts toward the fetch, which completes.
func TestStoredDuringReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 100))
	b := blobOf(s)
	st := &pausingStore{MemStore: content.NewMemStore(), pause: make(chan struct{}), paused: make(chan struct{}), release: make(chan struct{})}
	close(st.pause)
	me := hub(st, Config{Swarm: swarm.Config{RequestTimeout: time.Hour}})
	seed := hub(seedStore, Config{})
	link(ctx, seed, peer(1), me, peer(2))
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	select {
	case <-st.paused: // the one piece is being stored
	case err := <-fetched:
		t.Fatalf("the fetch ended before storing: %v", err)
	case <-ctx.Done():
		t.Fatal("nothing was stored")
	}
	// The peer reconnects meanwhile, with a session that never answers.
	ca, cb := net.Pipe()
	go func() { _ = me.Serve(ctx, peer(1), ca) }()
	go func() { _, _ = io.Copy(io.Discard, cb) }()
	for replaced := false; !replaced; { // until the new session is in place
		me.mu.Lock()
		cur := me.peers[peer(1)]
		replaced = cur != nil && cur.conn == ca
		me.mu.Unlock()
		if ctx.Err() != nil {
			t.Fatal("the session was never replaced")
		}
		time.Sleep(time.Millisecond)
	}
	close(st.release)
	select {
	case err := <-fetched:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a piece stored during the replacement didn't complete the fetch")
	}
}

// slowHas is a store whose Pieces (the bitfield snapshot's scan) waits,
// once armed, until released.
type slowHas struct {
	*content.MemStore
	armed    chan struct{}
	blocked  chan struct{}
	release  chan struct{}
	blockOne sync.Once
}

func (s *slowHas) Pieces(id content.ID) []uint32 {
	select {
	case <-s.armed:
		s.blockOne.Do(func() {
			close(s.blocked)
			<-s.release
		})
	default:
	}
	return s.MemStore.Pieces(id)
}

// TestSnapshotNotUnderHubLock: while a store scan for one peer's bitfield
// is slow, the hub's lock is free for everything else.
func TestSnapshotNotUnderHubLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mem, s := sealed(t, data(t, 4*content.MinPieceSize))
	st := &slowHas{MemStore: mem, armed: make(chan struct{}), blocked: make(chan struct{}), release: make(chan struct{})}
	h := hub(st, Config{})
	ca, cb := net.Pipe()
	go func() { _ = h.Serve(ctx, peer(5), ca) }()
	go func() { _, _ = io.Copy(io.Discard, cb) }()
	close(st.armed)
	if err := writeFrame(cb, kindInterest, s.ID[:]); err != nil {
		t.Fatal(err)
	}
	select {
	case <-st.blocked: // the snapshot is scanning, and stuck
	case <-ctx.Done():
		t.Fatal("the snapshot never scanned")
	}
	free := h.mu.TryLock()
	if free {
		h.mu.Unlock()
	}
	close(st.release)
	if !free {
		t.Fatal("the hub lock was held over the store scan")
	}
}

// TestInterestPastTheCap: a peer whose inventory filled the cap is asked
// about a blob it didn't list.
func TestInterestPastTheCap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, s := sealed(t, data(t, 100))
	b := blobOf(s)
	me := hub(content.NewMemStore(), Config{})
	ca, cb := net.Pipe()
	go func() { _ = me.Serve(ctx, peer(5), ca) }()
	interest := make(chan struct{}, 1)
	go func() {
		for {
			kind, body, err := readFrame(cb)
			if err != nil {
				return
			}
			if kind == kindInterest {
				if id, _, _ := decodeID(body); id == b.ID {
					interest <- struct{}{}
				}
			}
		}
	}()
	for ready := false; !ready; {
		me.mu.Lock()
		sess := me.peers[peer(5)]
		if sess != nil {
			for k := range maxInventory { // as if it had listed the cap's worth
				var id content.ID
				binary.BigEndian.PutUint32(id[:], uint32(k)+1)
				sess.inventory[id] = content.Blob{}
			}
			ready = true
		}
		me.mu.Unlock()
	}
	go func() { _ = me.Fetch(ctx, b) }()
	select {
	case <-interest:
	case <-ctx.Done():
		t.Fatal("a peer at the inventory cap wasn't asked")
	}
}

// TestSessionBudget: however many blobs are fetched from one peer, the
// requests outstanding to it stay within the session's budget.
func TestSessionBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const blobs = 40
	var inv []content.Blob
	for k := range blobs {
		_, s := sealed(t, data(t, 64*content.MinPieceSize))
		inv = append(inv, blobOf(s))
		_ = k
	}
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{MinDepth: 32, MaxDepth: 32, RequestTimeout: time.Hour}})
	ca, cb := net.Pipe()
	go func() { _ = me.Serve(ctx, peer(8), ca) }()
	requests := 0
	var mu sync.Mutex
	go func() {
		_ = writeFrame(cb, kindInventory, encodeInventory(inv))
		for {
			kind, body, err := readFrame(cb)
			if err != nil {
				return
			}
			switch kind {
			case kindInterest:
				id, _, _ := decodeID(body)
				for _, b := range inv {
					if b.ID == id {
						n, _ := content.Pieces(b.Size, b.PieceSize)
						bf := swarm.NewBitfield(n)
						for i := range n {
							bf.Set(i)
						}
						_ = writeFrame(cb, kindBitfield, append(id[:], bf.Encode()...))
					}
				}
			case kindRequest: // never answered
				mu.Lock()
				requests++
				mu.Unlock()
			}
		}
	}()
	for _, b := range inv {
		go func() { _ = me.Fetch(ctx, b) }()
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return requests
	}
	for count() < sessionRequests { // demand (40 × 32) fills the budget
		if ctx.Err() != nil {
			t.Fatalf("only %d requests ever sent, budget %d", count(), sessionRequests)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // several ticks: none past it
	if n := count(); n > sessionRequests {
		t.Fatalf("%d requests outstanding to one peer, budget %d", n, sessionRequests)
	}
}

// TestServeVerifies: a piece changed in the store, with the proof stored
// for the original, isn't served.
func TestServeVerifies(t *testing.T) {
	full, s := sealed(t, data(t, 2*content.MinPieceSize))
	store := content.NewMemStore()
	proof, _ := s.Tree.Proof(0)
	p, _ := full.Get(s.ID, 0)
	p[3] ^= 1
	if err := store.Put(blobOf(s), 0, p, proof); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := hub(store, Config{}).servable(s.ID, 0); ok {
		t.Fatal("a changed piece was served with its old proof")
	}
}

// TestSparseBlobCheap: refusing a request for a huge blob of which one
// piece is held allocates little: leaves grow with what's stored.
func TestSparseBlobCheap(t *testing.T) {
	store := content.NewMemStore()
	b := content.Blob{ID: content.ID{9}, Size: content.MaxPieces * content.DefaultPieceSize, PieceSize: content.DefaultPieceSize}
	if err := store.Put(b, 5, []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	h := hub(store, Config{})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, _, ok := h.servable(b.ID, 5); ok {
		t.Fatal("served a piece of a sparse blob without a proof")
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 1<<20 {
		t.Fatalf("refusing allocated %d bytes", d)
	}
}

// failWrites is a stream whose writes fail and whose reads end (EOF) once
// it's closed.
type failWrites struct {
	closed chan struct{}
	once   sync.Once
}

func (f *failWrites) Read([]byte) (int, error) { <-f.closed; return 0, io.EOF }
func (f *failWrites) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}
func (f *failWrites) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

// TestWriteErrorReported: a session ended by a failed write reports it,
// not a clean end.
func TestWriteErrorReported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := hub(content.NewMemStore(), Config{})
	err := h.Serve(ctx, peer(5), &failWrites{closed: make(chan struct{})})
	if err == nil || err.Error() != "write failed" {
		t.Fatalf("a session ended by a failed write: %v", err)
	}
}

// TestControlAheadOfPieces: a control frame queued behind a backlog of
// pieces goes out first.
func TestControlAheadOfPieces(t *testing.T) {
	s := &session{conn: nopConn{}}
	s.wcond = sync.NewCond(&s.wmu)
	s.wmu.Lock()
	s.enqueue(frame(kindPiece, make([]byte, 100)), true)
	s.enqueue(frame(kindPiece, make([]byte, 100)), true)
	s.enqueue(frame(kindRequest, encodeRequest(1, content.ID{}, 0)), false)
	s.wmu.Unlock()
	var w recordConn
	s.conn = &w
	s.wmu.Lock()
	s.wclosed = true
	s.wcond.Broadcast()
	s.wmu.Unlock()
	s.write()
	if len(w.kinds) != 3 || w.kinds[0] != kindRequest {
		t.Fatalf("frames went out as %v, the request not first", w.kinds)
	}
}

type nopConn struct{}

func (nopConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopConn) Write(b []byte) (int, error) { return len(b), nil }
func (nopConn) Close() error                { return nil }

type recordConn struct{ kinds []byte }

func (r *recordConn) Read([]byte) (int, error) { return 0, io.EOF }
func (r *recordConn) Write(b []byte) (int, error) {
	r.kinds = append(r.kinds, b[4])
	return len(b), nil
}
func (r *recordConn) Close() error { return nil }

// failingPut is a store whose Put fails.
type failingPut struct{ *content.MemStore }

func (failingPut) Put(content.Blob, uint32, []byte, []content.Hash) error {
	return errors.New("disk full")
}

// TestStoreFailureFailsFetch: our store failing fails the fetch, with its
// error, and doesn't end the healthy session it came over.
func TestStoreFailureFailsFetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	seed, me := hub(seedStore, Config{}), hub(failingPut{content.NewMemStore()}, Config{})
	ea, eb := link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, blobOf(s)); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("a fetch whose store fails: %v", err)
	}
	select {
	case err := <-ea:
		t.Fatalf("the session ended: %v", err)
	case err := <-eb:
		t.Fatalf("the session ended: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestAdvertise: a blob sealed after a session began reaches the peer by
// Advertise, and the peer can fetch it.
func TestAdvertise(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store := content.NewMemStore()
	seed, me := hub(store, Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, seed, peer(1), me, peer(2))
	time.Sleep(20 * time.Millisecond) // the (empty) inventories are exchanged
	d := data(t, 3*content.MinPieceSize)
	s, err := content.SealTo(store, bytes.NewReader(d), content.MinPieceSize)
	if err != nil {
		t.Fatal(err)
	}
	seed.Advertise(blobOf(s))
	if err := me.Fetch(ctx, blobOf(s)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack(t, me.cfg.Store, s), d) {
		t.Fatal("fetched blob differs")
	}
}

// deletingStore deletes the blob after its first Put.
type deletingStore struct {
	*content.MemStore
	once sync.Once
}

func (d *deletingStore) Put(b content.Blob, i uint32, p []byte, proof []content.Hash) error {
	err := d.MemStore.Put(b, i, p, proof)
	if i == 0 {
		d.once.Do(func() { _ = d.Delete(b.ID) })
	}
	return err
}

// TestDeletedDuringFetch: pieces deleted from the store mid-fetch make the
// fetch fail rather than report a whole blob.
func TestDeletedDuringFetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 3*content.MinPieceSize))
	seed, me := hub(seedStore, Config{}), hub(&deletingStore{MemStore: content.NewMemStore()}, Config{Swarm: swarm.Config{MinDepth: 1, MaxDepth: 1}})
	link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, blobOf(s)); !errors.Is(err, ErrDeleted) {
		t.Fatalf("a fetch whose pieces were deleted: %v", err)
	}
}

// TestLateBadReplyKeepsRetry: a corrupt late reply to a request taken back
// strikes the peer but doesn't settle the retry asked since: no further
// request goes out for the piece, and the retry's answer completes it.
func TestLateBadReplyKeepsRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 100))
	b := blobOf(s)
	seed := hub(seedStore, Config{})
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 300 * time.Millisecond, MaxStrikes: 10}})
	var mu sync.Mutex
	var reqs []uint32
	cancelled := map[uint32]bool{}
	answered := make(chan struct{})
	rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		if kind == kindCancel { // honoured, as an honest peer would
			req, _ := decodeReq(body)
			mu.Lock()
			cancelled[req] = true
			mu.Unlock()
			return
		}
		if kind != kindRequest {
			return
		}
		req, id, i, _ := decodeRequest(body)
		mu.Lock()
		reqs = append(reqs, req)
		n := len(reqs)
		first := reqs[0]
		mu.Unlock()
		if n != 2 {
			return // the first is withheld until its retry arrives
		}
		// The retry is out: a corrupt reply to the first, then wait, then
		// the real answer to the retry.
		d, proof, _ := seed.servable(id, i)
		bad := append([]byte(nil), d...)
		bad[0] ^= 1
		r.send(kindPiece, encodePiece(first, id, i, proof, bad))
		go func() { // well within the retry's timeout: a third request
			// before this could only come from the bad reply
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			dropped := cancelled[req]
			mu.Unlock()
			if !dropped {
				r.send(kindPiece, encodePiece(req, id, i, proof, d))
			}
			close(answered)
		}()
	})
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	select {
	case <-answered:
	case <-ctx.Done():
		t.Fatal("the retry was never asked")
	}
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 2 {
		t.Fatalf("%d requests for the piece; the bad late reply settled the retry", len(reqs))
	}
}

// TestResumeReplacesCorrupt: a resumed fetch checks held pieces against
// their stored proofs; a corrupt one is fetched again and replaced.
func TestResumeReplacesCorrupt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := data(t, 3*content.MinPieceSize)
	seedStore, s := sealed(t, d)
	b := blobOf(s)
	mine := content.NewMemStore()
	for i := range uint32(2) {
		p, _ := seedStore.Get(s.ID, i)
		proof, _ := s.Tree.Proof(i)
		if i == 0 {
			p[1] ^= 1 // corrupt on disk
		}
		if err := mine.Put(b, i, p, proof); err != nil {
			t.Fatal(err)
		}
	}
	seed, me := hub(seedStore, Config{}), hub(mine, Config{})
	link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack(t, mine, s), d) {
		t.Fatal("the corrupt piece wasn't replaced")
	}
}

// TestAdvertiseClearsBadTree: once a remembered mismatch is repaired in
// the store, Advertise clears it and the blob is served again.
func TestAdvertiseClearsBadTree(t *testing.T) {
	store, s := sealed(t, data(t, 3*content.MinPieceSize))
	h := hub(store, Config{})
	good, _ := store.Get(s.ID, 0)
	bad := append([]byte(nil), good...)
	bad[0] ^= 1
	_ = store.Put(blobOf(s), 0, bad, nil)
	if _, _, ok := h.servable(s.ID, 1); ok {
		t.Fatal("a mismatched blob was served")
	}
	_ = store.Put(blobOf(s), 0, good, nil) // repaired
	if _, _, ok := h.servable(s.ID, 1); ok {
		t.Fatal("the mismatch wasn't remembered (the test needs it to be)")
	}
	h.Advertise(blobOf(s))
	if _, _, ok := h.servable(s.ID, 1); !ok {
		t.Fatal("after Advertise, a repaired blob isn't served")
	}
}

// TestConflictingFetch: a fetch naming a blob already being fetched with
// another size is refused, not joined.
func TestConflictingFetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, s := sealed(t, data(t, 3*content.MinPieceSize))
	me := hub(content.NewMemStore(), Config{})
	go func() { _ = me.Fetch(ctx, blobOf(s)) }()
	for ready := false; !ready; {
		me.mu.Lock()
		ready = me.fetch[s.ID] != nil
		me.mu.Unlock()
		if ctx.Err() != nil {
			t.Fatal("the first fetch never began")
		}
	}
	other := blobOf(s)
	other.Size--
	if err := me.Fetch(ctx, other); !errors.Is(err, ErrConflict) {
		t.Fatalf("a conflicting fetch: %v", err)
	}
}

// TestBadProofRepaired: good bytes held with a corrupt proof are fetched
// again and stored with the right proof, so they're served.
func TestBadProofRepaired(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	mine := content.NewMemStore()
	p0, _ := seedStore.Get(s.ID, 0)
	if err := mine.Put(b, 0, p0, []content.Hash{{9}}); err != nil { // bytes right, proof wrong
		t.Fatal(err)
	}
	seed, me := hub(seedStore, Config{}), hub(mine, Config{})
	link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := me.servable(s.ID, 0); !ok {
		t.Fatal("the piece with a bad proof wasn't repaired")
	}
}

// TestReplacementRetryCancelled: a piece an old session stores after its
// peer reconnected, and the replacement was asked again for it, cancels
// that retry at the replacement.
func TestReplacementRetryCancelled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Two pieces: the replacement never answers, so the fetch stays open
	// and only the settled piece's retry can be cancelled.
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	st := &pausingStore{MemStore: content.NewMemStore(), pause: make(chan struct{}), paused: make(chan struct{}), release: make(chan struct{})}
	close(st.pause)
	me := hub(st, Config{Swarm: swarm.Config{RequestTimeout: time.Hour, MinDepth: 2, MaxDepth: 2}})
	seed := hub(seedStore, Config{})
	link(ctx, seed, peer(1), me, peer(2))
	go func() { _ = me.Fetch(ctx, b) }()
	select {
	case <-st.paused: // the old session's piece is being stored
	case <-ctx.Done():
		t.Fatal("nothing was stored")
	}
	// The peer reconnects; the replacement advertises the blob and is
	// asked for the piece again.
	stored := st.at // the piece being stored
	retried, cancelled := make(chan [2]uint32, 8), make(chan uint32, 8)
	rawPeer(ctx, t, me, peer(2), peer(1), b, func(r *raw, kind byte, body []byte) {
		switch kind {
		case kindRequest:
			req, _, i, _ := decodeRequest(body)
			retried <- [2]uint32{req, i}
		case kindCancel:
			req, _ := decodeReq(body)
			cancelled <- req
		}
	})
	var retry uint32
	for found := false; !found; {
		select {
		case r := <-retried:
			if r[1] == stored {
				retry, found = r[0], true
			}
		case <-ctx.Done():
			t.Fatal("the replacement was never asked for the piece being stored")
		}
	}
	close(st.release)
	select {
	case c := <-cancelled:
		if c != retry {
			t.Fatalf("cancelled %d, the retry was %d", c, retry)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the replacement's retry wasn't cancelled")
	}
}

// blockingHas is a store whose Has waits, once armed, until released.
type blockingHas struct {
	*content.MemStore
	blocked  chan struct{}
	release  chan struct{}
	blockOne sync.Once
}

func (s *blockingHas) Has(id content.ID, i uint32) bool {
	s.blockOne.Do(func() {
		close(s.blocked)
		<-s.release
	})
	return s.MemStore.Has(id, i)
}

// TestResumeNotUnderHubLock: while a resumed fetch checks the pieces held,
// the hub's lock is free for everything else.
func TestResumeNotUnderHubLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, s := sealed(t, data(t, 2*content.MinPieceSize))
	st := &blockingHas{MemStore: content.NewMemStore(), blocked: make(chan struct{}), release: make(chan struct{})}
	h := hub(st, Config{})
	go func() { _ = h.Fetch(ctx, blobOf(s)) }()
	select {
	case <-st.blocked: // the resume is checking, and stuck
	case <-ctx.Done():
		t.Fatal("the resume never checked the store")
	}
	free := h.mu.TryLock()
	if free {
		h.mu.Unlock()
	}
	close(st.release)
	if !free {
		t.Fatal("the hub lock was held over the resume's store reads")
	}
}

// TestSameSessionRetryCancelled: a retry the peer is asked, on the same
// session, while its first answer is being stored is settled by that answer
// rather than left outstanding.
func TestSameSessionRetryCancelled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Two pieces: the second is withheld, so the fetch stays open.
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{})
	st := &pausingStore{MemStore: content.NewMemStore(), pause: make(chan struct{}), paused: make(chan struct{}), release: make(chan struct{})}
	close(st.pause)
	me := hub(st, Config{Swarm: swarm.Config{RequestTimeout: 100 * time.Millisecond, MaxStrikes: 1000, MinDepth: 2, MaxDepth: 2}})
	var mu sync.Mutex
	first := true
	asked := make(chan uint32, 64)
	rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		if kind != kindRequest {
			return
		}
		req, id, i, _ := decodeRequest(body)
		mu.Lock()
		answer := first
		first = false
		mu.Unlock()
		if answer { // only the very first request is answered
			d, proof, _ := seed.servable(id, i)
			r.send(kindPiece, encodePiece(req, id, i, proof, d))
			return
		}
		asked <- i
	})
	go func() { _ = me.Fetch(ctx, b) }()
	select {
	case <-st.paused: // the answer is being stored
	case <-ctx.Done():
		t.Fatal("nothing was stored")
	}
	for retried := false; !retried; { // until the piece is asked again
		select {
		case i := <-asked:
			retried = i == st.at
		case <-ctx.Done():
			t.Fatal("the piece being stored was never asked again")
		}
	}
	close(st.release)
	k := reqKey{b.ID, st.at}
	deadline := time.Now().Add(2 * time.Second)
	for {
		me.mu.Lock()
		ss := me.peers[peer(8)]
		_, outstanding := ss.byPiece[k]
		me.mu.Unlock()
		if !outstanding && st.Has(b.ID, st.at) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the retry asked during the store is still outstanding")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// pausingGet is a store whose Get of one piece waits, once armed, until
// released.
type pausingGet struct {
	*content.MemStore
	at       uint32
	armed    atomic.Bool
	blocked  chan struct{}
	release  chan struct{}
	blockOne sync.Once
}

func (s *pausingGet) Get(id content.ID, i uint32) ([]byte, error) {
	p, err := s.MemStore.Get(id, i)
	if i == s.at && s.armed.Load() {
		s.blockOne.Do(func() {
			close(s.blocked)
			<-s.release
		})
	}
	return p, err
}

// TestAdvertiseDuringRebuild: a rebuild that read a corrupt piece before
// the store was repaired and advertised doesn't leave the blob remembered
// as bad.
func TestAdvertiseDuringRebuild(t *testing.T) {
	mem, s := sealed(t, data(t, 3*content.MinPieceSize))
	st := &pausingGet{MemStore: mem, at: 2, blocked: make(chan struct{}), release: make(chan struct{})}
	h := hub(st, Config{})
	good, _ := mem.Get(s.ID, 0)
	bad := append([]byte(nil), good...)
	bad[0] ^= 1
	_ = mem.Put(blobOf(s), 0, bad, nil)
	st.armed.Store(true)
	served := make(chan bool, 1)
	go func() { _, _, ok := h.servable(s.ID, 1); served <- ok }()
	select {
	case <-st.blocked: // the rebuild has read the corrupt piece
	case <-time.After(5 * time.Second):
		t.Fatal("the rebuild never read the last piece")
	}
	_ = mem.Put(blobOf(s), 0, good, nil) // repaired
	h.Advertise(blobOf(s))
	close(st.release)
	if <-served {
		t.Fatal("the rebuild from a corrupt piece served (the test needs it not to)")
	}
	if _, _, ok := h.servable(s.ID, 1); !ok {
		t.Fatal("a rebuild begun before Advertise left the repaired blob unservable")
	}
}

// TestRepairReannounced: a piece held with a bad proof and repaired by a
// fetch is announced again by inventory, so a peer it was refused to (and
// that disowned it) asks for a fresh bitfield.
func TestRepairReannounced(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	mine := content.NewMemStore()
	p0, _ := seedStore.Get(s.ID, 0)
	if err := mine.Put(b, 0, p0, []content.Hash{{9}}); err != nil { // bytes right, proof wrong
		t.Fatal(err)
	}
	me := hub(mine, Config{})
	// A downstream peer, already told of the blob at its session's start.
	ca, cb := net.Pipe()
	go func() { _ = me.Serve(ctx, peer(7), ca) }()
	invs := make(chan struct{}, 16)
	go func() {
		for {
			kind, body, err := readFrame(cb)
			if err != nil {
				return
			}
			if kind != kindInventory {
				continue
			}
			inv, _ := decodeInventory(body)
			for _, ib := range inv {
				if ib == b {
					invs <- struct{}{}
				}
			}
		}
	}()
	select {
	case <-invs: // the initial inventory
	case <-ctx.Done():
		t.Fatal("no initial inventory")
	}
	seed := hub(seedStore, Config{})
	link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	select {
	case <-invs:
	case <-time.After(2 * time.Second):
		t.Fatal("the repaired piece wasn't announced again")
	}
}

// resumeRace is a store whose first Put pauses until released, and whose
// Has of one piece, once armed, pauses until released.
type resumeRace struct {
	*content.MemStore
	putPaused, putRelease chan struct{}
	putOnce               sync.Once
	hasAt                 uint32
	hasArmed              atomic.Bool
	hasBlocked, hasRel    chan struct{}
	hasOnce               sync.Once
}

func (s *resumeRace) Put(b content.Blob, i uint32, piece []byte, proof []content.Hash) error {
	s.putOnce.Do(func() {
		close(s.putPaused)
		<-s.putRelease
	})
	return s.MemStore.Put(b, i, piece, proof)
}

func (s *resumeRace) Has(id content.ID, i uint32) bool {
	if i == s.hasAt && s.hasArmed.Load() {
		s.hasOnce.Do(func() {
			close(s.hasBlocked)
			<-s.hasRel
		})
	}
	return s.MemStore.Has(id, i)
}

// TestResumeSeesReleasedReply: a reply to a released fetch, stored while a
// new fetch of the blob is resuming, still counts: the new fetch finishes
// with the blob whole in the store and no peer left to ask.
func TestResumeSeesReleasedReply(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{})
	st := &resumeRace{MemStore: content.NewMemStore(), putPaused: make(chan struct{}), putRelease: make(chan struct{}),
		hasAt: 1, hasBlocked: make(chan struct{}), hasRel: make(chan struct{})}
	d1, proof1, _ := seed.servable(s.ID, 1)
	if err := st.MemStore.Put(b, 1, d1, proof1); err != nil { // piece 1 held already
		t.Fatal(err)
	}
	me := hub(st, Config{Swarm: swarm.Config{RequestTimeout: time.Hour}})
	var once sync.Once
	rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		if kind != kindRequest {
			return
		}
		req, id, i, _ := decodeRequest(body)
		once.Do(func() { // answers once, then never again
			d, proof, _ := seed.servable(id, i)
			r.send(kindPiece, encodePiece(req, id, i, proof, d))
		})
	})
	ctxA, cancelA := context.WithCancel(ctx)
	go func() { _ = me.Fetch(ctxA, b) }()
	select {
	case <-st.putPaused: // the reply is being stored
	case <-ctx.Done():
		t.Fatal("nothing was stored")
	}
	cancelA()
	for gone := false; !gone; { // until the first fetch is released
		me.mu.Lock()
		gone = me.fetch[b.ID] == nil
		me.mu.Unlock()
		if ctx.Err() != nil {
			t.Fatal("the fetch was never released")
		}
		time.Sleep(time.Millisecond)
	}
	st.hasArmed.Store(true)
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	select { // unfixed, the resume scan has passed piece 0 and waits here
	case <-st.hasBlocked:
	case <-time.After(500 * time.Millisecond):
	}
	close(st.putRelease)
	for !st.MemStore.Has(b.ID, 0) { // the reply is stored
		if ctx.Err() != nil {
			t.Fatal("the reply was never stored")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // and its handler done
	close(st.hasRel)
	select {
	case err := <-fetched:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a reply stored during the resume was missed: the fetch never finished")
	}
}

// downstream is a scripted peer session with h: frames it reads go to its
// channel.
type downstream struct {
	conn   net.Conn
	frames chan [2][]byte
}

func newDownstream(ctx context.Context, t *testing.T, h *Hub, p Peer) *downstream {
	ca, cb := net.Pipe()
	go func() { _ = h.Serve(ctx, p, ca) }()
	d := &downstream{conn: cb, frames: make(chan [2][]byte, 256)}
	exited := make(chan struct{})
	started := make(chan struct{}) // the hub's inventory (always a page) arrived: it's past queueing it under put
	t.Cleanup(func() { _ = cb.Close(); <-exited })
	go func() {
		defer close(exited)
		first := true
		for {
			kind, body, err := readFrame(cb)
			if err != nil {
				return
			}
			select {
			case d.frames <- [2][]byte{{kind}, body}:
			case <-ctx.Done():
				return
			}
			if first {
				first = false
				close(started)
			}
		}
	}()
	select {
	case <-started:
	case <-exited:
	case <-ctx.Done():
	}
	return d
}

// next is the next frame of one of kinds, failing the test after a wait.
func (d *downstream) next(t *testing.T, kinds ...byte) (byte, []byte) {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case f := <-d.frames:
			if slices.Contains(kinds, f[0][0]) {
				return f[0][0], f[1]
			}
		case <-timeout:
			t.Fatalf("no frame of kinds %v", kinds)
		}
	}
}

// TestKnownBadNotAdvertised: a held piece refused for failing its proof is
// left out of later bitfields, until a fetch repairs it.
func TestKnownBadNotAdvertised(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	mine := content.NewMemStore()
	for i := range uint32(2) {
		p, proof, _ := hub(seedStore, Config{}).servable(s.ID, i)
		if i == 0 {
			proof = []content.Hash{{9}} // bytes right, proof wrong
		}
		if err := mine.Put(b, i, p, proof); err != nil {
			t.Fatal(err)
		}
	}
	me := hub(mine, Config{})
	d := newDownstream(ctx, t, me, peer(7))
	bitfield := func() *swarm.Bitfield {
		t.Helper()
		if err := writeFrame(d.conn, kindInterest, b.ID[:]); err != nil {
			t.Fatal(err)
		}
		_, body := d.next(t, kindBitfield)
		bf, err := swarm.DecodeBitfield(body[len(b.ID):], 2)
		if err != nil {
			t.Fatal(err)
		}
		return bf
	}
	if !bitfield().Has(0) {
		t.Fatal("the bad piece wasn't advertised at first (the test needs it to be)")
	}
	if err := writeFrame(d.conn, kindRequest, encodeRequest(1, b.ID, 0)); err != nil {
		t.Fatal(err)
	}
	d.next(t, kindNotHave)
	if bf := bitfield(); bf.Has(0) || !bf.Has(1) {
		t.Fatal("a piece refused as bad was advertised again")
	}
	seed := hub(seedStore, Config{})
	link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	if !bitfield().Has(0) {
		t.Fatal("a repaired piece wasn't advertised")
	}
}

// proofSignal signals the first time piece at's proof is read.
type proofSignal struct {
	*content.MemStore
	at   uint32
	read chan struct{}
	once sync.Once
}

func (s *proofSignal) Proof(id content.ID, i uint32) ([]content.Hash, bool) {
	if i == s.at {
		s.once.Do(func() { close(s.read) })
	}
	return s.MemStore.Proof(id, i)
}

// TestRefusalNotAfterRepair: a refusal decided while the piece is being
// repaired waits for the repair, and the piece is served instead.
func TestRefusalNotAfterRepair(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	good, goodProof, _ := hub(seedStore, Config{}).servable(s.ID, 0)
	st := &proofSignal{MemStore: content.NewMemStore(), read: make(chan struct{})}
	if err := st.Put(b, 0, good, []content.Hash{{9}}); err != nil {
		t.Fatal(err)
	}
	me := hub(st, Config{})
	d := newDownstream(ctx, t, me, peer(7))
	me.put.Lock() // a repair is under way
	if err := writeFrame(d.conn, kindRequest, encodeRequest(1, b.ID, 0)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-st.read: // the request found the bad copy
	case <-ctx.Done():
		t.Fatal("the request was never served")
	}
	time.Sleep(50 * time.Millisecond)
	if err := st.Put(b, 0, good, goodProof); err != nil { // repaired, as piece does it
		t.Fatal(err)
	}
	me.setBad(b.ID, 0, false)
	me.shard(b.ID, 0).Add(1)
	me.put.Unlock()
	if kind, _ := d.next(t, kindPiece, kindNotHave); kind != kindPiece {
		t.Fatal("refused a piece repaired before the refusal was sent")
	}
}

// countGets counts Gets of piece at.
type countGets struct {
	*content.MemStore
	at   uint32
	gets atomic.Int32
}

func (s *countGets) Get(id content.ID, i uint32) ([]byte, error) {
	if i == s.at {
		s.gets.Add(1)
	}
	return s.MemStore.Get(id, i)
}

// TestKnownBadRefusedCheaply: requests for a piece already refused as bad
// are refused without reading (and hashing) it again.
func TestKnownBadRefusedCheaply(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	good, _, _ := hub(seedStore, Config{}).servable(s.ID, 0)
	st := &countGets{MemStore: content.NewMemStore()}
	if err := st.Put(b, 0, good, []content.Hash{{9}}); err != nil {
		t.Fatal(err)
	}
	me := hub(st, Config{})
	d := newDownstream(ctx, t, me, peer(7))
	if err := writeFrame(d.conn, kindRequest, encodeRequest(1, b.ID, 0)); err != nil {
		t.Fatal(err)
	}
	d.next(t, kindNotHave)
	first := st.gets.Load()
	for req := uint32(2); req < 12; req++ {
		if err := writeFrame(d.conn, kindRequest, encodeRequest(req, b.ID, 0)); err != nil {
			t.Fatal(err)
		}
		d.next(t, kindNotHave)
	}
	if got := st.gets.Load(); got != first {
		t.Fatalf("10 more requests for a known-bad piece read it %d more times", got-first)
	}
}

// pausingProof is a store whose first Proof of piece at waits until
// released.
type pausingProof struct {
	*content.MemStore
	at              uint32
	paused, release chan struct{}
	used            atomic.Bool
}

func (s *pausingProof) Proof(id content.ID, i uint32) ([]content.Hash, bool) {
	if i == s.at && s.used.CompareAndSwap(false, true) { // later callers don't wait
		close(s.paused)
		<-s.release
	}
	return s.MemStore.Proof(id, i)
}

// TestRefusalRacingFetchRepair: a fetch that repairs a piece while a
// request for it is being checked has the piece served, not refused after
// the repair's announcement.
func TestRefusalRacingFetchRepair(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{})
	good, proof, _ := seed.servable(s.ID, 0)
	bad := append([]byte(nil), good...)
	bad[0] ^= 1
	st := &pausingProof{MemStore: content.NewMemStore(), paused: make(chan struct{}), release: make(chan struct{})}
	if err := st.Put(b, 0, bad, proof); err != nil { // bytes wrong, proof right
		t.Fatal(err)
	}
	me := hub(st, Config{})
	d := newDownstream(ctx, t, me, peer(7))
	if err := writeFrame(d.conn, kindRequest, encodeRequest(1, b.ID, 0)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-st.paused: // the request read the bad bytes, and is checking them
	case <-ctx.Done():
		t.Fatal("the request was never served")
	}
	link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, b); err != nil { // repairs piece 0
		t.Fatal(err)
	}
	close(st.release)
	if kind, _ := d.next(t, kindPiece, kindNotHave); kind != kindPiece {
		t.Fatal("refused a piece repaired while its request was checked")
	}
}

// TestRefusalRacingAdvertise: a piece repaired locally and advertised
// while a request for it is being checked is served, not refused after
// the advertisement.
func TestRefusalRacingAdvertise(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	good, proof, _ := hub(seedStore, Config{}).servable(s.ID, 0)
	bad := append([]byte(nil), good...)
	bad[0] ^= 1
	st := &pausingProof{MemStore: content.NewMemStore(), paused: make(chan struct{}), release: make(chan struct{})}
	if err := st.Put(b, 0, bad, proof); err != nil { // bytes wrong, proof right
		t.Fatal(err)
	}
	me := hub(st, Config{})
	d := newDownstream(ctx, t, me, peer(7))
	if err := writeFrame(d.conn, kindRequest, encodeRequest(1, b.ID, 0)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-st.paused: // the request read the bad bytes, and is checking them
	case <-ctx.Done():
		t.Fatal("the request was never served")
	}
	if err := st.Put(b, 0, good, proof); err != nil { // repaired locally
		t.Fatal(err)
	}
	me.Advertise(b)
	close(st.release)
	if kind, _ := d.next(t, kindPiece, kindNotHave); kind != kindPiece {
		t.Fatal("refused a piece repaired and advertised while its request was checked")
	}
}

// TestConflictingResumeMarksNothing: a fetch whose description conflicts
// with the store's is refused before its scan could mark valid pieces bad.
func TestConflictingResumeMarksNothing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	store, s := sealed(t, data(t, 3*content.MinPieceSize))
	h := hub(store, Config{})
	other := blobOf(s)
	other.Size--
	if err := h.Fetch(ctx, other); !errors.Is(err, ErrConflict) {
		t.Fatalf("a fetch conflicting with the store's description: %v", err)
	}
	for i := range uint32(3) {
		if h.isBad(s.ID, i) {
			t.Fatalf("piece %d marked bad by a conflicting fetch", i)
		}
	}
}

// TestRepairDropsTree: repairing a piece drops a tree cached as bad from
// the old copy, so a proofless piece of the blob is served again.
func TestRepairDropsTree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{})
	good0, proof0, _ := seed.servable(s.ID, 0)
	good1, _, _ := seed.servable(s.ID, 1)
	bad0 := append([]byte(nil), good0...)
	bad0[0] ^= 1
	mine := content.NewMemStore()
	if err := mine.Put(b, 0, bad0, proof0); err != nil { // bytes wrong, proof right
		t.Fatal(err)
	}
	if err := mine.Put(b, 1, good1, nil); err != nil { // proofless: served from the tree
		t.Fatal(err)
	}
	me := hub(mine, Config{})
	if _, _, ok := me.servable(s.ID, 1); ok {
		t.Fatal("served from a tree with a bad piece (the test needs a cached mismatch)")
	}
	link(ctx, seed, peer(1), me, peer(2))
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := me.servable(s.ID, 1); !ok {
		t.Fatal("after the repair, the proofless piece still isn't served")
	}
}

// TestCancelFreesQueueSlot: a cancelled request gives up its place in the
// serve queue at once, so a peer that cancels and retries while serving
// stalls isn't taken for a flood.
func TestCancelFreesQueueSlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mem, s := sealed(t, data(t, 8*content.MinPieceSize))
	st := &stuckStore{MemStore: mem, release: make(chan struct{})}
	defer close(st.release)
	h := hub(st, Config{MaxQueued: 4})
	ca, cb := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, peer(5), ca) }()
	go func() { _, _ = io.Copy(io.Discard, cb) }()
	req := uint32(0)
	for round := range 3 { // each round: 4 requests, then all cancelled
		for i := range uint32(4) {
			req++
			if err := writeFrame(cb, kindRequest, encodeRequest(req, s.ID, i)); err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		for k := req - 3; k <= req; k++ {
			if err := writeFrame(cb, kindCancel, encodeReq(k)); err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
	}
	// One more request: a round trip through the reader, so all the above
	// have been handled.
	if err := writeFrame(cb, kindRequest, encodeRequest(req+1, s.ID, 0)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		t.Fatalf("the session ended: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestWait: Wait returns once a fetched piece is stored, at once for one
// held already, and when its context ends otherwise.
func TestWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 3*content.MinPieceSize))
	b := blobOf(s)
	if err := hub(seedStore, Config{}).Wait(ctx, b, 1); err != nil {
		t.Fatalf("waiting for a piece held: %v", err)
	}
	me := hub(content.NewMemStore(), Config{})
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if err := me.Wait(short, b, 2); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting for a piece nobody brings: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- me.Wait(ctx, b, 2) }()
	link(ctx, hub(seedStore, Config{}), peer(1), me, peer(2))
	go func() { _ = me.Fetch(ctx, b) }()
	select {
	case err := <-waited:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("Wait didn't return once the piece was fetched")
	}
}

// TestWaitForRepair: Wait doesn't take a corrupt stored piece as held: it
// returns once a resumed fetch has replaced it.
func TestWaitForRepair(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 2*content.MinPieceSize))
	b := blobOf(s)
	mine := content.NewMemStore()
	good, proof, _ := hub(seedStore, Config{}).servable(s.ID, 0)
	bad := append([]byte(nil), good...)
	bad[0] ^= 1
	if err := mine.Put(b, 0, bad, proof); err != nil {
		t.Fatal(err)
	}
	me := hub(mine, Config{})
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if err := me.Wait(short, b, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting on a corrupt piece: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- me.Wait(ctx, b, 0) }()
	link(ctx, hub(seedStore, Config{}), peer(1), me, peer(2))
	go func() { _ = me.Fetch(ctx, b) }()
	if err := <-waited; err != nil {
		t.Fatalf("waiting for the repair: %v", err)
	}
	if got, _ := mine.Get(b.ID, 0); !bytes.Equal(got, good) {
		t.Fatal("Wait returned before the piece was repaired")
	}
}

// TestVerifiedChecksDescription: Verified returns a held piece only for
// the blob's description as the store has it.
func TestVerifiedChecksDescription(t *testing.T) {
	store, s := sealed(t, data(t, 2*content.MinPieceSize))
	h := hub(store, Config{})
	b := blobOf(s)
	if _, ok := h.Verified(b, 0); !ok {
		t.Fatal("a held piece wasn't returned")
	}
	short := b
	short.Size = content.MinPieceSize
	if _, ok := h.Verified(short, 0); ok {
		t.Fatal("a held piece was returned under another description")
	}
}

// TestServingOff: a hub not serving gives a fetch nothing, without either
// side ending the session (no strikes for refusing); serving again, the
// fetch finishes.
func TestServingOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 4*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{NoServe: true})
	mine := content.NewMemStore()
	me := hub(mine, Config{})
	es, em := link(ctx, seed, peer(1), me, peer(2))
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	select {
	case err := <-fetched:
		t.Fatalf("a fetch from a hub not serving ended: %v", err)
	case err := <-es:
		t.Fatalf("the seed's session ended: %v", err)
	case err := <-em:
		t.Fatalf("the fetcher's session ended: %v", err)
	case <-time.After(time.Second):
	}
	if got := mine.Blobs(); len(got) != 0 {
		t.Fatalf("pieces were served while not serving: %v", got)
	}
	seed.SetServing(true)
	select {
	case err := <-fetched:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("serving again didn't let the fetch finish")
	}
}

// TestServingTurnedOff: turning serving off mid-fetch stops what's served
// and ends no session; on again, the fetch finishes.
func TestServingTurnedOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 64*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{Rate: 64 * content.MinPieceSize / 4}) // the blob in about four seconds
	mine := content.NewMemStore()
	me := hub(mine, Config{})
	es, em := link(ctx, seed, peer(1), me, peer(2))
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	time.Sleep(500 * time.Millisecond)
	seed.SetServing(false)
	time.Sleep(time.Second) // what was queued drains
	n := len(mine.Pieces(b.ID))
	time.Sleep(time.Second)
	if got := len(mine.Pieces(b.ID)); got != n {
		t.Fatalf("%d pieces served after serving was turned off and drained", got-n)
	}
	select {
	case err := <-es:
		t.Fatalf("the seed's session ended: %v", err)
	case err := <-em:
		t.Fatalf("the fetcher's session ended: %v", err)
	case err := <-fetched:
		t.Fatalf("the fetch ended: %v", err)
	default:
	}
	seed.SetServing(true)
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
}

// TestRateCap: a hub serving at a cap takes about the time the cap gives.
func TestRateCap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const size = 64 * content.MinPieceSize // 1 MiB
	seedStore, s := sealed(t, data(t, size))
	b := blobOf(s)
	var served atomic.Int32
	seed := hub(seedStore, Config{Rate: size / 4, Served: func(id content.ID) {
		if id == b.ID {
			served.Add(1)
		}
	}})
	me := hub(content.NewMemStore(), Config{})
	link(ctx, seed, peer(1), me, peer(2))
	start := time.Now()
	if err := me.Fetch(ctx, b); err != nil {
		t.Fatal(err)
	}
	// A second's worth may go at once: about 3 seconds for the rest.
	if d := time.Since(start); d < 2500*time.Millisecond || d > 10*time.Second {
		t.Fatalf("1 MiB at 256 KiB/s took %v", d)
	}
	// Served runs just after each piece is queued: the last may follow the
	// fetch's end.
	for served.Load() < 64 {
		if ctx.Err() != nil {
			t.Fatalf("Served told of %d pieces, want 64", served.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestLimiter: sends are paced to the rate; one given up holds no one up;
// a rate change applies at once, up or off.
func TestLimiter(t *testing.T) {
	never := make(chan struct{})
	var l limiter
	l.set(1000)                      // 1000 bytes a second
	if !l.wait(1000, never, never) { // the first goes at once
		t.Fatal("the first send wasn't allowed")
	}
	start := time.Now()
	if !l.wait(500, never, never) { // after the first's 1000 bytes are repaid
		t.Fatal("a paced send failed")
	}
	if d := time.Since(start); d < 800*time.Millisecond || d > 2*time.Second {
		t.Fatalf("a send behind 1000 bytes at 1000/s waited %v", d)
	}
	// A send given up holds no one up.
	gone := make(chan struct{})
	big := make(chan bool, 1)
	go func() { big <- l.wait(100000, gone, never) }()
	time.Sleep(20 * time.Millisecond)
	close(gone)
	if <-big {
		t.Fatal("a send whose session went reported sent")
	}
	start = time.Now()
	if !l.wait(200, never, never) { // behind only the 500 sent
		t.Fatal("a small send failed")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("a small send behind one given up waited %v", d)
	}
	// A big debt, then a raised rate repays it at once.
	if !l.wait(256<<10, never, never) { // 256 KiB: minutes of debt at 1000/s
		t.Fatal("a big send failed")
	}
	raised := make(chan bool, 1)
	go func() { raised <- l.wait(100, never, never) }()
	time.Sleep(50 * time.Millisecond)
	l.set(1 << 20)
	select {
	case ok := <-raised:
		if !ok {
			t.Fatal("a waiter freed by a raised rate reported not sent")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("raising the rate didn't free a waiter")
	}
	// Lifted, at once too (a fresh limiter: no debt carried in).
	var off limiter
	off.set(1)
	_ = off.wait(1<<20, never, never) // a debt of a million seconds
	lifted := make(chan bool, 1)
	go func() { lifted <- off.wait(100, never, never) }()
	time.Sleep(50 * time.Millisecond)
	off.set(0)
	select {
	case <-lifted:
	case <-time.After(2 * time.Second):
		t.Fatal("lifting the cap didn't free a waiter")
	}
}

// TestLimiterNoStarvation: small sends using a fraction of the rate don't
// starve a large one waiting with them.
func TestLimiterNoStarvation(t *testing.T) {
	never := make(chan struct{})
	var l limiter
	l.set(64 << 10) // 64 KiB a second
	stop := make(chan struct{})
	defer close(stop)
	go func() { // 16 KiB a second: a quarter of the rate
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
				l.wait(16<<10, never, never)
			}
		}
	}()
	done := make(chan bool, 1)
	go func() {
		l.wait(16<<10, never, never) // into debt a little first
		done <- l.wait(256<<10, never, never)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a 256 KiB send starved behind 16 KiB a second at 64 KiB/s")
	}
}

// TestWithdrawStrikesNoOne: a blob withdrawn mid-fetch (evicted, say)
// refuses what's asked after, and the fetching peer, told first by an
// empty bitfield, ends no session over it.
func TestWithdrawStrikesNoOne(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seedStore, s := sealed(t, data(t, 64*content.MinPieceSize))
	b := blobOf(s)
	seed := hub(seedStore, Config{Rate: 64 * content.MinPieceSize / 4})
	me := hub(content.NewMemStore(), Config{Swarm: swarm.Config{MinDepth: 16, MaxDepth: 16}})
	es, em := link(ctx, seed, peer(1), me, peer(2))
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	time.Sleep(500 * time.Millisecond)
	if err := seed.Withdraw(b.ID, func() error { return seedStore.Delete(b.ID) }); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-es:
		t.Fatalf("the seed's session ended: %v", err)
	case err := <-em:
		t.Fatalf("the fetcher's session ended: %v", err)
	case err := <-fetched:
		t.Fatalf("the fetch ended: %v", err)
	case <-time.After(2 * time.Second):
	}
}

// TestLimiterGivenUpTakesNothing: a send already given up takes no tokens.
func TestLimiterGivenUpTakesNothing(t *testing.T) {
	var l limiter
	l.set(1000)
	gone := make(chan struct{})
	close(gone)
	if l.wait(500, gone, make(chan struct{})) {
		t.Fatal("a send already given up went")
	}
	l.mu.Lock()
	tokens := l.tokens
	l.mu.Unlock()
	if tokens < 0 {
		t.Fatalf("a send already given up took tokens: %v left", tokens)
	}
}

// TestLimiterRefund: bytes taken but not sent are given back.
func TestLimiterRefund(t *testing.T) {
	never := make(chan struct{})
	var l limiter
	l.set(1000)
	if !l.wait(800, never, never) {
		t.Fatal("the send wasn't allowed")
	}
	l.refund(800)
	l.mu.Lock()
	tokens := l.tokens
	l.mu.Unlock()
	if tokens < 0 {
		t.Fatalf("a refunded send left %v tokens", tokens)
	}
	// A waiter behind a send that's then refunded goes at once.
	if !l.wait(100000, never, never) { // 100 seconds of debt
		t.Fatal("the big send wasn't allowed")
	}
	freed := make(chan bool, 1)
	go func() { freed <- l.wait(10, never, never) }()
	time.Sleep(50 * time.Millisecond)
	l.refund(100000)
	select {
	case <-freed:
	case <-time.After(2 * time.Second):
		t.Fatal("a refund didn't wake the send waiting behind it")
	}
}

// TestLimiterMaxPace: no send waits past maxPace, even behind a piece too
// big for the cap: fetchers' requests don't time out on it.
func TestLimiterMaxPace(t *testing.T) {
	never := make(chan struct{})
	var l limiter
	l.set(64 << 10)                   // 64 KiB a second
	if !l.wait(4<<20, never, never) { // a 4 MiB piece: a minute of debt
		t.Fatal("the big piece wasn't allowed")
	}
	start := time.Now()
	if !l.wait(1000, never, never) {
		t.Fatal("the send behind it failed")
	}
	if d := time.Since(start); d < maxPace-500*time.Millisecond || d > maxPace+time.Second {
		t.Fatalf("a send behind a minute of debt waited %v, want about %v", d, maxPace)
	}
}

// TestLimiterDebtBounded: many sends behind a piece too big for the cap
// all go within about maxPace: its debt past that is forgiven, so no one
// waits on it longer, however many wait.
func TestLimiterDebtBounded(t *testing.T) {
	never := make(chan struct{})
	var l limiter
	l.set(64 << 10)
	if !l.wait(4<<20, never, never) { // a 4 MiB piece: a minute of debt, but for the bound
		t.Fatal("a big piece wasn't allowed")
	}
	start := time.Now()
	done := make(chan time.Duration, 4)
	for range 4 {
		go func() {
			l.wait(1000, never, never)
			done <- time.Since(start)
		}()
	}
	for range 4 {
		if d := <-done; d > maxPace+time.Second {
			t.Fatalf("a small send behind a big piece waited %v", d)
		}
	}
}

// TestLimiterClampAndRefundExact: lowering the rate bounds the debt to the
// new rate's maxPace, and a refund gives back only what was charged (not
// debt the bound forgave).
func TestLimiterClampAndRefundExact(t *testing.T) {
	never := make(chan struct{})
	var l limiter
	l.set(1 << 20)
	if !l.wait(4<<20, never, never) { // 4 s of debt at 1 MiB/s
		t.Fatal("the big piece wasn't allowed")
	}
	l.set(64 << 10) // a minute's debt at the new rate, but for the bound
	l.mu.Lock()
	tokens := l.tokens
	l.mu.Unlock()
	if floor := -float64(64<<10) * maxPace.Seconds(); tokens < floor-1 {
		t.Fatalf("lowering the rate left %v tokens, under the bound %v", tokens, floor)
	}
	var m limiter
	m.set(64 << 10)
	m.mu.Lock()
	m.last = time.Time{} // no refill between set and take
	m.mu.Unlock()
	ok, charged := m.take(4<<20, never, never) // charged only up to the bound
	if !ok || charged >= 4<<20 {
		t.Fatalf("a piece past the bound: ok %v, charged %v", ok, charged)
	}
	m.refund(charged)
	m.mu.Lock()
	after := m.tokens
	m.mu.Unlock()
	if after > 0 { // back to where it started: empty, not ahead
		t.Fatalf("refunding what was charged left %v tokens: more than was taken", after)
	}
}

// TestKnown: Known lists each description peers' inventories hold once,
// with the peers listing it, and keeps a false description of an ID beside
// the true one.
func TestKnown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sa, s := sealed(t, data(t, 3*content.MinPieceSize))
	falseBlob := content.Blob{ID: s.ID, Size: s.Size + 1, PieceSize: s.PieceSize}
	sc := content.NewMemStore()
	if err := sc.Put(falseBlob, 0, []byte{1}, nil); err != nil {
		t.Fatal(err)
	}
	h := hub(content.NewMemStore(), Config{})
	link(ctx, hub(sa, Config{}), peer(1), h, peer(9))
	link(ctx, hub(sa, Config{}), peer(2), h, peer(9)) // the same blob from two peers
	link(ctx, hub(sc, Config{}), peer(3), h, peer(9))
	deadline := time.Now().Add(5 * time.Second)
	for {
		known := h.Known()
		if len(known) == 2 && len(known[blobOf(s)]) == 2 && len(known[falseBlob]) == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Known: %v", known)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestWithdrawForgotten: a withdrawn blob leaves what every peer knows the
// withdrawer holds, interested or not.
func TestWithdrawForgotten(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sa, s := sealed(t, data(t, 3*content.MinPieceSize))
	a, b := hub(sa, Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, a, peer(1), b, peer(2))
	deadline := time.Now().Add(5 * time.Second)
	for len(b.Known()) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the inventory never arrived")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := a.Withdraw(s.ID, func() error { return sa.Delete(s.ID) }); err != nil {
		t.Fatal(err)
	}
	for len(b.Known()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("a withdrawn blob still known: %v", b.Known())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestWithdrawFailedReannounced: a withdrawal whose delete fails leaves the
// blob known to peers, as it's still held.
func TestWithdrawFailedReannounced(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sa, s := sealed(t, data(t, 3*content.MinPieceSize))
	a, b := hub(sa, Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, a, peer(1), b, peer(2))
	deadline := time.Now().Add(5 * time.Second)
	for len(b.Known()) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the inventory never arrived")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The delete fails only once the peer has dropped the blob, so its
	// coming back is the re-announcement.
	del := func() error {
		for len(b.Known()) != 0 {
			if time.Now().After(deadline) {
				return errors.New("never dropped")
			}
			time.Sleep(10 * time.Millisecond)
		}
		return errors.New("disk")
	}
	if err := a.Withdraw(s.ID, del); err == nil || err.Error() != "disk" {
		t.Fatalf("withdrawal: %v", err)
	}
	for len(b.Known()) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("a blob still held is no longer known after a failed withdrawal")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestInterestPastTheCapAfterWithdrawal: a peer whose inventory reached
// the cap is still asked about blobs it didn't list once a withdrawal has
// taken it below the cap.
func TestInterestPastTheCapAfterWithdrawal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, s := sealed(t, data(t, 100))
	b := blobOf(s)
	me := hub(content.NewMemStore(), Config{})
	ca, cb := net.Pipe()
	go func() { _ = me.Serve(ctx, peer(5), ca) }()
	interest := make(chan struct{}, 1)
	go func() {
		for {
			kind, body, err := readFrame(cb)
			if err != nil {
				return
			}
			if kind == kindInterest {
				if id, _, _ := decodeID(body); id == b.ID {
					interest <- struct{}{}
				}
			}
		}
	}()
	var first content.ID
	binary.BigEndian.PutUint32(first[:], 1)
	for ready := false; !ready; {
		me.mu.Lock()
		if sess := me.peers[peer(5)]; sess != nil {
			for k := range maxInventory {
				var id content.ID
				binary.BigEndian.PutUint32(id[:], uint32(k)+1)
				sess.inventory[id] = content.Blob{ID: id, Size: 1, PieceSize: content.MinPieceSize}
			}
			ready = true
		}
		me.mu.Unlock()
	}
	// The peer withdraws one: an empty one-piece bitfield.
	if err := writeFrame(cb, kindBitfield, append(first[:], swarm.NewBitfield(1).Encode()...)); err != nil {
		t.Fatal(err)
	}
	for below := false; !below; {
		me.mu.Lock()
		below = len(me.peers[peer(5)].inventory) < maxInventory
		me.mu.Unlock()
		if ctx.Err() != nil {
			t.Fatal("the withdrawal never took the inventory below the cap")
		}
	}
	go func() { _ = me.Fetch(ctx, b) }()
	select {
	case <-interest:
	case <-ctx.Done():
		t.Fatal("a peer that reached the cap wasn't asked after a withdrawal")
	}
}

// TestWithdrawalOfAnotherDescription: a withdrawal of a blob the peer
// lists under one description, received while fetching another
// description of its ID, doesn't end the session.
func TestWithdrawalOfAnotherDescription(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sa, s := sealed(t, data(t, content.MinPieceSize)) // one piece, the true description
	other, _ := sealed(t, data(t, content.MinPieceSize))
	for _, ob := range other.Blobs() {
		for _, i := range other.Pieces(ob.ID) {
			p, _ := other.Get(ob.ID, i)
			if err := sa.Put(ob, i, p, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, h := hub(sa, Config{}), hub(content.NewMemStore(), Config{})
	_, hErr := link(ctx, a, peer(1), h, peer(2))
	deadline := time.Now().Add(5 * time.Second)
	for len(h.Known()) != 2 {
		if time.Now().After(deadline) {
			t.Fatal("the inventory never arrived")
		}
		time.Sleep(20 * time.Millisecond)
	}
	falseBlob := content.Blob{ID: s.ID, Size: 9 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	go func() { _ = h.Fetch(ctx, falseBlob) }()
	time.Sleep(100 * time.Millisecond)
	if err := a.Withdraw(s.ID, func() error { return sa.Delete(s.ID) }); err != nil {
		t.Fatal(err)
	}
	for len(h.Known()) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the withdrawn blob never left the inventory")
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case err := <-hErr:
		t.Fatalf("the session ended: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if len(h.Known()) != 1 {
		t.Fatal("the session's inventory was lost")
	}
}

// TestUnlistedBitfieldOfAnotherDescription: from a peer at the inventory
// cap that didn't list the blob, a bitfield of another length (its own
// description) is ignored, not taken for a bad frame; from one that listed
// the blob as fetched, it ends the session.
func TestUnlistedBitfieldOfAnotherDescription(t *testing.T) {
	for _, listed := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		me := hub(content.NewMemStore(), Config{})
		ca, cb := net.Pipe()
		served := make(chan error, 1)
		go func() { served <- me.Serve(ctx, peer(5), ca) }()
		go func() {
			for {
				if _, _, err := readFrame(cb); err != nil {
					return
				}
			}
		}()
		b := content.Blob{ID: content.ID{7}, Size: 9 * content.MinPieceSize, PieceSize: content.MinPieceSize}
		for ready := false; !ready; {
			me.mu.Lock()
			if sess := me.peers[peer(5)]; sess != nil {
				for k := range maxInventory {
					var id content.ID
					binary.BigEndian.PutUint32(id[:], uint32(k)+1)
					sess.inventory[id] = content.Blob{ID: id, Size: 1, PieceSize: content.MinPieceSize}
				}
				if listed {
					delete(sess.inventory, content.ID{0, 0, 0, 1})
					sess.inventory[b.ID] = b
				}
				ready = true
			}
			me.mu.Unlock()
		}
		go func() { _ = me.Fetch(ctx, b) }()
		for fetching := false; !fetching; {
			me.mu.Lock()
			fetching = me.fetch[b.ID] != nil
			me.mu.Unlock()
		}
		if err := writeFrame(cb, kindBitfield, append(b.ID[:], swarm.NewBitfield(1).Encode()...)); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-served:
			if !listed {
				t.Fatalf("an unlisted peer's bitfield of another description ended the session: %v", err)
			}
		case <-time.After(time.Second):
			if listed {
				t.Fatal("a listed peer's malformed bitfield didn't end the session")
			}
		}
		cancel()
	}
}

// TestFetchSharesPeerQueue: a fetch's requests to a peer that's
// delivering have the time of other blobs' requests outstanding there,
// which its one queue serves first; a peer's deliveries to another blob
// show it isn't stalled, and the time of the last one is kept per peer, so
// a fetch removing the peer after its session is gone still sees it (Hub.drop
// removes it from fetches first; this checks the record outlives the
// session); and one delivering nothing gets no extra time from requests it
// holds elsewhere.
func TestFetchSharesPeerQueue(t *testing.T) {
	const piece = content.MaxPieceSize
	now := time.Unix(1000, 0)
	h := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 15 * time.Second,
		MinRate: 64 << 10, MinDepth: 1, MaxDepth: 1, Now: func() time.Time { return now }}})
	a := content.Blob{ID: content.ID{1}, Size: 8 * piece, PieceSize: piece}
	b := content.Blob{ID: content.ID{2}, Size: 8 * piece, PieceSize: piece}
	var p Peer
	p[0] = 9
	s := &session{peer: p, reqs: map[uint32]reqKey{}, byPiece: map[reqKey]uint32{}}
	all := swarm.NewBitfield(8)
	for i := range uint32(8) {
		all.Set(i)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.peers[p] = s
	fa, err := h.newFetch(a, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	h.fetch[a.ID] = fa
	s.reqs[1], s.reqs[2] = reqKey{a.ID, 0}, reqKey{a.ID, 1} // a's two pieces queued first
	fetchB := func() *fetch {
		t.Helper()
		fb, err := h.newFetch(b, 8, swarm.NewBitfield(8))
		if err != nil {
			t.Fatal(err)
		}
		if err := fb.f.SetPeer(p, all); err != nil {
			t.Fatal(err)
		}
		if len(fb.f.Next(p)) != 1 {
			t.Fatal("b asked nothing")
		}
		return fb
	}

	start := now
	h.lastPiece[p] = now // delivering a's pieces
	fb := fetchB()
	now = start.Add(15*time.Second + 64*time.Second + 10*time.Second) // past b's own piece time
	h.lastPiece[p] = now.Add(-5 * time.Second)
	fb.f.Next(p)
	if len(fb.f.Cancels(p)) != 0 || fb.f.Strikes(p) != 0 {
		t.Fatal("b's request queued behind a's went back or was struck")
	}
	// Its session gone, past b's request's time (15 + 3 pieces at MinRate),
	// with a piece of a delivered 30s ago: removed unstruck.
	delete(h.peers, p)
	now = start.Add(15*time.Second + 3*64*time.Second + time.Second)
	h.lastPiece[p] = now.Add(-30 * time.Second)
	fb.f.RemovePeer(p)
	if fb.f.Strikes(p) != 0 {
		t.Fatal("a peer that left after delivering another blob's piece was struck")
	}

	// Delivering nothing: requests it holds elsewhere add no time.
	h.peers[p] = s
	delete(h.lastPiece, p)
	start = now
	fc := fetchB()
	now = start.Add(15*time.Second + 64*time.Second + time.Second)
	fc.f.Next(p)
	if len(fc.f.Cancels(p)) != 1 || fc.f.Strikes(p) != 1 {
		t.Fatalf("a silent peer's request: cancels/strikes after its own time, strikes %d", fc.f.Strikes(p))
	}
}

// TestFetchSharesLargePieceTime: a fetch of small pieces at a peer serving
// another blob's 4 MiB pieces gives it a large piece's time at MinRate
// between deliveries, not its own pieces' time: it isn't struck while the
// peer is mid-way through a large piece.
func TestFetchSharesLargePieceTime(t *testing.T) {
	now := time.Unix(1000, 0)
	h := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 15 * time.Second,
		MinRate: 64 << 10, MinDepth: 1, MaxDepth: 1, Now: func() time.Time { return now }}})
	large := content.Blob{ID: content.ID{1}, Size: 8 * content.MaxPieceSize, PieceSize: content.MaxPieceSize}
	small := content.Blob{ID: content.ID{2}, Size: 8 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	var p Peer
	p[0] = 9
	s := &session{peer: p, reqs: map[uint32]reqKey{}, byPiece: map[reqKey]uint32{}}
	all := swarm.NewBitfield(8)
	for i := range uint32(8) {
		all.Set(i)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.peers[p] = s
	fl, err := h.newFetch(large, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	h.fetch[large.ID] = fl
	s.reqs[1] = reqKey{large.ID, 0} // a 4 MiB piece under way: 64s at MinRate
	start := now
	h.lastPiece[p] = start // its previous piece just arrived
	now = start.Add(16 * time.Second)
	fs, err := h.newFetch(small, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.f.SetPeer(p, all); err != nil {
		t.Fatal(err)
	}
	fs.f.Next(p)
	for _, at := range []time.Duration{32, 48, 62} { // past 15s and a 16 KiB piece's time
		now = start.Add(at * time.Second)
		fs.f.Next(p)
		if fs.f.Strikes(p) != 0 || len(fs.f.Cancels(p)) != 0 {
			t.Fatalf("at %ds, a peer mid-way through a 4 MiB piece elsewhere was struck or lost the request", at)
		}
	}
}

// TestFetchFreshPeerLargePiece: on a fresh session, a large piece asked
// first (pump) starts the peer's progress clock, so a fetch of small pieces
// begun while it's on its way isn't struck before the large piece's time
// at MinRate; a peer that then delivers nothing is struck after it.
func TestFetchFreshPeerLargePiece(t *testing.T) {
	now := time.Unix(1000, 0)
	h := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 15 * time.Second,
		MinRate: 64 << 10, MinDepth: 1, MaxDepth: 1, Now: func() time.Time { return now }}})
	large := content.Blob{ID: content.ID{1}, Size: 8 * content.MaxPieceSize, PieceSize: content.MaxPieceSize}
	small := content.Blob{ID: content.ID{2}, Size: 8 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	var p Peer
	p[0] = 9
	s := &session{peer: p, reqs: map[uint32]reqKey{}, byPiece: map[reqKey]uint32{}}
	all := swarm.NewBitfield(8)
	for i := range uint32(8) {
		all.Set(i)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.peers[p] = s
	fl, err := h.newFetch(large, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	h.fetch[large.ID] = fl
	if err := fl.f.SetPeer(p, all); err != nil {
		t.Fatal(err)
	}
	start := now
	if len(h.pump(fl)) == 0 || len(s.reqs) != 1 { // the first request: a busy spell begins
		t.Fatal("the large piece wasn't asked")
	}
	now = start.Add(16 * time.Second)
	fs, err := h.newFetch(small, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	h.fetch[small.ID] = fs
	if err := fs.f.SetPeer(p, all); err != nil {
		t.Fatal(err)
	}
	fs.f.Next(p)
	for _, at := range []time.Duration{32, 48, 62, 78} { // within 15s + 64s of the spell's start
		now = start.Add(at * time.Second)
		fs.f.Next(p)
		if fs.f.Strikes(p) != 0 {
			t.Fatalf("at %ds, a fresh peer sending its first, large piece was struck", at)
		}
	}
	now = start.Add(15*time.Second + 64*time.Second + 70*time.Second) // nothing delivered
	fs.f.Next(p)
	fl.f.Next(p)
	if fs.f.Strikes(p)+fl.f.Strikes(p) == 0 {
		t.Fatal("a peer that delivered nothing past its window wasn't struck")
	}
}

// TestDropKeepsLargePieceTime: dropping a session removes its peer from
// every fetch while the session's outstanding requests still count, so a
// small-piece fetch's overdue request from a peer that delivered recently
// and was mid-way through a 4 MiB piece elsewhere isn't struck.
func TestDropKeepsLargePieceTime(t *testing.T) {
	now := time.Unix(1000, 0)
	h := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 15 * time.Second,
		MinRate: 64 << 10, MinDepth: 1, MaxDepth: 1, Now: func() time.Time { return now }}})
	large := content.Blob{ID: content.ID{1}, Size: 8 * content.MaxPieceSize, PieceSize: content.MaxPieceSize}
	small := content.Blob{ID: content.ID{2}, Size: 8 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	var p Peer
	p[0] = 9
	s := &session{peer: p, reqs: map[uint32]reqKey{}, byPiece: map[reqKey]uint32{}}
	all := swarm.NewBitfield(8)
	for i := range uint32(8) {
		all.Set(i)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.peers[p] = s
	fl, err := h.newFetch(large, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	h.fetch[large.ID] = fl
	fs, err := h.newFetch(small, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	h.fetch[small.ID] = fs
	if err := fs.f.SetPeer(p, all); err != nil {
		t.Fatal(err)
	}
	start := now
	fs.f.Next(p) // a small piece asked, with nothing outstanding elsewhere yet
	s.reqs[1] = reqKey{large.ID, 0}
	now = start.Add(40 * time.Second) // the small request is overdue (15s and 0.25s)
	h.lastPiece[p] = now.Add(-30 * time.Second)
	h.drop(s)
	if fs.f.Strikes(p) != 0 {
		t.Fatal("a peer dropped mid-way through a 4 MiB piece, 30s after a delivery, was struck")
	}
	if h.peers[p] != nil {
		t.Fatal("the session wasn't dropped")
	}
}

// TestSilentPeerLosesSharedTime: a request asked just after a fresh peer's
// busy spell began gets the time of other blobs' requests queued ahead,
// but once the peer has delivered nothing for its window that allowance is
// gone: the request goes back at its own queue's time, struck.
func TestSilentPeerLosesSharedTime(t *testing.T) {
	const piece = content.MaxPieceSize
	now := time.Unix(1000, 0)
	h := hub(content.NewMemStore(), Config{Swarm: swarm.Config{RequestTimeout: 15 * time.Second,
		MinRate: 64 << 10, MinDepth: 1, MaxDepth: 1, Now: func() time.Time { return now }}})
	x := content.Blob{ID: content.ID{1}, Size: 8 * piece, PieceSize: piece}
	b := content.Blob{ID: content.ID{2}, Size: 8 * piece, PieceSize: piece}
	var p Peer
	p[0] = 9
	s := &session{peer: p, reqs: map[uint32]reqKey{}, byPiece: map[reqKey]uint32{}}
	all := swarm.NewBitfield(8)
	for i := range uint32(8) {
		all.Set(i)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.peers[p] = s
	fx, err := h.newFetch(x, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	h.fetch[x.ID] = fx
	if err := fx.f.SetPeer(p, all); err != nil {
		t.Fatal(err)
	}
	start := now
	h.pump(fx) // the busy spell begins
	for i := uint32(1); i < 8; i++ {
		s.reqs[100+i] = reqKey{x.ID, i} // x's other pieces queued too
	}
	now = start.Add(time.Second)
	fb, err := h.newFetch(b, 8, swarm.NewBitfield(8))
	if err != nil {
		t.Fatal(err)
	}
	h.fetch[b.ID] = fb
	if err := fb.f.SetPeer(p, all); err != nil {
		t.Fatal(err)
	}
	fb.f.Next(p)                                                                 // its shared time: 15s and nine 4 MiB pieces at MinRate
	now = start.Add(time.Second + 15*time.Second + 64*time.Second + time.Second) // past its own time and the window
	fb.f.Next(p)
	if len(fb.f.Cancels(p)) != 1 || fb.f.Strikes(p) != 1 {
		t.Fatalf("a silent peer kept its shared time: strikes %d", fb.f.Strikes(p))
	}
}
