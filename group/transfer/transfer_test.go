package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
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
	go func() {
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
	cancels := make(chan uint32, 64)
	requested := make(chan uint32, 64)
	rawPeer(ctx, t, me, peer(9), peer(8), b, func(r *raw, kind byte, body []byte) {
		switch kind {
		case kindRequest:
			req, _, _, _ := decodeRequest(body)
			requested <- req
		case kindCancel:
			req, _ := decodeReq(body)
			cancels <- req
		}
	})
	fetched := make(chan error, 1)
	go func() { fetched <- me.Fetch(ctx, b) }()
	first := <-requested
	select {
	case req := <-cancels:
		if req != first {
			// any of its requests: they all time out together
			t.Logf("cancelled %d, first asked %d", req, first)
		}
	case <-ctx.Done():
		t.Fatal("a withheld request was never cancelled")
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

// TestServeQueueBounded: requests past MaxQueued are answered NotHave, not
// queued without bound.
func TestServeQueueBounded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, s := sealed(t, data(t, 2*content.MinPieceSize))
	h := hub(store, Config{MaxQueued: 2})
	ca, cb := net.Pipe()
	go func() { _ = h.Serve(ctx, peer(5), ca) }()
	notHave := make(chan struct{}, 100)
	go func() {
		for {
			kind, _, err := readFrame(cb)
			if err != nil {
				return
			}
			if kind == kindNotHave {
				notHave <- struct{}{}
			}
		}
	}()
	// Many requests at once, faster than the pipe drains pieces.
	go func() {
		for k := range uint32(50) {
			if writeFrame(cb, kindRequest, encodeRequest(k, s.ID, k%2)) != nil {
				return
			}
		}
	}()
	select {
	case <-notHave:
	case <-ctx.Done():
		t.Fatal("requests past MaxQueued were never refused")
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
// piece, then a Have for each after.
func TestRelayWhileFetching(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := data(t, 6*content.MinPieceSize)
	seedStore, s := sealed(t, d)
	b := blobOf(s)
	seed, mid, end := hub(seedStore, Config{}), hub(content.NewMemStore(), Config{}), hub(content.NewMemStore(), Config{})
	link(ctx, mid, peer(2), end, peer(3))
	endDone := make(chan error, 1)
	go func() { endDone <- end.Fetch(ctx, b) }()
	time.Sleep(50 * time.Millisecond) // end is interested before mid holds anything
	link(ctx, seed, peer(1), mid, peer(2))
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
	h.trees = treeCache{max: 16, trees: map[content.ID]*content.Tree{}}
	if err := store.Put(blobOf(s), 0, make([]byte, content.PieceLen(s.Size, s.PieceSize, 0)), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := h.servable(s.ID, 1); ok {
		t.Fatal("a blob whose pieces don't make its ID was served")
	}
}
