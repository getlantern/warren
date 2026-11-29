package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
)

// publishData has n publish size random bytes, returning them and the
// blob's ID.
func publishData(t *testing.T, n *Node, size int) ([]byte, content.ID) {
	t.Helper()
	d := make([]byte, size)
	if _, err := rand.Read(d); err != nil {
		t.Fatal(err)
	}
	id, _, err := n.PublishBlob(context.Background(), bytes.NewReader(d), nil)
	if err != nil {
		t.Fatal(err)
	}
	return d, id
}

// announced syncs from from to n and returns n's announcement of id.
func announced(t *testing.T, ctx context.Context, n *Node, from keys.PublicKey, id content.ID) *content.Announcement {
	t.Helper()
	if err := n.Call(ctx, from); err != nil {
		t.Fatal(err)
	}
	a, err := n.Announcement(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestFetch: a member fetches a blob another published, from its
// announcement, with no content stream opened by hand: the fetch's dialing
// opens one.
func TestFetch(t *testing.T) {
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d, id := publishData(t, a, 3*content.DefaultPieceSize+7)
	if _, err := b.Announcement(ctx, id); !errors.Is(err, ErrNoAnnouncement) {
		t.Fatalf("an announcement not yet synced: %v", err)
	}
	ann := announced(t, ctx, b, x.m1.Public(), id)
	if err := b.Fetch(ctx, ann); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := content.Read(b.cfg.Store, ann, &got); err != nil || !bytes.Equal(got.Bytes(), d) {
		t.Fatalf("the fetched blob reads back wrong: %v", err)
	}
}

// TestOpenStreams: a reader serves a blob's plaintext as it's fetched,
// from wherever it's sought to.
func TestOpenStreams(t *testing.T) {
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d, id := publishData(t, a, 4*content.DefaultPieceSize+11)
	ann := announced(t, ctx, b, x.m1.Public(), id)
	r, err := b.Open(ctx, ann)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Size() != int64(len(d)) {
		t.Fatalf("size %d, want %d", r.Size(), len(d))
	}
	mid := int64(2*content.DefaultPieceSize + 100) // into the third piece
	if _, err := r.Seek(mid, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rest, d[mid:]) {
		t.Fatal("reading from a seek past the start got the wrong bytes")
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(all, d) {
		t.Fatalf("reading from the start: %v", err)
	}
}

// TestFetchFromAFetcher: once the publisher has left, a third member
// fetches the blob from the one that fetched it.
func TestFetchFromAFetcher(t *testing.T) {
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	c := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d, id := publishData(t, a, 2*content.DefaultPieceSize)
	ann := announced(t, ctx, b, x.m1.Public(), id)
	if err := b.Fetch(ctx, ann); err != nil {
		t.Fatal(err)
	}
	if err := a.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Call(ctx, x.m2.Public()); err != nil { // the announcement, from b
		t.Fatal(err)
	}
	cann, err := c.Announcement(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Fetch(ctx, cann); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := content.Read(c.cfg.Store, cann, &got); err != nil || !bytes.Equal(got.Bytes(), d) {
		t.Fatalf("the blob fetched from a fetcher reads back wrong: %v", err)
	}
}

// TestReaderClose: closing a reader ends its fetch, and a read after it
// fails rather than waiting.
func TestReaderClose(t *testing.T) {
	seed := network(t, 10)
	x := newGroup(t)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// An announcement nobody serves: its fetch can't finish.
	ann := &content.Announcement{ID: content.ID{1}, Size: 3 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	r, err := b.Open(ctx, ann)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { _ = r.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("closing the reader didn't end its fetch")
	}
	if _, err := r.Read(make([]byte, 10)); err == nil {
		t.Fatal("a read after Close succeeded")
	}
	b.fetcher.mu.Lock()
	running := b.fetcher.running
	b.fetcher.mu.Unlock()
	if running != 0 {
		t.Fatalf("%d fetches still counted after Close", running)
	}
}

// TestFetchRedials: while a fetch runs, a content stream that ends is
// dialed again.
func TestFetchRedials(t *testing.T) {
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// A fetch nobody can finish keeps b dialing.
	ann := &content.Announcement{ID: content.ID{1}, Size: 3 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	r, err := b.Open(ctx, ann)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rank := func() []byte {
		a.cmu.Lock()
		defer a.cmu.Unlock()
		if s := a.contents[x.m2.Public()]; s != nil {
			return s.rank
		}
		return nil
	}
	eventually(t, "the fetch didn't open a content stream", func() bool { return rank() != nil })
	first := rank()
	a.cmu.Lock()
	_ = a.contents[x.m2.Public()].c.Close()
	a.cmu.Unlock()
	eventually(t, "the ended content stream wasn't dialed again", func() bool {
		r := rank()
		return r != nil && !bytes.Equal(r, first)
	})
}
