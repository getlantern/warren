package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
	"github.com/getlantern/warren/group/transfer"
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
	a, err := n.Announcement(ctx, from, id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestFetch: a member fetches a blob another published, from its
// announcement, with no content stream opened by hand: the fetch's dialing
// opens one.
func TestFetch(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d, id := publishData(t, a, 3*content.DefaultPieceSize+7)
	if _, err := b.Announcement(ctx, x.m1.Public(), id); !errors.Is(err, ErrNoAnnouncement) {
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
	t.Parallel()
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
	t.Parallel()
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
	cann, err := c.Announcement(ctx, x.m1.Public(), id) // a's announcement, synced from b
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
	t.Parallel()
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
	t.Parallel()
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

// TestAnnouncementByAuthor: an announcement is looked for in the author's
// log the app names; another member's isn't searched.
func TestAnnouncementByAuthor(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, id := publishData(t, a, content.MinPieceSize)
	announced(t, ctx, b, x.m1.Public(), id)
	if _, err := b.Announcement(ctx, x.owner.Public(), id); !errors.Is(err, ErrNoAnnouncement) {
		t.Fatalf("an announcement found in another author's log: %v", err)
	}
}

// TestAnnouncementAfterRemoval: an announcement past a removal's cutoff
// isn't found: the logs are brought up to the roster first.
func TestAnnouncementAfterRemoval(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	m := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, id := publishData(t, m, content.MinPieceSize)
	announced(t, ctx, owner, x.m1.Public(), id)
	// Removed with a cutoff before its first entry: the announcement is past it.
	if err := owner.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Remove(x.m1.Public(), 0, [32]byte{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Announcement(ctx, x.m1.Public(), id); !errors.Is(err, ErrNoAnnouncement) {
		t.Fatalf("an announcement past the removal's cutoff: %v", err)
	}
}

// TestLeaveEndsFetches: leaving ends the fetches and readers running, with
// their dialing, whatever their contexts.
func TestLeaveEndsFetches(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ann := &content.Announcement{ID: content.ID{1}, Size: 3 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	r, err := b.Open(context.Background(), ann)
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() { _, err := r.Read(make([]byte, 10)); read <- err }()
	fetched := make(chan error, 1)
	go func() { fetched <- b.Fetch(context.Background(), ann) }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := b.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range []chan error{read, fetched} {
		select {
		case err := <-c:
			if err == nil {
				t.Fatal("a read or fetch succeeded after Leave")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a read or fetch outlived Leave")
		}
	}
	_ = r.Close()
	eventually(t, "fetches still counted after Leave", func() bool {
		b.fetcher.mu.Lock()
		defer b.fetcher.mu.Unlock()
		return b.fetcher.running == 0 && len(b.fetcher.dialing) == 0
	})
	if _, err := b.Open(context.Background(), ann); !errors.Is(err, ErrLeft) {
		t.Fatalf("Open after Leave: %v", err)
	}
}

// TestDialingFollowsPicks: a member no longer picked for a content stream
// (one reached more recently takes its place) has its worker, and stream,
// ended: no more than the picked number run.
func TestDialingFollowsPicks(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	o := x.join(t, host(t, seed), x.owner, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	b.fetcher.peers, b.fetcher.interval = 1, 200*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ann := &content.Announcement{ID: content.ID{1}, Size: 3 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	r, err := b.Open(ctx, ann)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dialing := func() []keys.PublicKey {
		b.fetcher.mu.Lock()
		defer b.fetcher.mu.Unlock()
		var ms []keys.PublicKey
		for m := range b.fetcher.dialing {
			ms = append(ms, m)
		}
		return ms
	}
	eventually(t, "nobody was dialed", func() bool { return len(dialing()) == 1 })
	first := dialing()[0]
	other := x.owner.Public()
	if first == other {
		other = x.m1.Public()
	}
	if err := b.Call(ctx, other); err != nil { // now the most recently reached
		t.Fatal(err)
	}
	eventually(t, "the newly reached member wasn't picked in place of the other", func() bool {
		ms := dialing()
		return len(ms) == 1 && ms[0] == other
	})
	prev := a
	if first == x.owner.Public() {
		prev = o
	}
	eventually(t, "the displaced member's stream wasn't ended", func() bool { return contentWith(prev, x.m2.Public()) == 0 })
}

// ownAnnouncement is n's announcement of the blob it published as id.
func ownAnnouncement(t *testing.T, ctx context.Context, n *Node, id content.ID) *content.Announcement {
	t.Helper()
	a, err := n.Announcement(ctx, n.cfg.Me.Public(), id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestOpenHeld: a reader of a blob held already reads it whole: its fetch
// finishing at once doesn't end the reader.
func TestOpenHeld(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d, id := publishData(t, a, 2*content.DefaultPieceSize+3)
	r, err := a.Open(ctx, ownAnnouncement(t, ctx, a, id))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	<-r.fetched // the fetch has finished (the blob was whole)
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, d) {
		t.Fatalf("reading a held blob after its fetch finished: %v", err)
	}
}

// TestOpenConflicting: an announcement giving a held blob's ID and key with
// another size is refused, rather than read cut short.
func TestOpenConflicting(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, id := publishData(t, a, 2*content.DefaultPieceSize)
	short := *ownAnnouncement(t, ctx, a, id)
	short.Size = content.DefaultPieceSize // one piece of two
	r, err := a.Open(ctx, &short)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.ReadAll(r); !errors.Is(err, transfer.ErrConflict) {
		t.Fatalf("reading a held blob under a shrunk size: %v", err)
	}
	// The read path alone, as when a read comes before its fetch has seen
	// the conflict: a reader with no fetch behind it.
	rctx, rcancel := context.WithCancelCause(ctx)
	defer rcancel(nil)
	bare := &BlobReader{n: a, a: &short, ctx: rctx, cancel: rcancel, stop: func() {}, fetched: make(chan struct{}), idx: -1}
	if _, err := io.ReadAll(bare); !errors.Is(err, transfer.ErrConflict) {
		t.Fatalf("a read ahead of the fetch, under a shrunk size: %v", err)
	}
}

// TestReadAfterClose: a read after Close fails, even within the piece read
// last.
func TestReadAfterClose(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, id := publishData(t, a, content.DefaultPieceSize)
	r, err := a.Open(ctx, ownAnnouncement(t, ctx, a, id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	if _, err := r.Read(make([]byte, 10)); err == nil {
		t.Fatal("a read after Close succeeded")
	}
}

// TestDialingRotates: with more members than picks, fetches bringing
// nothing rotate the picks, so a holder ranked below reaches the fetch.
func TestDialingRotates(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	holder := x.join(t, host(t, seed), x.owner, x.r)
	x.join(t, host(t, seed), x.m1, x.r) // reached last, so picked first: holds nothing
	b := x.join(t, host(t, seed), x.m2, x.r)
	b.fetcher.peers, b.fetcher.interval, b.fetcher.stall = 1, 200*time.Millisecond, time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d, id := publishData(t, holder, content.DefaultPieceSize)
	ann := announced(t, ctx, b, x.owner.Public(), id)
	if err := b.Call(ctx, x.m1.Public()); err != nil { // m1 now the most recently reached
		t.Fatal(err)
	}
	if got := b.contentPeers(); len(got) != 1 || got[0] != x.m1.Public() {
		t.Fatal("the member holding nothing isn't picked first (the test needs it to be)")
	}
	if err := b.Fetch(ctx, ann); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := content.Read(b.cfg.Store, ann, &got); err != nil || !bytes.Equal(got.Bytes(), d) {
		t.Fatalf("the blob fetched after rotating reads back wrong: %v", err)
	}
}

// TestDialingRotatesThroughAll: with picks for one at a time, stalls walk
// the line through every member, so a holder reached last is reached.
func TestDialingRotatesThroughAll(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	x.admins(t) // me(4) and me(5) join the roster
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	seed := network(t, 12)
	holder := x.join(t, host(t, seed), x.owner, x.r)
	others := []*keys.Identity{x.m1, me(4), me(5)} // online, holding nothing
	for _, id := range others {
		x.join(t, host(t, seed), id, x.r)
	}
	b := x.join(t, host(t, seed), x.m2, x.r)
	b.fetcher.peers, b.fetcher.interval, b.fetcher.stall = 1, 200*time.Millisecond, time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d, id := publishData(t, holder, content.DefaultPieceSize)
	ann := announced(t, ctx, b, x.owner.Public(), id)
	for _, o := range others { // each reached after the holder: picked before it
		if err := b.Call(ctx, o.Public()); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Fetch(ctx, ann); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := content.Read(b.cfg.Store, ann, &got); err != nil || !bytes.Equal(got.Bytes(), d) {
		t.Fatalf("the blob fetched after rotating through every member reads back wrong: %v", err)
	}
}

// TestOpenZeroSize: an announcement giving a held blob's ID and key with
// size 0 is refused rather than read as empty; a blob that is empty reads
// as empty.
func TestOpenZeroSize(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, id := publishData(t, a, content.DefaultPieceSize)
	zero := *ownAnnouncement(t, ctx, a, id)
	zero.Size = 0
	rctx, rcancel := context.WithCancelCause(ctx)
	defer rcancel(nil)
	bare := &BlobReader{n: a, a: &zero, ctx: rctx, cancel: rcancel, stop: func() {}, fetched: make(chan struct{}), idx: -1}
	if _, err := io.ReadAll(bare); !errors.Is(err, transfer.ErrConflict) {
		t.Fatalf("a held blob announced with size 0: %v", err)
	}
	_, emptyID := publishData(t, a, 0)
	r, err := a.Open(ctx, ownAnnouncement(t, ctx, a, emptyID))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, err := io.ReadAll(r); err != nil || len(got) != 0 {
		t.Fatalf("an empty blob read %d bytes: %v", len(got), err)
	}
}

// TestReadGoneAfterFetch: a piece gone from the store after the reader's
// fetch finished fails the read, rather than leaving it waiting for a
// fetch that has ended.
func TestReadGoneAfterFetch(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, id := publishData(t, a, 2*content.DefaultPieceSize)
	r, err := a.Open(ctx, ownAnnouncement(t, ctx, a, id))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	<-r.fetched
	if err := a.cfg.Store.Delete(id); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() { _, err := io.ReadAll(r); read <- err }()
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("a deleted blob read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a read of a piece gone after the fetch waited on")
	}
}

// TestServingSwitch: a member started not serving gives a fetch nothing;
// serving again, the fetch finishes.
func TestServingSwitch(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.joinWith(t, host(t, seed), x.m1, x.r, func(c *Config) { c.NoServe = true })
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d, id := publishData(t, a, content.DefaultPieceSize)
	ann := announced(t, ctx, b, x.m1.Public(), id)
	fetched := make(chan error, 1)
	go func() { fetched <- b.Fetch(ctx, ann) }()
	select {
	case err := <-fetched:
		t.Fatalf("a fetch from a member not serving ended: %v", err)
	case <-time.After(3 * time.Second):
	}
	a.SetServing(true)
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := content.Read(b.cfg.Store, ann, &got); err != nil || !bytes.Equal(got.Bytes(), d) {
		t.Fatalf("the blob fetched once serving resumed reads back wrong: %v", err)
	}
}

// TestBudget: past its budget a member deletes the least recently used of
// what it fetched, never what it published.
func TestBudget(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	stored := int64(content.PieceLen(content.DefaultPieceSize, content.DefaultPieceSize, 0)) // a one-piece blob, as stored
	b := x.joinWith(t, host(t, seed), x.m2, x.r, func(c *Config) { c.Budget = 3 * stored })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, own := publishData(t, b, content.DefaultPieceSize) // b's own: kept
	var ids []content.ID
	for range 3 {
		_, id := publishData(t, a, content.DefaultPieceSize)
		ids = append(ids, id)
	}
	if err := b.Call(ctx, x.m1.Public()); err != nil {
		t.Fatal(err)
	}
	fetch := func(id content.ID) *content.Announcement {
		t.Helper()
		ann, err := b.Announcement(ctx, x.m1.Public(), id)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Fetch(ctx, ann); err != nil {
			t.Fatal(err)
		}
		return ann
	}
	first := fetch(ids[0])
	time.Sleep(10 * time.Millisecond)
	fetch(ids[1])
	time.Sleep(10 * time.Millisecond)
	// Reading the first makes the second the least recently used.
	r, err := b.Open(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	time.Sleep(10 * time.Millisecond)
	fetch(ids[2]) // four blobs' worth held, three allowed
	held := func(id content.ID) bool { _, ok := b.cfg.Store.Info(id); return ok }
	eventually(t, "nothing was evicted past the budget", func() bool { return !held(ids[1]) })
	if !held(own) || !held(ids[0]) || !held(ids[2]) {
		t.Fatalf("evicted the wrong blobs: own %v, first %v, third %v", held(own), held(ids[0]), held(ids[2]))
	}
}

// TestFetchesReuseStreams: fetches one after another reuse the content
// streams the first opened, rather than each opening connections of its
// own: a member may open only a few to another a minute.
func TestFetchesReuseStreams(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var ids []content.ID
	for range 4 {
		_, id := publishData(t, a, content.DefaultPieceSize)
		ids = append(ids, id)
	}
	if err := b.Call(ctx, x.m1.Public()); err != nil {
		t.Fatal(err)
	}
	for k, id := range ids {
		ann, err := b.Announcement(ctx, x.m1.Public(), id)
		if err != nil {
			t.Fatal(err)
		}
		fctx, fcancel := context.WithTimeout(ctx, 5*time.Second)
		err = b.Fetch(fctx, ann)
		fcancel()
		if err != nil {
			t.Fatalf("fetch %d of 4 one after another: %v", k+1, err)
		}
	}
}

// TestEvictWaitsOutPublishing: no eviction runs while a publish is: what
// it sealed isn't announced yet, so it would look evictable.
func TestEvictWaitsOutPublishing(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	b := x.joinWith(t, host(t, seed), x.m2, x.r, func(c *Config) { c.Budget = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// A blob held but not announced: evictable, but for the publish.
	if _, err := content.SealTo(b.cfg.Store, bytes.NewReader(make([]byte, content.DefaultPieceSize)), 0); err != nil {
		t.Fatal(err)
	}
	done := b.publish()
	if err := b.evict(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(b.cfg.Store.Blobs()); n != 1 {
		t.Fatalf("an eviction during a publish deleted: %d blobs left", n)
	}
	done()
	if err := b.evict(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(b.cfg.Store.Blobs()); n != 0 {
		t.Fatalf("after the publish, the unannounced blob wasn't evicted: %d left", n)
	}
}

// TestBudgetCountsStoredBytes: a short blob is charged what's stored, not
// a full piece: within the budget, it's kept.
func TestBudgetCountsStoredBytes(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	b := x.joinWith(t, host(t, seed), x.m2, x.r, func(c *Config) { c.Budget = 1000 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := content.SealTo(b.cfg.Store, bytes.NewReader(make([]byte, 100)), 0); err != nil {
		t.Fatal(err)
	}
	if err := b.evict(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(b.cfg.Store.Blobs()); n != 1 {
		t.Fatal("a 100-byte blob was evicted under a 1000-byte budget")
	}
}

// TestReaderCloseEvicts: closing a reader enforces the budget, as a fetch
// ending does.
func TestReaderCloseEvicts(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.joinWith(t, host(t, seed), x.m2, x.r, func(c *Config) { c.Budget = content.DefaultPieceSize + 100 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, first := publishData(t, a, content.DefaultPieceSize)
	_, second := publishData(t, a, content.DefaultPieceSize)
	if err := b.Call(ctx, x.m1.Public()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []content.ID{first, second} {
		ann, err := b.Announcement(ctx, x.m1.Public(), id)
		if err != nil {
			t.Fatal(err)
		}
		r, err := b.Open(ctx, ann)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
		_ = r.Close()
	}
	eventually(t, "closing the readers didn't enforce the budget", func() bool {
		_, ok := b.cfg.Store.Info(first)
		return !ok
	})
}

// TestEvictAskedWhileEvicting: an eviction asked for while one runs is
// recorded, to run after it.
func TestEvictAskedWhileEvicting(t *testing.T) {
	t.Parallel()
	n := &Node{cfg: Config{Budget: 1, Store: content.NewMemStore()}}
	n.usage.evicting = true
	if err := n.evict(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !n.usage.again {
		t.Fatal("an eviction asked for during another wasn't recorded")
	}
}

// TestIdleKeepsStreams: while no fetch runs, the streams kept for the next
// aren't rotated away by the stall rule.
func TestIdleKeepsStreams(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r) // the owner, offline, is the other candidate
	b.fetcher.peers, b.fetcher.interval, b.fetcher.stall = 1, 100*time.Millisecond, 500*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, id := publishData(t, a, content.DefaultPieceSize)
	if err := b.Call(ctx, x.m1.Public()); err != nil { // a, most recently reached: picked
		t.Fatal(err)
	}
	ann, err := b.Announcement(ctx, x.m1.Public(), id)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Fetch(ctx, ann); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second) // four stalls' worth, idle
	if contentWith(a, x.m2.Public()) != 1 {
		t.Fatal("the stream kept for the next fetch was rotated away while idle")
	}
}

// TestEvictWaitsOutUnknownOwn: while what this member published can't
// all be told, eviction deletes nothing: any blob might be its only copy of
// one it published.
func TestEvictWaitsOutUnknownOwn(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	b := x.joinWith(t, host(t, seed), x.m2, x.r, func(c *Config) { c.Budget = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	publishData(t, b, content.MinPieceSize)
	if _, err := content.SealTo(b.cfg.Store, bytes.NewReader(make([]byte, content.MinPieceSize)), 0); err != nil {
		t.Fatal(err)
	}
	// Its own log can't all be told: an entry under an epoch it has no key for.
	if err := b.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		f, err := r.Fold()
		if err != nil {
			return err
		}
		e, err := memberlog.Write(x.m2, r.Group(), logs.Log(x.m2.Public()).Head(), f.Current, keys.EpochKey{9}, memberlog.App, []byte("x"))
		if err != nil {
			return err
		}
		_, err = logs.Add(e)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ownBlobs(ctx); !errors.Is(err, errOwnUnknown) {
		t.Fatalf("the test needs this member's own blobs untellable: %v", err)
	}
	if err := b.evict(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(b.cfg.Store.Blobs()); n != 2 {
		t.Fatalf("eviction with this member's own blobs untellable left %d of 2 blobs", n)
	}
}

// mirrorGroup is newGroup with a mirror, me(6), added.
func mirrorGroup(t *testing.T) (*group, *keys.Identity) {
	t.Helper()
	x := newGroup(t)
	m := me(6)
	if _, err := (&roster.Writer{R: x.r, Me: x.owner}).Add(m.Public(), "mirror", roster.Mirror, keys.PublicKey{}); err != nil {
		t.Fatal(err)
	}
	return x, m
}

// TestMirror: a mirror fetches what members hold without being asked, and
// serves it once its publisher has gone.
func TestMirror(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x, mk := mirrorGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	m := x.joinWith(t, host(t, seed), mk, x.r, func(c *Config) { c.mirrorEvery = 200 * time.Millisecond })
	d, id := publishData(t, a, 2*content.DefaultPieceSize)
	eventually(t, "the mirror never fetched the member's blob", func() bool {
		b, ok := m.cfg.Store.Info(id)
		n, _ := content.Pieces(b.Size, b.PieceSize)
		return ok && len(m.cfg.Store.Pieces(id)) == int(n)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ann := ownAnnouncement(t, ctx, a, id)
	if err := a.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	b := x.join(t, host(t, seed), x.m2, x.r)
	if err := b.Fetch(ctx, ann); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := content.Read(b.cfg.Store, ann, &got); err != nil || !bytes.Equal(got.Bytes(), d) {
		t.Fatalf("the blob fetched from the mirror reads back wrong: %v", err)
	}
}

// TestMirrorBudget: a mirror with room for one blob of two keeps one and
// doesn't fetch back what it evicted.
func TestMirrorBudget(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x, mk := mirrorGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	stored := int64(content.PieceLen(content.DefaultPieceSize, content.DefaultPieceSize, 0))
	m := x.joinWith(t, host(t, seed), mk, x.r, func(c *Config) {
		c.mirrorEvery = 200 * time.Millisecond
		c.Budget = stored
	})
	_, id1 := publishData(t, a, content.DefaultPieceSize)
	_, id2 := publishData(t, a, content.DefaultPieceSize)
	_, big := publishData(t, a, 2*content.DefaultPieceSize) // past the budget: never fetched
	held := func(id content.ID) bool { _, ok := m.cfg.Store.Info(id); return ok }
	eventually(t, "the mirror never evicted one of two blobs", func() bool {
		m.usage.mu.Lock()
		defer m.usage.mu.Unlock()
		return len(m.usage.evicted) > 0
	})
	time.Sleep(time.Second)      // the eviction pass settles
	progress := m.hub.Progress() // pieces stored: a fetch back would add some, whatever state it leaves
	time.Sleep(2 * time.Second)  // rounds enough to fetch the evicted one back, if it would
	if got := m.hub.Progress(); got != progress {
		t.Fatalf("the mirror stored %d pieces after settling: it fetched an evicted blob back", got-progress)
	}
	m.usage.mu.Lock()
	evictions := len(m.usage.evicted)
	m.usage.mu.Unlock()
	if evictions != 1 || held(id1) == held(id2) {
		t.Fatalf("the mirror churned: %d evictions, holds first %v, second %v", evictions, held(id1), held(id2))
	}
	if held(big) {
		t.Fatal("the mirror fetched a blob larger than its budget")
	}
}

// TestMembersDontMirror: a member fetches nothing it isn't asked to.
func TestMembersDontMirror(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.joinWith(t, host(t, seed), x.m2, x.r, func(c *Config) { c.mirrorEvery = 100 * time.Millisecond })
	_, id := publishData(t, a, content.DefaultPieceSize)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := b.Call(ctx, x.m1.Public()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if _, ok := b.cfg.Store.Info(id); ok {
		t.Fatal("a member fetched a blob unasked")
	}
}

// listing is a hub whose inventory lists blobs of the given sizes, a piece
// of each held (with no proof, as if sealed there), linked to h as p.
func listing(t *testing.T, ctx context.Context, h *transfer.Hub, me, p keys.PublicKey, sizes ...uint64) []content.Blob {
	t.Helper()
	store := content.NewMemStore()
	var out []content.Blob
	for _, size := range sizes {
		b := content.Blob{Size: size, PieceSize: content.MinPieceSize}
		if _, err := rand.Read(b.ID[:]); err != nil {
			t.Fatal(err)
		}
		if err := store.Put(b, 0, []byte{1}, nil); err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	ph := transfer.New(transfer.Config{Store: store})
	ca, cb := net.Pipe()
	go func() { _ = ph.Serve(ctx, me, ca) }()
	go func() { _ = h.Serve(ctx, p, cb) }()
	return out
}

// TestMirrorNext: a mirror's peers take turns, the smallest of each one's
// first; blobs held whole, failed lately, too big for the budget as
// stored, or evicted while what's free of it can't hold them, are left; a
// partial one isn't.
func TestMirrorNext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := content.NewMemStore()
	n := &Node{cfg: Config{Store: store, Me: me(6)}}
	n.hub = transfer.New(transfer.Config{Store: store})
	p1, p2 := me(20).Public(), me(21).Public()
	if bytes.Compare(p1[:], p2[:]) > 0 {
		p1, p2 = p2, p1
	}
	const ps = content.MinPieceSize
	small := listing(t, ctx, n.hub, n.cfg.Me.Public(), p1, 10, 20, 3*ps-1)
	big := listing(t, ctx, n.hub, n.cfg.Me.Public(), p2, 3*ps)
	eventually(t, "the inventories never arrived", func() bool { return len(n.hub.Known()) == 4 })
	st := &mirroring{failed: map[content.Blob]time.Time{}}
	now := time.Now()
	pick := func() content.Blob {
		t.Helper()
		b, ok := n.mirrorNext(st, now)
		if !ok {
			t.Fatal("nothing picked")
		}
		return b
	}
	if b := pick(); b != small[0] {
		t.Fatalf("first pick %v, want the first peer's smallest", b)
	}
	if b := pick(); b != big[0] {
		t.Fatalf("second pick %v, want the second peer's turn", b)
	}
	// The first two are held whole, the third evicted, the big one failed.
	if err := store.Put(small[0], 0, make([]byte, 10), nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(small[1], 0, make([]byte, 20), nil); err != nil {
		t.Fatal(err)
	}
	n.usage.evicted = map[content.ID]time.Time{}
	remember(n.usage.evicted, small[2].ID, now, 0, maxEvicted)
	remember(st.failed, big[0], now, mirrorSkip, maxFailed)
	// Room for either as stored, but not, beside what's held, the evicted one.
	n.cfg.Budget = 3*ps + 100
	if b, ok := n.mirrorNext(st, now); ok {
		t.Fatalf("picked %v: every one is held, evicted or failed", b)
	}
	delete(st.failed, big[0])
	if err := store.Put(big[0], 0, make([]byte, ps), nil); err != nil {
		t.Fatal(err)
	}
	if b := pick(); b != big[0] {
		t.Fatalf("pick %v, want the partly held one", b)
	}
	// Budget exactly the big one's plaintext: as stored it doesn't fit.
	n.cfg.Budget = int64(big[0].Size)
	if b, ok := n.mirrorNext(st, now); ok {
		t.Fatalf("picked %v past the budget as stored", b)
	}
	// With room for it, the evicted one is fetched again; partly fetched
	// back, only what's missing needs room.
	remember(st.failed, big[0], now, mirrorSkip, maxFailed)
	stored2, _ := content.StoredLen(small[2].Size, small[2].PieceSize)
	n.cfg.Budget = n.storedBytes() + int64(stored2) + 10
	if b := pick(); b != small[2] {
		t.Fatalf("with room, picked %v, want the evicted one", b)
	}
	if err := store.Put(small[2], 0, make([]byte, ps), nil); err != nil {
		t.Fatal(err)
	}
	if b := pick(); b != small[2] {
		t.Fatalf("partly fetched back, picked %v, want it resumed", b)
	}
}

// TestMirrorFetchStalls: a mirror's fetch of a blob no one serves gives up
// once nothing new is stored for the stall time.
func TestMirrorFetchStalls(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x, mk := mirrorGroup(t)
	m := x.joinWith(t, host(t, seed), mk, x.r, func(c *Config) { c.mirrorStall = 500 * time.Millisecond })
	// Partly held (sealed here, as far as the store says), the rest
	// served by no one.
	b := content.Blob{ID: content.ID{1}, Size: 2 * content.MinPieceSize, PieceSize: content.MinPieceSize}
	if err := m.cfg.Store.Put(b, 0, make([]byte, content.MinPieceSize), nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- m.mirrorFetch(b) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a fetch no one served succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a fetch no one served didn't stall out")
	}
	m.usage.mu.Lock()
	_, used := m.usage.last[b.ID]
	m.usage.mu.Unlock()
	if used {
		t.Fatal("a fetch that stored nothing counted as a use: a dead partial would never age out")
	}
}

// TestIsMirror: a mirror is one only as of a refresh that folded.
func TestIsMirror(t *testing.T) {
	t.Parallel()
	n := &Node{cfg: Config{Me: me(6)}}
	for _, c := range []struct {
		v    *rolesView
		want bool
	}{
		{&rolesView{roles: map[keys.PublicKey]roster.Role{me(6).Public(): roster.Mirror}}, true},
		{&rolesView{roles: map[keys.PublicKey]roster.Role{me(6).Public(): roster.Member}}, false},
		{&rolesView{err: errors.New("refresh failed")}, false},
	} {
		n.roles.Store(c.v)
		if got := n.isMirror(); got != c.want {
			t.Fatalf("isMirror with %+v: %v", c.v, got)
		}
	}
}

// TestFetchedBackForgetsEviction: a blob fetched whole again is no longer
// counted evicted.
func TestFetchedBackForgetsEviction(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	_, id := publishData(t, a, content.DefaultPieceSize)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ann := announced(t, ctx, b, x.m1.Public(), id)
	b.usage.mu.Lock()
	b.usage.evicted = map[content.ID]time.Time{id: time.Now()}
	b.usage.mu.Unlock()
	if err := b.Fetch(ctx, ann); err != nil {
		t.Fatal(err)
	}
	b.usage.mu.Lock()
	_, still := b.usage.evicted[id]
	b.usage.mu.Unlock()
	if still {
		t.Fatal("a blob fetched whole again still counts as evicted")
	}
	// The same when it's fetched whole by a reader.
	_, id2 := publishData(t, a, content.DefaultPieceSize)
	ann2 := announced(t, ctx, b, x.m1.Public(), id2)
	b.usage.mu.Lock()
	b.usage.evicted[id2] = time.Now()
	b.usage.mu.Unlock()
	r, err := b.Open(ctx, ann2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); err != nil {
		t.Fatal(err)
	}
	<-r.fetched
	_ = r.Close()
	b.usage.mu.Lock()
	_, still = b.usage.evicted[id2]
	b.usage.mu.Unlock()
	if still {
		t.Fatal("a blob a reader fetched whole still counts as evicted")
	}
}

// TestRemember: past its bound, what's expired goes, and if that made no
// room, the oldest down to the bound less a 16th, exactly, ties or not;
// what was recorded last stays.
func TestRemember(t *testing.T) {
	t.Parallel()
	now := time.Now()
	keep := maxFailed - maxFailed/16
	fill := func(same bool) map[int]time.Time {
		m := map[int]time.Time{}
		for k := range maxFailed {
			if same {
				m[k] = now
			} else {
				m[k] = now.Add(time.Duration(k) * time.Millisecond)
			}
		}
		return m
	}
	m := fill(false)
	remember(m, -1, now.Add(time.Hour), 0, maxFailed)
	cut := maxFailed - keep
	_, lastGone := m[cut-1]
	_, nextKept := m[cut]
	_, added := m[-1]
	if lastGone || !nextKept || !added || len(m) != keep+1 {
		t.Fatalf("past the bound: oldest gone %v, next kept %v, added %v, len %d", !lastGone, nextKept, added, len(m))
	}
	m = fill(true)
	remember(m, -1, now.Add(time.Hour), 0, maxFailed)
	if len(m) != keep+1 {
		t.Fatalf("with every time the same, %d kept, want %d", len(m), keep+1)
	}
	// Expired ones make room: nothing recent goes.
	m = fill(false)
	m[2], m[3] = now.Add(-mirrorSkip), now.Add(-mirrorSkip)
	remember(m, -2, now.Add(time.Second), mirrorSkip, maxFailed)
	_, kept0 := m[0]
	_, kept2 := m[2]
	if !kept0 || kept2 || len(m) != maxFailed-1 {
		t.Fatalf("expired gone %v, recent kept %v, len %d", !kept2, kept0, len(m))
	}
	// Below the bound, nothing goes.
	remember(m, -3, now.Add(time.Second), mirrorSkip, maxFailed)
	if len(m) != maxFailed {
		t.Fatalf("below the bound, len %d, want %d", len(m), maxFailed)
	}
	// No bound, no pruning (and no panic).
	z := map[int]time.Time{}
	remember(z, 1, now, 0, 0)
	if len(z) != 1 {
		t.Fatalf("unbounded: len %d", len(z))
	}
}

// TestMirrorTurnEnds: a fetch still progressing when its turn ends is left
// for a later turn, not counted a failure, at the turn set (not stretched
// by the stall); the stall waits a piece's time at the minimum rate, not
// just the base stall.
func TestMirrorTurnEnds(t *testing.T) { // not parallel: it bounds a wall-clock time tightly
	seed := network(t, 10)
	x, mk := mirrorGroup(t)
	a := x.joinWith(t, host(t, seed), x.m1, x.r, func(c *Config) { c.Rate = 128 << 10 }) // a piece every 2s
	m := x.joinWith(t, host(t, seed), mk, x.r, func(c *Config) {
		c.mirrorEvery = time.Hour // fetched by hand below
		c.mirrorStall = time.Second
		c.mirrorTurn = 5 * time.Second
	})
	_, id := publishData(t, a, 12*content.DefaultPieceSize)
	var b content.Blob
	eventually(t, "the mirror never learned of the blob", func() bool {
		for k := range m.hub.Known() {
			if k.ID == id {
				b = k
				return true
			}
		}
		return false
	})
	start := time.Now()
	err := m.mirrorFetch(b)
	if !errors.Is(err, errTurn) {
		t.Fatalf("a fetch progressing slowly ended with %v, want its turn's end", err)
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Fatalf("a 5s turn took %v: stretched by the stall", took)
	}
	if got := len(m.cfg.Store.Pieces(id)); got == 0 || got >= 12 {
		t.Fatalf("the turn kept %d of 12 pieces", got)
	}
	m.usage.mu.Lock()
	_, used := m.usage.last[id]
	m.usage.mu.Unlock()
	if !used {
		t.Fatal("a partly fetched blob counts as never used: the first to be evicted")
	}
}

// TestMirrorFetchEndsOnFailedRefresh: a refresh that fails mid-fetch ends
// the fetch as no longer a mirror (not a failure to remember), since it
// closed the streams too.
func TestMirrorFetchEndsOnFailedRefresh(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x, mk := mirrorGroup(t)
	m := x.joinWith(t, host(t, seed), mk, x.r, func(c *Config) {
		c.mirrorEvery = time.Hour
		c.mirrorStall = time.Hour // only the role can end it
	})
	done := make(chan error, 1)
	go func() {
		done <- m.mirrorFetch(content.Blob{ID: content.ID{2}, Size: 10, PieceSize: content.MinPieceSize})
	}()
	eventually(t, "the fetch never started", func() bool {
		m.fetcher.mu.Lock()
		defer m.fetcher.mu.Unlock()
		return m.fetcher.running > 0
	})
	failed := &rolesView{err: errors.New("refresh failed")}
	deadline := time.After(10 * time.Second)
	for {
		m.roles.Store(failed) // again each time: a real refresh may restore the role meanwhile
		select {
		case err := <-done:
			if !errors.Is(err, errNotMirror) {
				t.Fatalf("a fetch through a failed refresh ended with %v", err)
			}
			return
		case <-deadline:
			t.Fatal("a fetch outlived a failed refresh")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// TestMirrorClaim: a mirror's claim on a blob refuses one evicted that
// what's free of the budget can't hold, and pins one it can.
func TestMirrorClaim(t *testing.T) {
	t.Parallel()
	store := content.NewMemStore()
	const ps = content.MinPieceSize
	held := content.Blob{ID: content.ID{1}, Size: ps, PieceSize: ps}
	if err := store.Put(held, 0, make([]byte, ps), nil); err != nil {
		t.Fatal(err)
	}
	n := &Node{cfg: Config{Store: store, Budget: 2*ps + 32}}
	b := content.Blob{ID: content.ID{2}, Size: 2 * ps, PieceSize: ps}
	n.usage.evicted = map[content.ID]time.Time{b.ID: time.Now()}
	if _, ok := n.mirrorClaim(b); ok {
		t.Fatal("claimed an evicted blob with no room for it")
	}
	n.cfg.Budget = 4*ps + 64
	unclaim, ok := n.mirrorClaim(b)
	if !ok {
		t.Fatal("refused an evicted blob with room for it")
	}
	if n.usage.active[b.ID] != 1 {
		t.Fatal("a claim didn't pin the blob")
	}
	unclaim()
	if n.usage.active[b.ID] != 0 {
		t.Fatal("an unclaim left the blob pinned")
	}
}

// TestMirrorNextAfterTurn: a blob whose turn just ended isn't picked
// straight again while another can be, even listed by every peer; with
// nothing else, it is.
func TestMirrorNextAfterTurn(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := content.NewMemStore()
	n := &Node{cfg: Config{Store: store, Me: me(6)}}
	n.hub = transfer.New(transfer.Config{Store: store})
	p1, p2 := me(20).Public(), me(21).Public()
	if bytes.Compare(p1[:], p2[:]) > 0 {
		p1, p2 = p2, p1
	}
	slow := listing(t, ctx, n.hub, n.cfg.Me.Public(), p1, 10)[0]
	other := listing(t, ctx, n.hub, n.cfg.Me.Public(), p2, 1000)[0]
	eventually(t, "the inventories never arrived", func() bool { return len(n.hub.Known()) == 2 })
	st := &mirroring{failed: map[content.Blob]time.Time{}, last: p2, ended: slow}
	if b, ok := n.mirrorNext(st, time.Now()); !ok || b != other {
		t.Fatalf("after its turn ended, picked %v, want the other", b)
	}
	if err := store.Put(other, 0, make([]byte, 1000), nil); err != nil {
		t.Fatal(err)
	}
	if b, ok := n.mirrorNext(st, time.Now()); !ok || b != slow {
		t.Fatalf("with nothing else, picked %v %v, want the turn-ended one", b, ok)
	}
}

// TestMirrorTurnWithoutPieces: a turn that ends with nothing stored is a
// stall, so a blob no one serves is remembered as failed even when its
// stall time outlasts the turn.
func TestMirrorTurnWithoutPieces(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x, mk := mirrorGroup(t)
	m := x.joinWith(t, host(t, seed), mk, x.r, func(c *Config) {
		c.mirrorEvery = time.Hour
		c.mirrorStall = time.Hour
		c.mirrorTurn = 500 * time.Millisecond
	})
	err := m.mirrorFetch(content.Blob{ID: content.ID{3}, Size: 10, PieceSize: content.MinPieceSize})
	if !errors.Is(err, errStalled) {
		t.Fatalf("a turn that stored nothing ended with %v, want a stall", err)
	}
}

// TestMirrorRotate: every mirrorRotate a mirror sends the members it's
// dialing to the back of the line, progress or not, so others get turns.
func TestMirrorRotate(t *testing.T) {
	t.Parallel()
	n := &Node{}
	a, b := me(30).Public(), me(31).Public()
	n.fetcher.dialing = map[keys.PublicKey]*dialWorker{a: nil, b: nil}
	st := &mirroring{}
	now := time.Now()
	n.mirrorRotate(st, now) // mirroring begins: the clock starts
	n.mirrorRotate(st, now.Add(mirrorRotate-time.Second))
	if len(n.fetcher.turns) != 0 {
		t.Fatal("benched before mirrorRotate passed")
	}
	n.mirrorRotate(st, now.Add(mirrorRotate))
	if n.fetcher.turns[a] == 0 || n.fetcher.turns[b] == 0 {
		t.Fatalf("not benched after mirrorRotate: %v", n.fetcher.turns)
	}
}

// TestMirrorRefetchesDamaged: a blob held whole by count, but with a piece
// known bad, isn't whole to a mirror: it's fetched again.
func TestMirrorRefetchesDamaged(t *testing.T) {
	t.Parallel()
	store := content.NewMemStore()
	n := &Node{cfg: Config{Store: store}}
	n.hub = transfer.New(transfer.Config{Store: store})
	b := content.Blob{ID: content.ID{4}, Size: 10, PieceSize: content.MinPieceSize}
	if err := store.Put(b, 0, make([]byte, content.PieceLen(b.Size, b.PieceSize, 0)), []content.Hash{{9}}); err != nil {
		t.Fatal(err)
	}
	if !n.whole(b) {
		t.Fatal("a blob held whole, not known bad, isn't whole")
	}
	// A fetch's resume checks the stored proof, and finds the piece bad.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = n.hub.Fetch(ctx, b)
	if n.whole(b) {
		t.Fatal("a blob with a piece known bad counts as whole")
	}
}

// TestWithheldOwnBlobKept: a blob this member announced under an epoch
// that then stops counting is still its own: past the budget, eviction
// takes an unrelated blob and keeps it.
func TestWithheldOwnBlobKept(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	a := x.admins(t)
	if err := x.expose(x.r); err != nil {
		t.Fatal(err)
	}
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	stored := int64(content.PieceLen(content.DefaultPieceSize, content.DefaultPieceSize, 0))
	n := x.joinWith(t, host(t, network(t, 5)), x.m1, x.r, func(c *Config) { c.Budget = stored })
	ctx := context.Background()
	var stale *roster.Roster
	if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		stale = r.Clone()
		_, err := (&roster.Writer{R: r, Me: a}).Rekey()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, own := publishData(t, n, content.DefaultPieceSize) // under the admin's rekey
	if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		o, err := (&roster.Writer{R: stale, Me: x.owner}).SetRole(a.Public(), roster.Member)
		if err != nil {
			return err
		}
		_, err = r.Add(o)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	other, err := content.SealTo(n.cfg.Store, bytes.NewReader(make([]byte, content.DefaultPieceSize)), content.DefaultPieceSize)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Tick(ctx); err != nil { // two blobs' worth held, one allowed
		t.Fatal(err)
	}
	held := func(id content.ID) bool { _, ok := n.cfg.Store.Info(id); return ok }
	if held(other.ID) || !held(own) {
		t.Fatalf("eviction: unrelated held %v, own (withheld) held %v", held(other.ID), held(own))
	}
	// Eviction read the own log at the current fold: the announcement is
	// withheld, and its withdrawal reported. (Read straight from the Set:
	// no accessor that would update it first.)
	n.mu.Lock()
	es := n.cfg.Logs.Log(x.m1.Public()).Entries()
	w := n.cfg.Logs.Withdrawn()
	n.mu.Unlock()
	if len(es) != 1 || !es[0].Withheld || len(w) != 1 || !w[0].Withheld {
		t.Fatalf("after eviction, the own log wasn't brought to the fold: %d entries, %d withdrawn", len(es), len(w))
	}
}

// TestRestoringEvictsNothing: a node restored from a backup evicts nothing
// past its budget: its log may lack the announcement of a blob the store
// holds, published after the backup.
func TestRestoringEvictsNothing(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	stored := int64(content.PieceLen(content.DefaultPieceSize, content.DefaultPieceSize, 0))
	n := x.joinWith(t, host(t, network(t, 5)), x.m1, x.r, func(c *Config) { c.Budget, c.Restored = stored, true })
	var ids []content.ID
	for range 2 { // in the store, announced after the backup (not in its log)
		s, err := content.SealTo(n.cfg.Store, bytes.NewReader(make([]byte, content.DefaultPieceSize)), content.DefaultPieceSize)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.ID) // each sealed under a fresh key: distinct
	}
	if ids[0] == ids[1] {
		t.Fatal("two seals made one blob")
	}
	ctx := context.Background()
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, ok := n.cfg.Store.Info(id); !ok {
			t.Fatal("a restoring node evicted a blob")
		}
	}
}
