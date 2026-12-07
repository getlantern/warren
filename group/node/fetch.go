package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
	"github.com/getlantern/warren/group/transfer"
)

// While a fetch runs, the node keeps content streams open to up to
// maxContentPeers members, the most recently reached first: a fetch learns
// who holds a blob from the inventories its streams bring.
const maxContentPeers = 8

// Redialing a member backs off from contentBackoff to contentBackoffMax,
// starting over after a stream that lasted contentBackoffMax. A member
// whose dial fails, or every member picked when fetches have brought
// nothing for contentStall, goes to the back of the line, so with more
// members than picks each gets a turn before any has another: a holder
// may be among them.
const (
	contentBackoff    = time.Second
	contentBackoffMax = 30 * time.Second
	contentStall      = 30 * time.Second
	// contentIdle is how long content streams stay open after the last
	// fetch ends, so the next reuses them: each new connection spends one
	// of the few a member may open to another a minute (endpoint's caller
	// limit), so it's at least that minute.
	contentIdle = time.Minute
)

// ErrNoAnnouncement means Announcement found no blob with that ID in the
// logs this member can read.
var ErrNoAnnouncement = errors.New("node: no announcement of that blob")

// errReaderClosed ends a BlobReader's fetch when it's closed.
var errReaderClosed = errors.New("node: blob reader closed")

// fetcher is the node's fetches in progress, and the content streams kept
// open for them.
type fetcher struct {
	mu       sync.Mutex
	running  int                            // fetches and readers
	stop     context.CancelFunc             // ends the dialing, once none runs
	dialing  map[keys.PublicKey]*dialWorker // members being kept a stream with
	interval time.Duration                  // between looks for members to dial; zero means 2s
	peers    int                            // members kept streams with; zero means maxContentPeers
	stall    time.Duration                  // fetches bringing nothing this long rotate the picks; zero means contentStall
	idleFor  time.Duration                  // streams kept after the last fetch; zero means contentIdle
	idle     *time.Timer                    // stops the dialing once idle
	turns    map[keys.PublicKey]uint64      // when each member was last sent to the back of the line
	turn     uint64                         // the last turn given
}

// dialWorker keeps a content stream with one member (keepContent). One
// retiring (no longer picked, cancelled) still counts until it has exited.
type dialWorker struct {
	cancel   context.CancelFunc
	retiring bool
}

// Announcement finds blob id's announcement in author's log, as far as
// this member can read it and the roster lets it see (the log is brought
// up to the current fold first). The author is the one whose log the app
// saw the blob posted in: another member could post the same ID with a
// key or meta of its own.
func (n *Node) Announcement(ctx context.Context, author keys.PublicKey, id content.ID) (*content.Announcement, error) {
	var found *content.Announcement
	err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		f, err := r.Fold()
		if err != nil {
			return err
		}
		if err := n.updateLogs(r, logs, f); err != nil {
			return err
		}
		l := logs.Log(author)
		if l == nil {
			return nil
		}
		epochs := r.Keyring(n.cfg.Me).Epochs
		for seq := uint64(1); ; seq++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			e := l.Entry(seq) // one at a time: a long log isn't copied whole
			if e == nil {
				return nil
			}
			if e.Withheld {
				continue // its epoch stopped counting: not an announcement to act on
			}
			key, ok := epochs[e.Epoch]
			if !ok {
				continue
			}
			kind, body, err := e.Open(key)
			if err != nil || kind != memberlog.Blob {
				continue
			}
			if a, err := content.DecodeAnnouncement(body); err == nil && a.ID == id {
				found = a
				return nil
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, ErrNoAnnouncement
	}
	return found, nil
}

// Fetch fetches the blob a announces into Config.Store, from the members
// holding it, until it's whole, ctx ends, or the group leaves the host (or
// the host closes); every piece is verified against the blob's ID before
// it's kept (group/transfer). What's stored already counts, so a fetch cut
// short resumes. While it runs, the node keeps content streams open to
// members it can reach. Without a store, Fetch refuses (ErrNoStore).
func (n *Node) Fetch(ctx context.Context, a *content.Announcement) error {
	return n.fetchBlob(ctx, blobOf(a))
}

// fetchBlob is Fetch for a blob's description: what a mirror, which reads
// no announcements, has from inventories.
func (n *Node) fetchBlob(ctx context.Context, b content.Blob) error {
	if n.hub == nil {
		return ErrNoStore
	}
	ctx, stop, err := n.lived(ctx)
	if err != nil {
		return err
	}
	defer stop()
	unpin := n.pin(b.ID)
	n.startFetching()
	defer n.stopFetching()
	before := len(n.cfg.Store.Pieces(b.ID))
	err = n.hub.Fetch(ctx, b)
	if (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) && ctx.Err() != nil {
		err = context.Cause(ctx) // the node leaving (ErrLeft) or the caller's own cancel, as it was; other failures keep theirs
	}
	if err == nil || len(n.cfg.Store.Pieces(b.ID)) > before {
		n.used(b.ID) // just used, whole or in part (resumable): the last to go
	}
	if err == nil {
		n.fetchedWhole(b.ID)
	}
	unpin()
	n.evictSoon() // unpinned first: a partial fetch counts too
	return err
}

// lived is ctx ended also with the node's life; it refuses once that has
// ended.
func (n *Node) lived(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if n.left.Load() || n.life.Err() != nil {
		if n.h != nil && n.h.ctx.Err() != nil {
			return nil, nil, ErrClosed
		}
		return nil, nil, ErrLeft
	}
	ctx, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(n.life, func() { cancel(context.Cause(n.life)) }) // ErrLeft, once the node leaves
	return ctx, func() { stop(); cancel(nil) }, nil
}

func blobOf(a *content.Announcement) content.Blob {
	return content.Blob{ID: a.ID, Size: a.Size, PieceSize: a.PieceSize}
}

// startFetching counts a fetch in, and starts dialing unless it runs
// still (idle since the last fetch, its streams kept for this one).
func (n *Node) startFetching() {
	f := &n.fetcher
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running++
	if f.idle != nil {
		f.idle.Stop()
		f.idle = nil
	}
	if f.stop == nil {
		ctx, cancel := context.WithCancel(n.life)
		f.stop = cancel
		go n.dial(ctx)
	}
}

// stopFetching counts a fetch out; after the last, dialing (and its
// streams) stops once idleFor passes with no fetch begun.
func (n *Node) stopFetching() {
	f := &n.fetcher
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running--; f.running > 0 {
		return
	}
	idle := f.idleFor
	if idle == 0 {
		idle = contentIdle
	}
	var t *time.Timer
	t = time.AfterFunc(idle, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.idle == t && f.running == 0 && f.stop != nil {
			f.stop()
			f.stop, f.idle = nil, nil
		}
	})
	f.idle = t
}

// dial keeps content streams open to the members contentPeers picks until
// ctx ends, looking again every interval: one newly picked gets a worker,
// and one no longer picked has its worker (and its stream) ended, so no
// more than the picked number run.
func (n *Node) dial(ctx context.Context) {
	f := &n.fetcher
	every := f.interval
	if every == 0 {
		every = 2 * time.Second
	}
	stall := f.stall
	if stall == 0 {
		stall = contentStall
	}
	t := time.NewTicker(every)
	defer t.Stop()
	progress, progressAt := n.hub.Progress(), time.Now()
	for {
		f.mu.Lock()
		idle := f.running == 0
		f.mu.Unlock()
		if p := n.hub.Progress(); p != progress || idle {
			// Idle (streams kept for the next fetch) there's nothing to bring:
			// no rotating, and the clock starts over when a fetch begins.
			progress, progressAt = p, time.Now()
		} else if time.Since(progressAt) >= stall {
			// Nothing brought: bench the picks, so others get a turn.
			f.mu.Lock()
			for m := range f.dialing {
				n.bench(m)
			}
			f.mu.Unlock()
			progressAt = time.Now()
		}
		picks := n.contentPeers()
		picked := map[keys.PublicKey]bool{}
		for _, m := range picks {
			picked[m] = true
		}
		f.mu.Lock()
		if f.dialing == nil {
			f.dialing = map[keys.PublicKey]*dialWorker{}
		}
		for m, w := range f.dialing {
			if !picked[m] && !w.retiring {
				w.cancel() // it leaves dialing when it has exited
				w.retiring = true
			}
		}
		// Workers retiring still count: a replacement starts once there's
		// room, in pick order, so no more than the picked number run.
		room := len(picks) - len(f.dialing)
		for _, m := range picks {
			if room <= 0 {
				break
			}
			if f.dialing[m] == nil {
				wctx, cancel := context.WithCancel(ctx)
				w := &dialWorker{cancel: cancel}
				f.dialing[m] = w
				room--
				go n.keepContent(wctx, m, w)
			}
		}
		f.mu.Unlock()
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
}

// keepContent keeps a content stream open with member until ctx ends,
// redialing with backoff whenever one ends: a refusal looks like an end
// (openContent), and a stream may be kept with it the other way already.
func (n *Node) keepContent(ctx context.Context, member keys.PublicKey, w *dialWorker) {
	defer func() {
		n.fetcher.mu.Lock()
		if n.fetcher.dialing[member] == w {
			delete(n.fetcher.dialing, member)
		}
		n.fetcher.mu.Unlock()
		w.cancel()
	}()
	backoff := contentBackoff
	for ctx.Err() == nil {
		start := time.Now()
		err := n.openContent(ctx, member)
		if errors.Is(err, ErrLeft) || errors.Is(err, ErrNotMember) || errors.Is(err, ErrClosed) {
			return
		}
		if err != nil && !errors.Is(err, errContentOpen) && ctx.Err() == nil {
			n.fetcher.mu.Lock()
			n.bench(member) // unreachable for now: let another have its place
			n.fetcher.mu.Unlock()
		}
		if time.Since(start) >= contentBackoffMax {
			backoff = contentBackoff
		}
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
		backoff = min(2*backoff, contentBackoffMax)
	}
}

// bench sends member to the back of the line. fetcher.mu held.
func (n *Node) bench(member keys.PublicKey) {
	if n.fetcher.turns == nil {
		n.fetcher.turns = map[keys.PublicKey]uint64{}
	}
	n.fetcher.turn++
	n.fetcher.turns[member] = n.fetcher.turn
}

// contentPeers is the members to keep content streams with, at most
// maxContentPeers: those never sent to the back of the line first, then
// those sent longest ago; within each, those reached most recently first,
// then the rest of the roster.
func (n *Node) contentPeers() []keys.PublicKey {
	roles, err := n.view()
	if err != nil {
		return nil
	}
	seen := n.Seen()
	var members []keys.PublicKey
	for m := range roles {
		if m != n.cfg.Me.Public() {
			members = append(members, m)
		}
	}
	n.fetcher.mu.Lock()
	turns := map[keys.PublicKey]uint64{}
	for m, t := range n.fetcher.turns {
		if roles[m] == roster.None {
			delete(n.fetcher.turns, m) // left the roster: not kept
			continue
		}
		turns[m] = t
	}
	n.fetcher.mu.Unlock()
	slices.SortFunc(members, func(a, b keys.PublicKey) int {
		if turns[a] != turns[b] {
			if turns[a] < turns[b] {
				return -1 // sent back longer ago (or never): first
			}
			return 1
		}
		if c := seen[b].Compare(seen[a]); c != 0 {
			return c // the more recent first; never seen last
		}
		return bytes.Compare(a[:], b[:])
	})
	most := n.fetcher.peers
	if most == 0 {
		most = maxContentPeers
	}
	return members[:min(len(members), most)]
}

// BlobReader reads a blob's plaintext as its pieces arrive, fetching it
// meanwhile: a read waits for the piece it needs, which the fetch then
// asks for first (the playhead), so playback can start after the first few
// pieces. Seek moves the playhead with the next read. It isn't safe for
// concurrent use.
type BlobReader struct {
	n       *Node
	a       *content.Announcement
	ctx     context.Context // ended (with its fetch's error) by a failed fetch, or Close
	cancel  context.CancelCauseFunc
	stop    func()        // releases its tie to the node's life, at Close
	fetched chan struct{} // closed once its fetch has returned
	off     int64
	idx     int64 // the piece in plain, or -1
	head    int64 // the piece the fetch's playhead was last set to, or -1
	plain   []byte
}

// Open returns a BlobReader of the blob a announces, which fetches it as
// Fetch does until it's whole or the reader is closed; ctx, and the node's
// life, bound both.
// Without a store, Open refuses (ErrNoStore).
func (n *Node) Open(ctx context.Context, a *content.Announcement) (*BlobReader, error) {
	if n.hub == nil {
		return nil, ErrNoStore
	}
	if _, err := content.Pieces(a.Size, a.PieceSize); err != nil {
		return nil, err
	}
	lctx, stop, err := n.lived(ctx)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancelCause(lctx)
	unpin := n.pin(a.ID) // not evicted while it's read
	release := func() { unpin(); stop() }
	r := &BlobReader{n: n, a: a, ctx: rctx, cancel: cancel, stop: release, fetched: make(chan struct{}), idx: -1, head: -1}
	n.startFetching()
	go func() {
		defer close(r.fetched)
		defer n.stopFetching()
		// A fetch that succeeds leaves the reader's context alone: a read
		// waiting on the last piece must see it, not a cancellation.
		if err := n.hub.Fetch(rctx, blobOf(a)); err != nil {
			cancel(err)
		} else {
			n.fetchedWhole(a.ID)
		}
	}()
	return r, nil
}

// Read reads the blob's plaintext from the current offset, waiting for the
// piece it needs.
func (r *BlobReader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil { // closed, or its fetch failed: nothing more, cached or not
		return 0, context.Cause(r.ctx)
	}
	if r.idx < 0 {
		// The first read checks piece 0 whatever the offset, so even an empty
		// blob (whose one piece is empty) is checked against its
		// announcement before it reads as such.
		pt, err := r.piece(0)
		if err != nil {
			return 0, err
		}
		r.idx, r.plain = 0, pt
	}
	size := int64(r.a.Size)
	if r.off >= size {
		return 0, io.EOF
	}
	ps := int64(r.a.PieceSize)
	i := r.off / ps
	if i != r.head {
		// Prefetching follows the reads, held pieces and cached ones too.
		r.n.hub.SetPlayhead(r.a.ID, uint32(i))
		r.head = i
	}
	if i != r.idx {
		pt, err := r.piece(uint32(i))
		if err != nil {
			return 0, err
		}
		r.idx, r.plain = i, pt
	}
	n := copy(p, r.plain[r.off-i*ps:])
	r.off += int64(n)
	return n, nil
}

// piece is piece i's plaintext, once the store holds it.
func (r *BlobReader) piece(i uint32) ([]byte, error) {
	hub, store := r.n.hub, r.n.cfg.Store
	var ct []byte
look:
	for {
		// The store's description of the blob must be the announcement's:
		// the ID commits to the size, and a smaller one would read a held
		// blob cut short (the fetch refuses it too, but reads don't wait on
		// the fetch).
		if b, held := store.Info(r.a.ID); held && b != blobOf(r.a) {
			return nil, fmt.Errorf("%w: %x", transfer.ErrConflict, r.a.ID[:8])
		}
		// The bytes decrypted are the ones verified against the ID, not a
		// second read of the store.
		if v, ok := hub.Verified(blobOf(r.a), i); ok {
			ct = v
			break
		}
		select {
		case <-r.fetched:
			// The fetch finished, so the piece was held whole; looked for once
			// more (the fetch may have stored it just after the look above),
			// it's gone or corrupt since, and nothing is coming to replace it.
			if v, ok := hub.Verified(blobOf(r.a), i); ok {
				ct = v
				break look // out of the loop, not just the select
			}
			if r.ctx.Err() == nil {
				return nil, fmt.Errorf("node: piece %d of %x, gone since its fetch: %w", i, r.a.ID[:8], content.ErrPiece)
			}
		default:
		}
		// Asked again each time round: the fetch may not have begun when
		// the first read came.
		hub.SetPlayhead(r.a.ID, i)
		wctx, cancel := context.WithTimeout(r.ctx, 500*time.Millisecond)
		_ = hub.Wait(wctx, blobOf(r.a), i) // woken by a store; a corrupt copy awaits its repair
		cancel()
		if r.ctx.Err() != nil {
			return nil, context.Cause(r.ctx)
		}
	}
	if len(ct) != content.PieceLen(r.a.Size, r.a.PieceSize, i) {
		return nil, content.ErrPiece
	}
	r.n.used(r.a.ID)
	return content.Open(r.a.Key, i, ct)
}

// Seek sets the offset for the next read, as io.Seeker does.
func (r *BlobReader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += r.off
	case io.SeekEnd:
		offset += int64(r.a.Size)
	default:
		return 0, errors.New("node: bad whence")
	}
	if offset < 0 {
		return 0, errors.New("node: negative offset")
	}
	r.off = offset
	return offset, nil
}

// Size is the blob's plaintext size.
func (r *BlobReader) Size() int64 { return int64(r.a.Size) }

// Close ends the reader's fetch, if it hasn't finished, and waits for it.
func (r *BlobReader) Close() error {
	r.cancel(errReaderClosed)
	<-r.fetched
	r.stop()
	r.n.evictSoon() // what it fetched counts toward the budget now
	return nil
}
