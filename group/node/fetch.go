package node

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
)

// While a fetch runs, the node keeps content streams open to up to
// maxContentPeers members, the most recently reached first: a fetch learns
// who holds a blob from the inventories its streams bring.
const maxContentPeers = 8

// Redialing a member backs off from contentBackoff to contentBackoffMax,
// starting over after a stream that lasted contentBackoffMax.
const (
	contentBackoff    = time.Second
	contentBackoffMax = 30 * time.Second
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
	running  int                     // fetches and readers
	stop     context.CancelFunc      // ends the dialing, once none runs
	dialing  map[keys.PublicKey]bool // members being kept a stream with
	interval time.Duration           // between looks for members to dial; zero means 2s
}

// Announcement finds blob id's announcement in the members' logs, as far
// as this member can read them.
func (n *Node) Announcement(ctx context.Context, id content.ID) (*content.Announcement, error) {
	var found *content.Announcement
	err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		epochs := r.Keyring(n.cfg.Me).Epochs
		for _, author := range logs.Authors() {
			l := logs.Log(author)
			if l == nil {
				continue
			}
			for _, e := range l.Entries() {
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
		}
		return nil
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
// holding it, until it's whole or ctx ends; every piece is verified against
// the blob's ID before it's kept (group/transfer). What's stored already
// counts, so a fetch cut short resumes. While it runs, the node keeps
// content streams open to members it can reach. Without a store, Fetch
// refuses (ErrNoStore).
func (n *Node) Fetch(ctx context.Context, a *content.Announcement) error {
	if n.hub == nil {
		return ErrNoStore
	}
	if n.left.Load() {
		return ErrLeft
	}
	n.startFetching()
	defer n.stopFetching()
	return n.hub.Fetch(ctx, blobOf(a))
}

func blobOf(a *content.Announcement) content.Blob {
	return content.Blob{ID: a.ID, Size: a.Size, PieceSize: a.PieceSize}
}

// startFetching counts a fetch in, and starts dialing for the first.
func (n *Node) startFetching() {
	f := &n.fetcher
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running++; f.running == 1 {
		ctx, cancel := context.WithCancel(context.Background())
		f.stop = cancel
		go n.dial(ctx)
	}
}

// stopFetching counts a fetch out, and stops dialing after the last.
func (n *Node) stopFetching() {
	f := &n.fetcher
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running--; f.running == 0 {
		f.stop()
	}
}

// dial keeps content streams open to the members contentPeers picks until
// ctx ends, looking again every interval for ones newly reached.
func (n *Node) dial(ctx context.Context) {
	f := &n.fetcher
	every := f.interval
	if every == 0 {
		every = 2 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		for _, m := range n.contentPeers() {
			f.mu.Lock()
			if f.dialing == nil {
				f.dialing = map[keys.PublicKey]bool{}
			}
			start := !f.dialing[m]
			f.dialing[m] = true
			f.mu.Unlock()
			if start {
				go n.keepContent(ctx, m)
			}
		}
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
func (n *Node) keepContent(ctx context.Context, member keys.PublicKey) {
	defer func() {
		n.fetcher.mu.Lock()
		delete(n.fetcher.dialing, member)
		n.fetcher.mu.Unlock()
	}()
	backoff := contentBackoff
	for ctx.Err() == nil {
		start := time.Now()
		err := n.openContent(ctx, member)
		if errors.Is(err, ErrLeft) || errors.Is(err, ErrNotMember) || errors.Is(err, ErrClosed) {
			return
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

// contentPeers is the members to keep content streams with: those reached
// most recently first, then the rest of the roster, at most
// maxContentPeers.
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
	slices.SortFunc(members, func(a, b keys.PublicKey) int {
		if c := seen[b].Compare(seen[a]); c != 0 {
			return c // the more recent first; never seen last
		}
		return bytes.Compare(a[:], b[:])
	})
	return members[:min(len(members), maxContentPeers)]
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
	fetched chan struct{} // closed once its fetch has returned
	off     int64
	idx     int64 // the piece in plain, or -1
	plain   []byte
}

// Open returns a BlobReader of the blob a announces, which fetches it as
// Fetch does until it's whole or the reader is closed; ctx bounds both.
// Without a store, Open refuses (ErrNoStore).
func (n *Node) Open(ctx context.Context, a *content.Announcement) (*BlobReader, error) {
	if n.hub == nil {
		return nil, ErrNoStore
	}
	if n.left.Load() {
		return nil, ErrLeft
	}
	if _, err := content.Pieces(a.Size, a.PieceSize); err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancelCause(ctx)
	r := &BlobReader{n: n, a: a, ctx: rctx, cancel: cancel, fetched: make(chan struct{}), idx: -1}
	n.startFetching()
	go func() {
		defer close(r.fetched)
		defer n.stopFetching()
		if err := n.hub.Fetch(rctx, blobOf(a)); err != nil {
			cancel(err)
		}
	}()
	return r, nil
}

// Read reads the blob's plaintext from the current offset, waiting for the
// piece it needs.
func (r *BlobReader) Read(p []byte) (int, error) {
	size := int64(r.a.Size)
	if r.off >= size {
		return 0, io.EOF
	}
	ps := int64(r.a.PieceSize)
	i := r.off / ps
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
	for {
		// Asked again each time round: the fetch may not have begun when
		// the first read came.
		hub.SetPlayhead(r.a.ID, i)
		wctx, cancel := context.WithTimeout(r.ctx, 500*time.Millisecond)
		err := hub.Wait(wctx, r.a.ID, i)
		cancel()
		if err == nil {
			break
		}
		if r.ctx.Err() != nil {
			return nil, context.Cause(r.ctx)
		}
	}
	ct, err := store.Get(r.a.ID, i)
	if err != nil {
		return nil, err
	}
	if len(ct) != content.PieceLen(r.a.Size, r.a.PieceSize, i) {
		return nil, content.ErrPiece
	}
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
	return nil
}
