package node

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
)

// usage is when each blob was last used (fetched, read, or served), and
// which are in use now (a fetch or reader running), for the storage
// budget.
type usage struct {
	mu       sync.Mutex
	last     map[content.ID]time.Time
	active   map[content.ID]int
	evicting bool // an eviction is running: one asked for meanwhile runs after it
	again    bool // one was asked for while evicting
	// publishing counts PublishBlobs running, and published counts those
	// begun: an eviction overlapping one gives up, as its idea of what this
	// member published may be missing the blob just sealed.
	publishing int
	published  uint64
}

// publish marks a PublishBlob running until the returned func is called.
func (n *Node) publish() func() {
	u := &n.usage
	u.mu.Lock()
	u.publishing++
	u.published++
	u.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			u.mu.Lock()
			u.publishing--
			u.mu.Unlock()
		})
	}
}

// used records blob id used now.
func (n *Node) used(id content.ID) {
	u := &n.usage
	u.mu.Lock()
	if u.last == nil {
		u.last = map[content.ID]time.Time{}
	}
	u.last[id] = time.Now()
	u.mu.Unlock()
}

// pin marks blob id in use until the returned func is called: it isn't
// evicted meanwhile.
func (n *Node) pin(id content.ID) func() {
	u := &n.usage
	u.mu.Lock()
	if u.active == nil {
		u.active = map[content.ID]int{}
	}
	u.active[id]++
	u.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			u.mu.Lock()
			if u.active[id]--; u.active[id] <= 0 {
				delete(u.active, id)
			}
			u.mu.Unlock()
		})
	}
}

// evictSoon runs an eviction in the background, unless one is running.
func (n *Node) evictSoon() {
	if n.cfg.Budget <= 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(n.life, n.cfg.SessionTimeout)
		defer cancel()
		_ = n.evict(ctx)
	}()
}

// evict deletes stored blobs, the least recently used first, until what
// the store holds is within Config.Budget. It never deletes a blob in use,
// one this member published (others may have no copy), or one held under
// an announcement still waiting to go out (publishing paused).
func (n *Node) evict(ctx context.Context) error {
	if n.cfg.Budget <= 0 || n.cfg.Store == nil {
		return nil
	}
	u := &n.usage
	u.mu.Lock()
	if u.evicting {
		u.again = true // the running pass may have looked before this change
		u.mu.Unlock()
		return nil
	}
	u.evicting = true
	if u.publishing > 0 {
		u.evicting = false
		u.mu.Unlock()
		return nil // the next eviction, after it
	}
	published := u.published
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.evicting = false
		again := u.again
		u.again = false
		u.mu.Unlock()
		if again {
			n.evictSoon()
		}
	}()
	store := n.cfg.Store
	type held struct {
		b     content.Blob
		bytes int64
	}
	var blobs []held
	var total int64
	for _, b := range store.Blobs() {
		var bytes int64
		for _, i := range store.Pieces(b.ID) {
			bytes += int64(content.PieceLen(b.Size, b.PieceSize, i)) // as stored: ciphertext
		}
		blobs = append(blobs, held{b, bytes})
		total += bytes
	}
	if total <= n.cfg.Budget {
		return nil
	}
	keep, err := n.ownBlobs(ctx)
	var only map[content.ID]bool // when set, the only blobs that may go
	if errors.Is(err, errOwnUnknown) {
		// What's this member's can't all be told: only blobs other members
		// announced may go, which aren't this member's to keep.
		if only, err = n.othersBlobs(ctx); err != nil {
			return err
		}
		keep = map[content.ID]bool{}
	} else if err != nil {
		return err
	}
	u.mu.Lock()
	for id := range u.active {
		keep[id] = true
	}
	last := make(map[content.ID]time.Time, len(blobs))
	for _, h := range blobs {
		last[h.b.ID] = u.last[h.b.ID] // never used here: the zero time, first to go
	}
	u.mu.Unlock()
	slices.SortFunc(blobs, func(a, b held) int { return last[a.b.ID].Compare(last[b.b.ID]) })
	for _, h := range blobs {
		if total <= n.cfg.Budget {
			break
		}
		if keep[h.b.ID] || (only != nil && !only[h.b.ID]) {
			continue
		}
		// Decided and deleted under usage.mu, so a fetch or reader can't
		// pin it in between; withdrawn from members first (empty
		// bitfields), so their requests' refusals aren't disowns.
		u.mu.Lock()
		if u.publishing > 0 || u.published != published {
			u.mu.Unlock()
			return nil // a publish since: what it sealed may be among these
		}
		if u.active[h.b.ID] > 0 {
			u.mu.Unlock()
			continue
		}
		if !u.last[h.b.ID].Equal(last[h.b.ID]) { // used since the order was taken
			u.again = true // a pass in the new order follows
			u.mu.Unlock()
			continue
		}
		var err error
		if n.hub != nil {
			err = n.hub.Withdraw(h.b.ID, func() error { return store.Delete(h.b.ID) })
		} else {
			err = store.Delete(h.b.ID)
		}
		if err == nil {
			delete(u.last, h.b.ID)
		}
		u.mu.Unlock()
		if err != nil {
			return err
		}
		total -= h.bytes
	}
	return nil
}

// othersBlobs is the blobs other members announced, in what of their logs
// this member can read: when its own can't all be told, the only ones
// eviction may take.
func (n *Node) othersBlobs(ctx context.Context) (map[content.ID]bool, error) {
	others := map[content.ID]bool{}
	err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		epochs := r.Keyring(n.cfg.Me).Epochs
		for _, author := range logs.Authors() {
			if author == n.cfg.Me.Public() {
				continue
			}
			l := logs.Log(author)
			if l == nil {
				continue
			}
			for seq := uint64(1); ; seq++ {
				if err := ctx.Err(); err != nil {
					return err
				}
				e := l.Entry(seq)
				if e == nil {
					break
				}
				key, ok := epochs[e.Epoch]
				if !ok {
					continue
				}
				if kind, body, err := e.Open(key); err == nil && kind == memberlog.Blob {
					if a, err := content.DecodeAnnouncement(body); err == nil {
						others[a.ID] = true
					}
				}
			}
		}
		return nil
	})
	return others, err
}

// errOwnUnknown means ownBlobs can't tell everything this member
// published: some of its own log is hidden (an epoch that stopped
// counting, a fork) or can't be opened. Eviction then waits.
var errOwnUnknown = errors.New("node: this member's own blobs can't all be told")

// ownBlobs is the blobs this member announced, in its log or held to go
// out: never evicted. If its own log is hidden in part, or has an entry it
// can't open, it can't tell, and says so (errOwnUnknown).
func (n *Node) ownBlobs(ctx context.Context) (map[content.ID]bool, error) {
	own := map[content.ID]bool{}
	err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		for _, h := range n.queue {
			if h.kind != memberlog.Blob {
				continue
			}
			if a, err := content.DecodeAnnouncement(h.body); err == nil {
				own[a.ID] = true
			}
		}
		l := logs.Log(n.cfg.Me.Public())
		if l == nil {
			return nil
		}
		var top uint64
		if h := l.Head(); h != nil {
			top = h.Seq
		}
		if l.Peak() > top {
			return errOwnUnknown // entries held but hidden: blobs among them unknown
		}
		epochs := r.Keyring(n.cfg.Me).Epochs
		for seq := uint64(1); ; seq++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			e := l.Entry(seq)
			if e == nil {
				return nil
			}
			key, ok := epochs[e.Epoch]
			if !ok {
				return errOwnUnknown
			}
			kind, body, err := e.Open(key)
			if err != nil {
				return errOwnUnknown
			}
			if kind == memberlog.Blob {
				if a, err := content.DecodeAnnouncement(body); err == nil {
					own[a.ID] = true
				}
			}
		}
	})
	return own, err
}
