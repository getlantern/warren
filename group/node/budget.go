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
	// evicted is when blobs were last evicted, for a mirror not to fetch
	// them back while that would only evict others, until fetched whole
	// again; kept for at most maxEvicted.
	evicted map[content.ID]time.Time
}

const (
	// maxFailed bounds a mirror's failed fetches.
	maxFailed = 4096
	// maxEvicted bounds usage.evicted: as many blobs as the hub keeps of a
	// peer's inventory (its per-session cap, 1<<16).
	maxEvicted = 1 << 16
)

// remember records k at now in m, which holds at most bound (if it's
// positive): past that, those older than expire (if it's set) go, and
// then, if it's still at the bound, the oldest down to bound less a 16th,
// so a full map is sorted once in that many calls, not on each. What was
// recorded last is kept longest.
func remember[K comparable](m map[K]time.Time, k K, now time.Time, expire time.Duration, bound int) {
	if _, ok := m[k]; !ok && bound > 0 && len(m) >= bound {
		if expire > 0 {
			for j, at := range m {
				if now.Sub(at) >= expire {
					delete(m, j)
				}
			}
		}
		if keep := bound - max(bound/16, 1); len(m) >= bound {
			type entry struct {
				k  K
				at time.Time
			}
			all := make([]entry, 0, len(m))
			for j, at := range m {
				all = append(all, entry{j, at})
			}
			slices.SortFunc(all, func(a, b entry) int { return a.at.Compare(b.at) })
			for _, e := range all[:len(all)-keep] {
				delete(m, e.k)
			}
		}
	}
	m[k] = now
}

// fetchedWhole records blob id held whole again: no longer evicted.
func (n *Node) fetchedWhole(id content.ID) {
	n.usage.mu.Lock()
	delete(n.usage.evicted, id)
	n.usage.mu.Unlock()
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
	if errors.Is(err, errOwnUnknown) {
		// What's this member's can't all be told (a fork, or a gap, hides
		// part of its log): nothing goes until it can, since any blob might
		// be its only copy of one it published.
		// Over budget for a while is the lesser harm, and the cause passes.
		return nil
	}
	if err != nil {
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
		if keep[h.b.ID] {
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
			if u.evicted == nil {
				u.evicted = map[content.ID]time.Time{}
			}
			remember(u.evicted, h.b.ID, time.Now(), 0, maxEvicted) // no expiry: an evicted blob waits for room
		}
		u.mu.Unlock()
		if err != nil {
			return err
		}
		total -= h.bytes
	}
	return nil
}

// errOwnUnknown means ownBlobs can't tell everything this member
// published: some of its own log is hidden (a fork, a gap) or can't be
// opened. Eviction then waits. Withheld entries (an epoch that stopped
// counting) are its own still, and open with the key it holds.
var errOwnUnknown = errors.New("node: this member's own blobs can't all be told")

// ownBlobs is the blobs this member announced, in its log or held to go
// out: never evicted. If its own log is hidden in part, or has an entry it
// can't open, it can't tell them all, and says so (errOwnUnknown) with
// those it could.
func (n *Node) ownBlobs(ctx context.Context) (map[content.ID]bool, error) {
	own := map[content.ID]bool{}
	err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		if n.restoring.Load() {
			// Restored from a backup: the own log may lack announcements
			// made since, of blobs the store holds.
			return errOwnUnknown
		}
		// The own log as the roster now shows it, as other readers see it
		// (Announcement): a stale view could miss a change in what shows.
		f, err := r.Fold()
		if err != nil {
			return errOwnUnknown
		}
		if err := n.updateLogs(r, logs, f); err != nil {
			return err
		}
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
