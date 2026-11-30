package node

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/roster"
)

// A mirror (docs/groups-design.md, *Blind mirrors*) holds G but no epoch
// keys: it reads no log or blob, and fetches and serves ciphertext,
// verified against each blob's ID. It fetches every blob its members'
// inventories list, up to Config.Budget.
const (
	// mirrorEvery is how often a mirror with nothing to fetch looks again.
	mirrorEvery = 5 * time.Second
	// mirrorSkip is how long a mirror leaves a blob description it failed
	// to fetch before trying it again.
	mirrorSkip = time.Hour
	// mirrorStall ends a mirror's fetch that stores no new piece for this
	// long (or for a piece's time at mirrorMinRate, if longer), so a blob
	// listed but served by no one, or falsely described, holds the others
	// up no longer.
	mirrorStall = 30 * time.Second
	// mirrorMinRate is the slowest a piece may arrive without the mirror's
	// watchdog counting the fetch as stalled, in bytes a second, so the
	// watchdog isn't what gives up on a large piece on a slow link. (The
	// swarm's request timeout still applies, as to every fetch.)
	mirrorMinRate = 32 << 10
	// mirrorRotate is how often a mirror sends the members its content
	// streams are with to the back of the line, so that in a group larger
	// than its picks every member's inventory reaches it, even while those
	// picked keep it busy (the dialer rotates only on a stall).
	mirrorRotate = 5 * time.Minute
	// mirrorTurn bounds one turn's fetch: a blob trickled out slowly is
	// left for the next peer's turn, and resumed from what's held on its
	// own peer's next. A turn that stores nothing new is a stall, however
	// long the stall time.
	mirrorTurn = 2 * time.Minute
)

var (
	errStalled   = errors.New("node: mirror fetch stalled")
	errTurn      = errors.New("node: mirror fetch's turn ended")
	errNotMirror = errors.New("node: no longer a mirror")
)

// mirroring is a mirror's state between fetches.
type mirroring struct {
	failed  map[content.Blob]time.Time // fetches given up, by description
	last    keys.PublicKey             // the peer whose listing was fetched last
	ended   content.Blob               // the blob whose turn just ended, if one did: not picked straight again
	rotated time.Time                  // when the picks were last sent back
}

// mirror runs while the node lives: whenever its member is a mirror, it
// keeps content streams open (so inventories arrive) and fetches what they
// list, one blob at a time, each chosen from the inventories as they are
// then.
func (n *Node) mirror() {
	every := n.cfg.mirrorEvery
	if every == 0 {
		every = mirrorEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	dialing := false // the mirror's standing claim on the dialer
	defer func() {
		if dialing {
			n.stopFetching()
		}
	}()
	st := &mirroring{failed: map[content.Blob]time.Time{}}
	for {
		if n.isMirror() {
			if !dialing {
				n.startFetching() // streams open, whatever else is fetching
				dialing = true
			}
			for n.life.Err() == nil && n.isMirror() {
				n.mirrorRotate(st, time.Now())
				b, ok := n.mirrorNext(st, time.Now())
				if !ok {
					break
				}
				unclaim, ok := n.mirrorClaim(b)
				if !ok {
					continue // evicted since it was picked, with no room: the next pick sees that
				}
				err := n.mirrorFetch(b)
				unclaim()
				n.evictSoon() // the fetch's own pass ran while the claim still pinned b
				st.ended = content.Blob{}
				if errors.Is(err, errTurn) {
					st.ended = b // another blob first, if any: by any peer listing it, it'd take every turn
				}
				if err != nil && !errors.Is(err, errTurn) && !errors.Is(err, errNotMirror) && n.life.Err() == nil {
					remember(st.failed, b, time.Now(), mirrorSkip, maxFailed) // a turn ended while it progressed isn't a failure
				}
			}
		} else if dialing {
			n.stopFetching()
			dialing = false
		}
		select {
		case <-t.C:
		case <-n.life.Done():
			return
		}
	}
}

// mirrorRotate benches the members the content streams are with, once
// mirrorRotate has passed since it last did (or since mirroring began).
func (n *Node) mirrorRotate(st *mirroring, now time.Time) {
	if st.rotated.IsZero() {
		st.rotated = now
		return
	}
	if now.Sub(st.rotated) < mirrorRotate {
		return
	}
	st.rotated = now
	n.fetcher.mu.Lock()
	defer n.fetcher.mu.Unlock()
	for m := range n.fetcher.dialing {
		n.bench(m)
	}
}

// isMirror reports whether this node's member is a mirror, as of the last
// refresh. A refresh that failed says no: it has closed every content
// stream and refuses new ones until the roles fold again, so there's
// nothing to keep dialing for.
func (n *Node) isMirror() bool {
	roles, err := n.view()
	return err == nil && roles[n.cfg.Me.Public()] == roster.Mirror
}

// mirrorNext picks the blob to fetch next: of those the inventories list
// that aren't held whole nor failed within mirrorSkip, that fit the budget
// as stored, and, if evicted, fit what's free of it (so a budget smaller
// than what the group holds doesn't churn), the smallest listed by the
// peer after the one picked from last. Peers take turns, so one listing
// blobs no one serves, or serving slowly, holds the others' up by at most
// a turn.
func (n *Node) mirrorNext(st *mirroring, now time.Time) (content.Blob, bool) {
	n.usage.mu.Lock()
	evicted := make(map[content.ID]bool, len(n.usage.evicted))
	for id := range n.usage.evicted {
		evicted[id] = true
	}
	n.usage.mu.Unlock()
	var free int64 // what's left of the budget, once needed
	freeKnown := false
	byPeer := map[keys.PublicKey][]content.Blob{}
	for b, peers := range n.hub.Known() {
		if n.whole(b) {
			continue
		}
		if at, ok := st.failed[b]; ok && now.Sub(at) < mirrorSkip {
			continue // by description: a false one a peer lists doesn't hide the true one
		}
		stored, err := content.StoredLen(b.Size, b.PieceSize)
		if err != nil || n.cfg.Budget > 0 && stored > uint64(n.cfg.Budget) {
			continue // it couldn't be kept
		}
		if evicted[b.ID] && n.cfg.Budget > 0 {
			if !freeKnown {
				free, freeKnown = n.cfg.Budget-n.storedBytes(), true
			}
			if n.missing(b, stored) > free {
				continue // fetching it back would only evict another
			}
		}
		for _, p := range peers {
			byPeer[p] = append(byPeer[p], b)
		}
	}
	if len(byPeer) == 0 {
		return content.Blob{}, false
	}
	if st.ended != (content.Blob{}) {
		// The blob whose turn just ended waits a pick, if there's another.
		others := map[keys.PublicKey][]content.Blob{}
		for p, bs := range byPeer {
			for _, b := range bs {
				if b != st.ended {
					others[p] = append(others[p], b)
				}
			}
		}
		if len(others) > 0 {
			byPeer = others
		}
	}
	peers := make([]keys.PublicKey, 0, len(byPeer))
	for p := range byPeer {
		peers = append(peers, p)
	}
	slices.SortFunc(peers, func(a, b keys.PublicKey) int { return bytes.Compare(a[:], b[:]) })
	next := peers[0]
	for _, p := range peers {
		if bytes.Compare(p[:], st.last[:]) > 0 {
			next = p
			break
		}
	}
	st.last = next
	return slices.MinFunc(byPeer[next], func(a, b content.Blob) int { return cmp.Compare(a.Size, b.Size) }), true
}

// missing is what's left to store of b, stored bytes in all, given the
// pieces held.
func (n *Node) missing(b content.Blob, stored uint64) int64 {
	left := int64(stored)
	if held, ok := n.cfg.Store.Info(b.ID); ok && held == b {
		for _, i := range n.cfg.Store.Pieces(b.ID) {
			left -= int64(content.PieceLen(b.Size, b.PieceSize, i))
		}
	}
	return left
}

// mirrorClaim pins b for a mirror's fetch, unless it has been evicted
// (since it was picked, perhaps) and what's free of the budget can't hold
// what's missing of it. Checked and pinned under usage.mu, which eviction
// deletes under, so no eviction comes between the check and the pin.
func (n *Node) mirrorClaim(b content.Blob) (func(), bool) {
	u := &n.usage
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, evicted := u.evicted[b.ID]; evicted && n.cfg.Budget > 0 {
		stored, err := content.StoredLen(b.Size, b.PieceSize)
		if err != nil || n.missing(b, stored) > n.cfg.Budget-n.storedBytes() {
			return nil, false
		}
	}
	if u.active == nil {
		u.active = map[content.ID]int{}
	}
	u.active[b.ID]++
	var once sync.Once
	return func() {
		once.Do(func() {
			u.mu.Lock()
			if u.active[b.ID]--; u.active[b.ID] <= 0 {
				delete(u.active, b.ID)
			}
			u.mu.Unlock()
		})
	}, true
}

// whole reports whether the store holds every piece of b intact, as far
// as is known: a partial one is fetched on from what's held, and one with
// a piece known bad is fetched again, which replaces it.
func (n *Node) whole(b content.Blob) bool {
	held, ok := n.cfg.Store.Info(b.ID)
	if !ok || held != b || n.hub.Damaged(b.ID) {
		return false
	}
	pieces, err := content.Pieces(b.Size, b.PieceSize)
	return err == nil && len(n.cfg.Store.Pieces(b.ID)) == int(pieces)
}

// storedBytes is what the store holds, as stored: what Config.Budget
// counts.
func (n *Node) storedBytes() int64 {
	var total int64
	for _, b := range n.cfg.Store.Blobs() {
		for _, i := range n.cfg.Store.Pieces(b.ID) {
			total += int64(content.PieceLen(b.Size, b.PieceSize, i))
		}
	}
	return total
}

// mirrorFetch fetches b for one turn: it ends with errStalled once no new
// piece has been stored for the stall time, with errTurn when the turn
// does, and as soon as this node is no longer a mirror.
func (n *Node) mirrorFetch(b content.Blob) error {
	stall := n.cfg.mirrorStall
	if stall == 0 {
		stall = mirrorStall
	}
	stall = max(stall, time.Duration(b.PieceSize)*time.Second/mirrorMinRate)
	turn := n.cfg.mirrorTurn
	if turn == 0 {
		turn = mirrorTurn
	}
	before := len(n.cfg.Store.Pieces(b.ID))
	tctx, tcancel := context.WithTimeoutCause(n.life, turn, errTurn)
	defer tcancel()
	ctx, cancel := context.WithCancelCause(tctx)
	defer cancel(nil)
	go func() {
		t := time.NewTicker(min(stall/4, time.Second))
		defer t.Stop()
		held, since := len(n.cfg.Store.Pieces(b.ID)), time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if !n.isMirror() {
					cancel(errNotMirror) // not a failure: a failed refresh closed the streams too
					return
				}
				if h := len(n.cfg.Store.Pieces(b.ID)); h != held {
					held, since = h, now
				} else if now.Sub(since) >= stall {
					cancel(errStalled)
					return
				}
			}
		}
	}()
	err := n.fetchBlob(ctx, b)
	if err != nil && ctx.Err() != nil {
		cause := context.Cause(ctx)
		if errors.Is(cause, errTurn) && len(n.cfg.Store.Pieces(b.ID)) == before {
			return errStalled // the whole turn without a piece: no slow fetch to resume
		}
		return cause
	}
	return err
}
