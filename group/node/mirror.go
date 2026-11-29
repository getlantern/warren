package node

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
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
	// mirrorMinRate is the slowest a piece may arrive without the fetch
	// counting as stalled, in bytes a second: a large piece on a slow link
	// isn't given up on.
	mirrorMinRate = 32 << 10
	// mirrorGrace is how long, from the first it sees, a mirror keeps the
	// role as last read while refreshes fail: past a refresh's cadence
	// (Tick's, every few minutes), so a passing failure doesn't drop its
	// streams, while one that lasts stops it.
	mirrorGrace = 10 * time.Minute
	// mirrorTurn bounds one turn's fetch (at least twice its stall): a
	// blob trickled out slowly is left for the next peer's turn, and
	// resumed from what's held on its own peer's next.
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
	role    bool                       // a mirror, as last read
	failing time.Time                  // when refreshes began failing, if they are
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
		if n.isMirror(st, time.Now()) {
			if !dialing {
				n.startFetching() // streams open, whatever else is fetching
				dialing = true
			}
			for n.life.Err() == nil && n.isMirror(st, time.Now()) {
				b, ok := n.mirrorNext(st, time.Now())
				if !ok {
					break
				}
				err := n.mirrorFetch(b)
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

// isMirror reports whether this node's member is a mirror, as of the last
// refresh, recording it in st; if that failed, it's the role st last
// read, for mirrorGrace from the first failure seen.
func (n *Node) isMirror(st *mirroring, now time.Time) bool {
	roles, err := n.view()
	if err != nil {
		if st.failing.IsZero() {
			st.failing = now
		}
		return st.role && now.Sub(st.failing) < mirrorGrace
	}
	st.role, st.failing = roles[n.cfg.Me.Public()] == roster.Mirror, time.Time{}
	return st.role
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
			missing := int64(stored)
			if held, ok := n.cfg.Store.Info(b.ID); ok && held == b {
				for _, i := range n.cfg.Store.Pieces(b.ID) {
					missing -= int64(content.PieceLen(b.Size, b.PieceSize, i))
				}
			}
			if missing > free {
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

// whole reports whether the store holds every piece of b: a partial one
// is fetched on from what's held.
func (n *Node) whole(b content.Blob) bool {
	held, ok := n.cfg.Store.Info(b.ID)
	if !ok || held != b {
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
	turn = max(turn, 2*stall)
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
				if roles, err := n.view(); err == nil && roles[n.cfg.Me.Public()] != roster.Mirror {
					cancel(errNotMirror) // a refresh that failed isn't taken for a change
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
		return context.Cause(ctx)
	}
	return err
}
