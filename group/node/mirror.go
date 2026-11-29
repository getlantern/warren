package node

import (
	"bytes"
	"cmp"
	"context"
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
	// mirrorSkip is how long a mirror leaves a blob it evicted (or failed
	// to fetch) before fetching it again: a budget smaller than what the
	// group holds mustn't churn.
	mirrorSkip = time.Hour
	// mirrorStall ends a mirror's fetch that stores no new piece for this
	// long, so a blob listed but served by no one (or falsely described)
	// holds the others up no longer.
	mirrorStall = 30 * time.Second
	// mirrorFetch bounds one fetch however it progresses.
	mirrorFetch = time.Hour
)

// mirroring is a mirror's state between fetches.
type mirroring struct {
	failed map[content.Blob]time.Time // fetches given up, by description
	last   keys.PublicKey             // the peer whose listing was fetched last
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
				b, ok := n.mirrorNext(st, time.Now())
				if !ok {
					break
				}
				if err := n.mirrorFetch(b); err != nil {
					remember(st.failed, b, time.Now())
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
// refresh.
func (n *Node) isMirror() bool {
	roles, err := n.view()
	return err == nil && roles[n.cfg.Me.Public()] == roster.Mirror
}

// mirrorNext picks the blob to fetch next: of those the inventories list
// that aren't held whole, nor evicted or failed within mirrorSkip, and
// that fit the budget as stored, the smallest listed by the peer after
// the one picked from last. Peers take turns, so one listing blobs no one
// serves holds the others' up by at most a stall a turn.
func (n *Node) mirrorNext(st *mirroring, now time.Time) (content.Blob, bool) {
	n.usage.mu.Lock()
	evicted := make(map[content.ID]time.Time, len(n.usage.evicted))
	for id, at := range n.usage.evicted {
		evicted[id] = at
	}
	n.usage.mu.Unlock()
	byPeer := map[keys.PublicKey][]content.Blob{}
	for b, peers := range n.hub.Known() {
		if n.whole(b) {
			continue
		}
		if at, ok := evicted[b.ID]; ok && now.Sub(at) < mirrorSkip {
			continue
		}
		if at, ok := st.failed[b]; ok && now.Sub(at) < mirrorSkip {
			continue // by description: a false one a peer lists doesn't hide the true one
		}
		stored, err := content.StoredLen(b.Size, b.PieceSize)
		if err != nil || n.cfg.Budget > 0 && stored > uint64(n.cfg.Budget) {
			continue // it couldn't be kept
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

// mirrorFetch fetches b, giving up once it has stored no new piece for
// mirrorStall.
func (n *Node) mirrorFetch(b content.Blob) error {
	ctx, cancel := context.WithTimeout(n.life, mirrorFetch)
	defer cancel()
	stall := n.cfg.mirrorStall
	if stall == 0 {
		stall = mirrorStall
	}
	go func() {
		t := time.NewTicker(min(stall/4, time.Second))
		defer t.Stop()
		held, since := len(n.cfg.Store.Pieces(b.ID)), time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if h := len(n.cfg.Store.Pieces(b.ID)); h != held {
					held, since = h, now
				} else if now.Sub(since) >= stall {
					cancel()
					return
				}
			}
		}
	}()
	return n.fetchBlob(ctx, b)
}
