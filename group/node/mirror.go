package node

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/roster"
)

// A mirror (docs/groups-design.md, *Blind mirrors*) holds G but no epoch
// keys: it reads no log or blob, and fetches and serves ciphertext,
// verified against each blob's ID. It fetches every blob its members'
// inventories list, up to Config.Budget.
const (
	// mirrorEvery is how often a mirror looks for blobs to fetch.
	mirrorEvery = 5 * time.Second
	// mirrorSkip is how long a mirror leaves a blob it evicted (or failed
	// to fetch) before fetching it again: a budget smaller than what the
	// group holds mustn't churn.
	mirrorSkip = time.Hour
	// mirrorFetch bounds one fetch, so a blob no one serves can't hold the
	// rest up.
	mirrorFetch = 10 * time.Minute
)

// mirror runs while the node lives: whenever its member is a mirror, it
// keeps content streams open (so inventories arrive) and fetches what they
// list, one blob at a time.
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
	failed := map[content.Blob]time.Time{}
	for {
		if n.isMirror() {
			if !dialing {
				n.startFetching() // streams open, whatever else is fetching
				dialing = true
			}
			n.mirrorRound(failed)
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

// mirrorRound fetches the known blobs not held, smallest first, skipping
// those evicted or failed within mirrorSkip and those larger than the
// budget.
func (n *Node) mirrorRound(failed map[content.Blob]time.Time) {
	now := time.Now()
	for b, at := range failed {
		if now.Sub(at) >= mirrorSkip {
			delete(failed, b)
		}
	}
	n.usage.mu.Lock()
	evicted := make(map[content.ID]time.Time, len(n.usage.evicted))
	for id, at := range n.usage.evicted {
		evicted[id] = at
	}
	n.usage.mu.Unlock()
	var want []content.Blob
	for _, b := range n.hub.Known() {
		if _, held := n.cfg.Store.Info(b.ID); held {
			continue
		}
		if at, ok := evicted[b.ID]; ok && now.Sub(at) < mirrorSkip {
			continue
		}
		if _, ok := failed[b]; ok {
			continue // by description: a false one listed by a peer doesn't hide the true one
		}
		if n.cfg.Budget > 0 && int64(b.Size) > n.cfg.Budget {
			continue // it couldn't be kept
		}
		want = append(want, b)
	}
	slices.SortFunc(want, func(a, b content.Blob) int { return cmp.Compare(a.Size, b.Size) })
	for _, b := range want {
		if n.life.Err() != nil || !n.isMirror() {
			return
		}
		if _, held := n.cfg.Store.Info(b.ID); held {
			continue // another description of it, fetched already
		}
		ctx, cancel := context.WithTimeout(n.life, mirrorFetch)
		err := n.fetchBlob(ctx, b)
		cancel()
		if err != nil {
			failed[b] = time.Now()
		}
	}
}
