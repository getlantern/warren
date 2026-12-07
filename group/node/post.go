package node

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
)

// Paused reports whether publishing is paused: the roster's current keys
// have reached a key that isn't a member (a removal racing another, say),
// so the node holds its posts until an admin's corrective rekey lands
// (docs/groups-design.md, *Removal*, step 3). A roster that won't fold
// pauses it too.
func (n *Node) Paused() bool { return n.paused.Load() }

// Restoring reports whether the node, started from a backup
// (Config.Restored), is waiting for the app to end the restore
// (EndRestore) before it signs anything: posts are held meanwhile,
// invites, joins and a corrective rekey wait (ErrRestoring), and nothing
// is evicted. An app tells its user it's catching up with the group.
func (n *Node) Restoring() bool { return n.restoring.Load() }

// Synced is the members a session completed with while restoring, each of
// which sent what it holds of this member's roster operations and log: the
// app ends the restore (EndRestore) once it judges those enough, say the
// owner, or a few members. One that missed this member's latest entries
// can't tell, so a single sync may not be.
func (n *Node) Synced() []keys.PublicKey {
	n.smu.Lock()
	defer n.smu.Unlock()
	out := make([]keys.PublicKey, 0, len(n.synced))
	for k := range n.synced {
		out = append(out, k)
	}
	return out
}

// EndRestore ends a restore (Config.Restored): the node signs again, and
// appends the posts it held, in order. It's a no-op on a node that isn't
// restoring.
func (n *Node) EndRestore(ctx context.Context) error {
	if !n.restoring.Load() {
		return nil
	}
	return n.Do(ctx, func(*roster.Roster, *memberlog.Set) error {
		n.restoring.Store(false) // Do's refresh flushes the held posts
		return nil
	})
}

// Post appends an app entry, body, to this member's own log under the
// current epoch key. While publishing is paused, the node is restoring
// (Restoring), or the member doesn't hold that key yet (pending a
// deliver), it is held instead and appended, in
// order, once it can be: queued reports that it wasn't appended by the
// time Post returns (it's held, or TakeHeld has handed it over; or a
// flush on another goroutine is appending and saving it just then), and
// ErrQueueFull a hold past MaxQueued. A mirror or a removed member can't
// post (roster.ErrNotAllowed), nor can a body over memberlog.MaxBody be.
// While this member's own log holds entries past what shows, a post is
// refused (ErrHidden), held or not, and held posts stay held: anything
// appended would be hidden too. A forked own log refuses posts too
// (memberlog.ErrForked). Otherwise, if held posts failed to append, a post
// is refused with that failure (ErrHeldFailed) until they do or TakeHeld
// clears them. A roster that won't fold holds a post without these checks;
// the flush makes them before appending it.
func (n *Node) Post(ctx context.Context, body []byte) (queued bool, err error) {
	return n.post(ctx, memberlog.App, body)
}

// post is Post for an entry of kind (memberlog.App or memberlog.Blob).
func (n *Node) post(ctx context.Context, kind memberlog.Kind, body []byte) (queued bool, err error) {
	if len(body) > memberlog.MaxBody {
		return false, fmt.Errorf("node: post of %d bytes is over memberlog.MaxBody", len(body))
	}
	var held *heldPost
	err = n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		f, err := r.Fold()
		if err == nil {
			if role := f.Roles[n.cfg.Me.Public()]; role == roster.None || role == roster.Mirror {
				return roster.ErrNotAllowed
			}
		}
		var key keys.EpochKey
		ok := false
		if err == nil {
			if err := n.updateLogs(r, logs, f); err != nil {
				return err
			}
			if err := n.ownLog(logs); err != nil {
				return err
			}
			key, ok = r.Keyring(n.cfg.Me).Epochs[f.Current]
		}
		if !n.saved(r, logs) {
			return fmt.Errorf("%w: %w", ErrUnsaved, n.unsaved)
		}
		if n.flushErr != nil {
			return fmt.Errorf("%w: %w", ErrHeldFailed, n.flushErr)
		}
		// Behind anything held, so posts keep their order.
		if !ok || n.paused.Load() || n.restoring.Load() || len(n.queue) > 0 {
			if len(n.queue) >= MaxQueued {
				return ErrQueueFull
			}
			held = &heldPost{kind: kind, body: append([]byte(nil), body...)}
			n.queue = append(n.queue, held)
			return nil
		}
		if err := n.write(r, logs, f, key, kind, body); err != nil {
			return err
		}
		n.wrote(r, logs) // appended: a failure stops the next signing, not this one
		return nil
	})
	if err != nil || held == nil {
		return false, err
	}
	// Do's refresh may have appended it already (or TakeHeld handed it
	// over since, which isn't appending it). Read without the group: a
	// holder of the group (an app's Do across Close) mustn't hold Post.
	return !held.written.Load(), nil
}

// heldPost is a post held for publishing; written once a flush has
// appended it and called Config.Wrote for it. kind and body: mu held.
type heldPost struct {
	kind    memberlog.Kind
	body    []byte
	written atomic.Bool
}

// Held is a held post TakeHeld hands over: an app entry (memberlog.App,
// from Post) or a blob's announcement (memberlog.Blob, from PublishBlob, whose
// body content.DecodeAnnouncement reads).
type Held struct {
	Kind memberlog.Kind
	Body []byte
}

// TakeHeld hands over the posts held for publishing, oldest first (what
// Post and PublishBlob queued and a flush hasn't appended), and clears them,
// with any failure appending them: the caller posts them again (Repost,
// which keeps their kind) or drops them. After Leave nothing appends them, so a caller taking the roster
// and logs back takes these too. It waits for a running session or Do.
func (n *Node) TakeHeld() []Held {
	n.mu.Lock()
	defer n.mu.Unlock()
	h := make([]Held, len(n.queue))
	for i, p := range n.queue {
		h[i] = Held{Kind: p.kind, Body: p.body}
	}
	n.queue, n.flushErr = nil, nil
	return h
}

// DoHeld is Do with a copy of the posts held for publishing too, as they
// are while fn runs: what an app saving the group's state (the roster, the
// logs and what's held, together) reads in one go, so a post can't be in
// neither or both.
func (n *Node) DoHeld(ctx context.Context, fn func(*roster.Roster, *memberlog.Set, []Held) error) error {
	return n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		return fn(r, logs, n.heldCopy()) // mu held, as Do holds it
	})
}

// ErrNoSuchKind is Repost refusing a post whose kind it doesn't take.
var ErrNoSuchKind = errors.New("node: no such post kind")

// Repost appends a post TakeHeld handed over, with its kind, as Post would
// (a blob's announcement stays one: its pieces are still in the store
// unless the caller deleted them). Only memberlog.App and memberlog.Blob
// are kinds it takes.
func (n *Node) Repost(ctx context.Context, h Held) (queued bool, err error) {
	if h.Kind != memberlog.App && h.Kind != memberlog.Blob {
		return false, fmt.Errorf("%w %d", ErrNoSuchKind, h.Kind)
	}
	if h.Kind == memberlog.Blob {
		defer n.publish()() // announcing a blob: no eviction meanwhile, as PublishBlob
	}
	return n.post(ctx, h.Kind, h.Body)
}

// write appends an entry of kind with body to this member's log under key, f's current epoch
// key; logs must have been given f, and ownLog must have found nothing in
// the way. mu held.
func (n *Node) write(r *roster.Roster, logs *memberlog.Set, f *roster.Result, key keys.EpochKey, kind memberlog.Kind, body []byte) error {
	var prev *memberlog.Entry
	if l := logs.Log(n.cfg.Me.Public()); l != nil {
		prev = l.Head()
	}
	e, err := memberlog.Write(n.cfg.Me, r.Group(), prev, f.Current, key, kind, body)
	if err != nil {
		return err
	}
	_, err = logs.Add(e)
	return err
}

// updateLogs gives logs f, r's fold, unless they were given a fold of r
// at its present size already: Set.Update re-walks every log, which each
// post would otherwise repeat. Logs a session updated since are only
// updated again. mu held.
func (n *Node) updateLogs(r *roster.Roster, logs *memberlog.Set, f *roster.Result) error {
	size := r.Len()
	if size == n.logsAt {
		return nil
	}
	if err := logs.Update(f); err != nil {
		return err
	}
	n.logsAt = size
	return nil
}

// ownLog reports why nothing appended to this member's own log now would
// show: memberlog.ErrForked if it's forked, ErrHidden if it holds entries
// past what shows (past a gap, say: an entry after the head would fork
// against them), or if it's short
// of entries it has held (a removal's cut dropped them, and the removal
// stopped counting: peers may keep them); nil if something would. logs must
// have been given the current fold. mu held.
func (n *Node) ownLog(logs *memberlog.Set) error {
	l := logs.Log(n.cfg.Me.Public())
	if l == nil {
		return nil
	}
	if l.Fork() != nil {
		return memberlog.ErrForked
	}
	h, last := l.Head(), l.Last()
	if last != nil && (h == nil || h.ID() != last.ID()) {
		return ErrHidden
	}
	var shown uint64
	if last != nil {
		shown = last.Seq
	}
	if l.Peak() > shown {
		return ErrHidden // past a gap, or short of entries a cut dropped
	}
	return nil
}

// flush appends the held posts, in order, once publishing may resume,
// against one fold. The logs check entries against the fold they were last
// given, which may predate the epoch (a rekey added through Do), so they
// get this one. A failure leaves the rest held, and is kept for Post, until
// a later flush succeeds. mu held.
func (n *Node) flush() {
	r, logs := n.cfg.Roster, n.cfg.Logs
	if !n.saved(r, logs) || len(n.queue) == 0 {
		return // what's written first saved: a refresh retries it
	}
	f, err := r.Fold()
	if err != nil {
		return
	}
	key, ok := r.Keyring(n.cfg.Me).Epochs[f.Current]
	if !ok {
		return
	}
	if err := n.updateLogs(r, logs, f); err != nil {
		n.flushErr = err
		return
	}
	for len(n.queue) > 0 {
		// Each time: a write that didn't show would make the next fork.
		if n.ownLog(logs) != nil {
			return // held until the log can take them; Post says why
		}
		if err := n.write(r, logs, f, key, n.queue[0].kind, n.queue[0].body); err != nil {
			n.flushErr = err
			return
		}
		p := n.queue[0]
		n.queue[0] = nil // so the backing array doesn't keep the body
		n.queue = n.queue[1:]
		saved := n.wrote(r, logs)
		p.written.Store(true) // after Wrote: a Post reading it sees the save's outcome (Unsaved) too
		if !saved {
			return // the rest wait until what's written is saved
		}
	}
	n.flushErr = nil
}

// ErrUnsaved means nothing was signed because what this member signed
// before isn't saved yet (Config.Wrote failed: the disk is full, say): a
// restart would forget it, and could sign another entry at its number.
var ErrUnsaved = errors.New("node: what was signed before isn't saved yet")

// Unsaved is why the last Config.Wrote failed, or nil: while it's set, the
// node signs no entry (ErrUnsaved). It doesn't wait for the group, so it
// answers from the last finished save: a retry under way may change it.
func (n *Node) Unsaved() error {
	if p := n.unsavedNow.Load(); p != nil {
		return *p
	}
	return nil
}

// wrote calls Config.Wrote after this member's log gained an entry,
// reporting whether it saved. mu held.
func (n *Node) wrote(r *roster.Roster, logs *memberlog.Set) bool {
	if n.cfg.Wrote == nil {
		return true
	}
	n.setUnsaved(n.cfg.Wrote(r, logs, n.heldCopy()))
	return n.unsaved == nil
}

// setUnsaved records why Config.Wrote last failed, or nil, in both its
// fields. mu held.
func (n *Node) setUnsaved(err error) {
	n.unsaved = err
	if err == nil {
		n.unsavedNow.Store(nil)
	} else {
		n.unsavedNow.Store(&err)
	}
}

// saved reports whether what this member signed is saved, calling
// Config.Wrote again first if it last failed. mu held.
func (n *Node) saved(r *roster.Roster, logs *memberlog.Set) bool {
	if n.unsaved == nil {
		return true
	}
	return n.wrote(r, logs)
}

// heldCopy is the held posts, copied. mu held.
func (n *Node) heldCopy() []Held {
	h := make([]Held, len(n.queue))
	for i, p := range n.queue {
		h[i] = Held{Kind: p.kind, Body: append([]byte(nil), p.body...)}
	}
	return h
}

// correct issues the corrective rekey a paused roster calls for, if n's
// member is an owner or admin: a rekey sealed only to the members the fold
// keeps, which lifts the pause once members have it. It's written at most
// once per exposure: depending on every head, it sorts last and counts, so
// the fold after it no longer calls for one. Other nodes, and a roster that
// won't fold, don't claim the group for it.
func (n *Node) correct(ctx context.Context) error {
	if !n.paused.Load() || !n.admin() || n.restoring.Load() {
		return nil
	}
	return n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		f, err := r.Fold()
		if err != nil || !r.NeedsRekey(f) {
			return nil
		}
		if role := f.Roles[n.cfg.Me.Public()]; role != roster.Owner && role != roster.Admin {
			return nil
		}
		_, err = (&roster.Writer{R: r, Me: n.cfg.Me, Now: n.now}).Rekey()
		return err
	})
}

// admin reports whether n's member was an owner or admin at the last
// refresh.
func (n *Node) admin() bool {
	roles, err := n.view()
	if err != nil {
		return false
	}
	role := roles[n.cfg.Me.Public()]
	return role == roster.Owner || role == roster.Admin
}
