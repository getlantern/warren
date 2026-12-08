package node

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/join"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
)

// admins adds an admin, a, and a member, y, to x's roster, returning a.
func (x *group) admins(t *testing.T) *keys.Identity {
	t.Helper()
	ow := &roster.Writer{R: x.r, Me: x.owner}
	if _, err := ow.Add(me(4).Public(), "a", roster.Admin, keys.PublicKey{}); err != nil {
		t.Fatal(err)
	}
	if _, err := ow.Add(me(5).Public(), "y", roster.Member, keys.PublicKey{}); err != nil {
		t.Fatal(err)
	}
	return me(4)
}

// expose has the owner remove m2 from r while the admin from admins
// concurrently removes y: each removal's new keys reach the other's target,
// so r then calls for a corrective rekey.
func (x *group) expose(r *roster.Roster) error {
	c := r.Clone()
	if _, err := (&roster.Writer{R: r, Me: x.owner}).Remove(x.m2.Public(), 0, [32]byte{}); err != nil {
		return err
	}
	o, err := (&roster.Writer{R: c, Me: me(4)}).Remove(me(5).Public(), 0, [32]byte{})
	if err != nil {
		return err
	}
	if _, err := r.Add(o); err != nil {
		return err
	}
	f, err := r.Fold()
	if err != nil {
		return err
	}
	if !r.NeedsRekey(f) {
		return errors.New("the concurrent removals don't call for a rekey")
	}
	return nil
}

// bodies opens id's log entries on n, checking each is under the current
// epoch.
func bodies(t *testing.T, n *Node, id *keys.Identity) []string {
	t.Helper()
	var got []string
	if err := n.Do(context.Background(), func(r *roster.Roster, logs *memberlog.Set) error {
		f, err := r.Fold()
		if err != nil {
			return err
		}
		l := logs.Log(id.Public())
		if l == nil {
			return nil
		}
		for _, e := range l.Entries() {
			if e.Epoch != f.Current {
				t.Errorf("entry %d is under epoch %v, not the current %v", e.Seq, e.Epoch, f.Current)
			}
			_, b, err := e.Open(r.Keyring(id).Epochs[e.Epoch])
			if err != nil {
				return err
			}
			got = append(got, string(b))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func ops(t *testing.T, n *Node) int {
	t.Helper()
	var c int
	if err := n.Do(context.Background(), func(r *roster.Roster, _ *memberlog.Set) error {
		c = len(r.IDs())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestPostAppends: unpaused, posts go straight onto the member's own log,
// chained.
func TestPostAppends(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	if n.Paused() {
		t.Fatal("a fresh group is paused")
	}
	for _, b := range []string{"one", "two"} {
		queued, err := n.Post(context.Background(), []byte(b))
		if err != nil || queued {
			t.Fatalf("post %q: queued %v, %v", b, queued, err)
		}
	}
	if got := bodies(t, n, x.m1); len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("log %q", got)
	}
}

// TestPausedPostsFlushAfterRekey: while the roster calls for a rekey, posts
// are held, then appended in order under the corrective rekey's epoch
// once it arrives; past MaxQueued, a post is refused.
func TestPausedPostsFlushAfterRekey(t *testing.T) { // not parallel: it sets the package-level MaxQueued
	x := newGroup(t)
	x.admins(t)
	if err := x.expose(x.r); err != nil {
		t.Fatal(err)
	}
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	if !n.Paused() {
		t.Fatal("not paused on an exposed roster")
	}
	// Refused, not held where it would block the queue's flush.
	if queued, err := n.Post(context.Background(), make([]byte, memberlog.MaxBody+1)); err == nil || queued {
		t.Fatalf("an oversized post while paused: queued %v, %v", queued, err)
	}
	defer func(m int) { MaxQueued = m }(MaxQueued)
	MaxQueued = 2
	for _, b := range []string{"one", "two"} {
		queued, err := n.Post(context.Background(), []byte(b))
		if err != nil || !queued {
			t.Fatalf("post %q: queued %v, %v", b, queued, err)
		}
	}
	if _, err := n.Post(context.Background(), []byte("three")); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("a post past MaxQueued: %v", err)
	}
	if got := bodies(t, n, x.m1); len(got) != 0 {
		t.Fatalf("paused posts were written: %q", got)
	}
	// The owner's corrective rekey reaches the node, as by a session.
	if err := n.Do(context.Background(), func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Rekey()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n.Paused() {
		t.Fatal("still paused after the corrective rekey")
	}
	if got := bodies(t, n, x.m1); len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("log after the rekey %q", got)
	}
	queued, err := n.Post(context.Background(), []byte("four"))
	if err != nil || queued {
		t.Fatalf("a post after the flush: queued %v, %v", queued, err)
	}
}

// TestAdminCorrectsOnTick: once a running node learns of an exposure, an
// owner's or admin's node writes the corrective rekey on its next Tick,
// once; a member's doesn't, and stays paused.
func TestAdminCorrectsOnTick(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	a := x.admins(t)
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	seed := network(t, 8)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	exposed := func(n *Node) int {
		t.Helper()
		if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error { return x.expose(r) }); err != nil {
			t.Fatal(err)
		}
		if !n.Paused() {
			t.Fatal("not paused once exposed")
		}
		return ops(t, n)
	}

	m := x.join(t, host(t, seed), x.m1, x.r)
	before := exposed(m)
	if err := m.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if ops(t, m) != before || !m.Paused() {
		t.Fatal("a member's node wrote a rekey")
	}
	// Held posts are the caller's after Leave.
	if _, err := m.Post(ctx, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := m.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	if h := m.TakeHeld(); len(h) != 1 || string(h[0].Body) != "one" {
		t.Fatalf("held after Leave %q", h)
	}

	for _, id := range []*keys.Identity{x.owner, a} {
		n := x.join(t, host(t, seed), id, x.r)
		before := exposed(n)
		if err := n.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		if n.Paused() || ops(t, n) != before+1 {
			t.Fatalf("after a Tick: paused %v, %d ops, want %d", n.Paused(), ops(t, n), before+1)
		}
		if err := n.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		if ops(t, n) != before+1 {
			t.Fatal("a second Tick wrote another rekey")
		}
	}
}

// TestAdminJoiningExposedCorrects: an admin's node joining an exposed
// roster corrects it straight away (Join ticks).
func TestAdminJoiningExposedCorrects(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	x.admins(t)
	if err := x.expose(x.r); err != nil {
		t.Fatal(err)
	}
	before := len(x.r.IDs())
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	n := x.join(t, host(t, network(t, 5)), x.owner, x.r)
	if n.Paused() || ops(t, n) != before+1 {
		t.Fatalf("after joining: paused %v, %d ops, want %d", n.Paused(), ops(t, n), before+1)
	}
}

// TestPostWithoutEpochKeyQueues: a member added concurrently with a rekey
// holds no key for the current epoch, though nothing calls for a rekey, so
// its posts are held until a deliver brings the key.
func TestPostWithoutEpochKeyQueues(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	a := x.admins(t)
	k := me(6)
	c := x.r.Clone()
	if _, err := (&roster.Writer{R: x.r, Me: x.owner}).Rekey(); err != nil {
		t.Fatal(err)
	}
	o, err := (&roster.Writer{R: c, Me: a}).Add(k.Public(), "k", roster.Member, keys.PublicKey{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.r.Add(o); err != nil {
		t.Fatal(err)
	}
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := x.r.Keyring(k).Epochs[f.Current]; ok || x.r.NeedsRekey(f) {
		t.Fatal("the setup doesn't leave k without the current epoch key, unpaused")
	}
	x.g = x.r.Keyring(k).Secrets[x.r.Group()]
	n := x.join(t, host(t, network(t, 5)), k, x.r)
	if n.Paused() {
		t.Fatal("paused")
	}
	queued, err := n.Post(context.Background(), []byte("one"))
	if err != nil || !queued {
		t.Fatalf("a post without the epoch key: queued %v, %v", queued, err)
	}
	if err := n.Do(context.Background(), func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Deliver(k.Public(), keys.PublicKey{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := bodies(t, n, k); len(got) != 1 || got[0] != "one" {
		t.Fatalf("log after the deliver %q", got)
	}
}

// TestPostRefusals: a mirror's post is refused, and a post goes in behind
// anything held.
func TestPostRefusals(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	mirror := me(7)
	if _, err := (&roster.Writer{R: x.r, Me: x.owner}).Add(mirror.Public(), "mirror", roster.Mirror, keys.PublicKey{}); err != nil {
		t.Fatal(err)
	}
	seed := network(t, 6)
	n := x.join(t, host(t, seed), x.m1, x.r)
	n.mu.Lock()
	n.queue = append(n.queue, &heldPost{kind: memberlog.App, body: []byte("held")})
	n.mu.Unlock()
	// Queued behind it, then Do's refresh flushes both, the held one first,
	// so it's no longer held when Post returns.
	if queued, err := n.Post(context.Background(), []byte("next")); err != nil || queued {
		t.Fatalf("a post behind a held one: queued %v, %v", queued, err)
	}
	if got := bodies(t, n, x.m1); len(got) != 2 || got[0] != "held" || got[1] != "next" {
		t.Fatalf("log %q", got)
	}
	if h := n.TakeHeld(); len(h) != 0 {
		t.Fatalf("held after the flush %q", h)
	}

	mn := x.join(t, host(t, seed), mirror, x.r)
	mn.mu.Lock()
	mn.flushErr = errors.New("an old failure") // not what a mirror should hear
	mn.mu.Unlock()
	if _, err := mn.Post(context.Background(), []byte("x")); !errors.Is(err, roster.ErrNotAllowed) {
		t.Fatalf("a mirror's post: %v", err)
	}
}

// TestPausedMemberTickDoesntWait: a paused member's node has no rekey to
// write, so its Tick doesn't wait for the group.
func TestPausedMemberTickDoesntWait(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	x.admins(t)
	if err := x.expose(x.r); err != nil {
		t.Fatal(err)
	}
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	held, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = n.Do(context.Background(), func(*roster.Roster, *memberlog.Set) error {
			close(held)
			<-release
			return nil
		})
	}()
	defer close(release)
	<-held
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := n.Tick(ctx); err != nil {
		t.Fatalf("a paused member's Tick waited on the group: %v", err)
	}
}

// TestPostAfterEpochStopsCounting: a post flushed under an admin's
// corrective rekey that then stops counting (the owner demoted the admin
// concurrently) is withheld, and the member's chain goes on past it: a post
// while paused for the owner's rekey is held, then flushed under it, and
// later posts append, with no fork.
func TestPostAfterEpochStopsCounting(t *testing.T) {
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
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx := context.Background()
	if _, err := n.Post(ctx, []byte("one")); err != nil {
		t.Fatal(err)
	}
	var stale *roster.Roster
	if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		stale = r.Clone() // the owner's view, without the admin's rekey
		_, err := (&roster.Writer{R: r, Me: a}).Rekey()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if h := n.TakeHeld(); len(h) != 0 {
		t.Fatalf("not flushed under the admin's rekey: %q", h)
	}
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
	if !n.Paused() {
		t.Fatal("the admin's rekey still counts")
	}
	// Paused for the corrective rekey: a post is held, not refused.
	if queued, err := n.Post(ctx, []byte("two")); err != nil || !queued {
		t.Fatalf("a post while paused, behind a withheld entry: queued %v, %v", queued, err)
	}
	if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Rekey()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n.Paused() {
		t.Fatal("still paused after the owner's rekey")
	}
	if queued, err := n.Post(ctx, []byte("three")); err != nil || queued {
		t.Fatalf("a post after the owner's rekey: queued %v, %v", queued, err)
	}
	// The chain went on past the withheld entry: one (withheld), two (the
	// held post, flushed), three.
	n.mu.Lock()
	l := n.cfg.Logs.Log(x.m1.Public())
	es, fork, ferr := l.Entries(), l.Fork(), n.flushErr
	n.mu.Unlock()
	if len(es) != 3 || fork != nil || ferr != nil {
		t.Fatalf("the member's own chain: %d entries, fork %v, flush %v", len(es), fork != nil, ferr)
	}
	if !es[0].Withheld || es[1].Withheld || es[2].Withheld {
		t.Fatalf("withheld: %v %v %v, want only the first", es[0].Withheld, es[1].Withheld, es[2].Withheld)
	}
	if h := n.TakeHeld(); len(h) != 0 {
		t.Fatalf("held %q", h)
	}
}

// TestWithheldAnnouncement: a blob announced under an admin's corrective
// rekey that then stops counting is withheld, so Announcement doesn't find
// it, though this member holds the epoch key; one announced after, under
// the owner's rekey, is found.
func TestWithheldAnnouncement(t *testing.T) {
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
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx := context.Background()
	announce := func(id content.ID) {
		t.Helper()
		b, err := (&content.Announcement{ID: id, Size: 1, PieceSize: content.MinPieceSize}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.post(ctx, memberlog.Blob, b); err != nil {
			t.Fatal(err)
		}
	}
	var stale *roster.Roster
	if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		stale = r.Clone()
		_, err := (&roster.Writer{R: r, Me: a}).Rekey()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	early := content.ID{1}
	announce(early) // under the admin's rekey
	if _, err := n.Announcement(ctx, x.m1.Public(), early); err != nil {
		t.Fatalf("the announcement before its epoch stopped counting: %v", err)
	}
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
	if _, err := n.Announcement(ctx, x.m1.Public(), early); !errors.Is(err, ErrNoAnnouncement) {
		t.Fatalf("a withheld announcement: %v, want ErrNoAnnouncement", err)
	}
	if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Rekey()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	late := content.ID{2}
	announce(late)
	if _, err := n.Announcement(ctx, x.m1.Public(), late); err != nil {
		t.Fatalf("an announcement past the withheld one: %v", err)
	}
}

// TestHeldFailureSurfaces: a held post that fails to append is reported to
// later posts (ErrHeldFailed) rather than piling them up behind it, until
// TakeHeld hands it over.
func TestHeldFailureSurfaces(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx := context.Background()
	n.mu.Lock()
	n.queue = append(n.queue, &heldPost{kind: memberlog.App, body: make([]byte, memberlog.MaxBody+1)}) // can't be written
	n.mu.Unlock()
	if _, err := n.Post(ctx, []byte("a")); err != nil {
		t.Fatal(err) // queued behind it; its flush fails
	}
	if _, err := n.Post(ctx, []byte("b")); !errors.Is(err, ErrHeldFailed) {
		t.Fatalf("a post behind a failing one: %v", err)
	}
	if h := n.TakeHeld(); len(h) != 2 || string(h[1].Body) != "a" {
		t.Fatalf("held %d", len(h))
	}
	if queued, err := n.Post(ctx, []byte("b")); err != nil || queued {
		t.Fatalf("a post after TakeHeld: queued %v, %v", queued, err)
	}
}

// TestLeaveDoesntFlush: Leave's own refresh leaves held posts to the
// caller, even once they could be appended.
func TestLeaveDoesntFlush(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	n.mu.Lock()
	n.queue = append(n.queue, &heldPost{kind: memberlog.App, body: []byte("held")}) // unpaused, holding the key
	n.mu.Unlock()
	if err := n.Leave(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := n.TakeHeld(); len(h) != 1 || string(h[0].Body) != "held" {
		t.Fatalf("held after Leave %q", h)
	}
	n.mu.Lock()
	l := n.cfg.Logs.Log(x.m1.Public())
	n.mu.Unlock()
	if l != nil && len(l.Entries()) != 0 {
		t.Fatal("Leave appended the held post")
	}
}

// TestPostOnForkedOwnLog: a forked own log refuses posts as forked, not as
// stalled.
func TestPostOnForkedOwnLog(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx := context.Background()
	if _, err := n.Post(ctx, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		f, err := r.Fold()
		if err != nil {
			return err
		}
		e, err := memberlog.Write(x.m1, r.Group(), nil, f.Current, r.Keyring(x.m1).Epochs[f.Current], memberlog.App, []byte("other one"))
		if err != nil {
			return err
		}
		if _, err := logs.Add(e); !errors.Is(err, memberlog.ErrForked) {
			return fmt.Errorf("a second entry at seq 1: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Post(ctx, []byte("two")); !errors.Is(err, memberlog.ErrForked) {
		t.Fatalf("a post on a forked own log: %v", err)
	}
}

// TestPostPastGapInOwnLog: own entries held past a gap (a member restored
// from older state, syncing its later entries back before the missing
// one) refuse posts: the next entry after the head would fork against
// them.
func TestPostPastGapInOwnLog(t *testing.T) {
	t.Parallel()
	for _, skip := range []int{1, 0} { // a gap after the head, or no head yet
		t.Run(fmt.Sprintf("missing-%d", skip+1), func(t *testing.T) { postPastGap(t, skip) })
	}
}

func postPastGap(t *testing.T, skip int) {
	t.Helper()
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx := context.Background()
	if err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		f, err := r.Fold()
		if err != nil {
			return err
		}
		key := r.Keyring(x.m1).Epochs[f.Current]
		var prev *memberlog.Entry
		for i := range 3 {
			e, err := memberlog.Write(x.m1, r.Group(), prev, f.Current, key, memberlog.App, []byte{byte(i)})
			if err != nil {
				return err
			}
			if i != skip { // the one still missing
				if _, err := logs.Add(e); err != nil {
					return err
				}
			}
			prev = e
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Post(ctx, []byte("new")); !errors.Is(err, ErrHidden) {
		t.Fatalf("a post past a gap in the own log (entry %d missing): %v", skip+1, err)
	}
}

// TestPostAfterCutStopsCounting: a removal's cut drops this member's own
// entries past its cutoff, then the remover's concurrent demotion voids
// the removal. Peers keep the dropped entries, so posting at the shortened
// head would fork the log: Post refuses until they're back.
func TestPostAfterCutStopsCounting(t *testing.T) {
	t.Parallel()
	for _, gap := range []bool{false, true} {
		t.Run(fmt.Sprintf("gap=%v", gap), func(t *testing.T) { postAfterCut(t, gap) })
	}
}

// postAfterCut posts entries 1-3 (with gap, 2 is held by peers only, as
// for a member restored from older state), then applies the cut and its
// voiding.
func postAfterCut(t *testing.T, gap bool) {
	t.Helper()
	x := newGroup(t)
	a := x.admins(t)
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx := context.Background()
	if !gap {
		for _, b := range []string{"one", "two", "three"} {
			if _, err := n.Post(ctx, []byte(b)); err != nil {
				t.Fatal(err)
			}
		}
	} else if err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		f, err := r.Fold()
		if err != nil {
			return err
		}
		key := r.Keyring(x.m1).Epochs[f.Current]
		var prev *memberlog.Entry
		for i := range 3 {
			e, err := memberlog.Write(x.m1, r.Group(), prev, f.Current, key, memberlog.App, []byte{byte(i)})
			if err != nil {
				return err
			}
			if i != 1 {
				if _, err := logs.Add(e); err != nil {
					return err
				}
			}
			prev = e
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// As a session applies roster ops: add, then give the logs the fold.
	apply := func(op func(r *roster.Roster) (*roster.Op, error)) {
		t.Helper()
		if err := n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
			o, err := op(r)
			if err != nil {
				return err
			}
			if _, err := r.Add(o); err != nil {
				return err
			}
			f, err := r.Fold()
			if err != nil {
				return err
			}
			return logs.Update(f)
		}); err != nil {
			t.Fatal(err)
		}
	}
	var stale *roster.Roster
	apply(func(r *roster.Roster) (*roster.Op, error) {
		stale = r.Clone() // the owner's view, without the removal
		first := n.cfg.Logs.Log(x.m1.Public()).Entries()[0]
		return (&roster.Writer{R: r.Clone(), Me: a}).Remove(x.m1.Public(), 1, first.ID())
	})
	n.mu.Lock()
	l := n.cfg.Logs.Log(x.m1.Public())
	last, entries := l.Last(), len(l.Entries())
	n.mu.Unlock()
	if last == nil || last.Seq != 1 || entries != 1 {
		t.Fatalf("after the cut: %d shown, last at %d", entries, last.Seq)
	}
	apply(func(*roster.Roster) (*roster.Op, error) {
		return (&roster.Writer{R: stale, Me: x.owner}).SetRole(a.Public(), roster.Member)
	})
	if queued, err := n.Post(ctx, []byte("other two")); !errors.Is(err, ErrHidden) || queued {
		t.Fatalf("a post at the head a voided cut left: queued %v, %v", queued, err)
	}
}

// TestRestoredNodeWaitsToSign: a node restored from a backup taken before
// its member wrote entries 2 and 3 signs nothing until the app ends the
// restore: a post is held, an invite refused (ErrRestoring); a sync brings
// back entries 2 and 3 and is listed (Synced) but doesn't end it; then
// EndRestore lands the held post at 4, with no fork. Unrestored, the same
// post would fork the log at 2.
func TestRestoredNodeWaitsToSign(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	owner := x.join(t, host(t, seed), x.owner, x.r)
	a := x.join(t, host(t, seed), x.m1, x.r)
	if _, err := a.Post(ctx, []byte("1")); err != nil {
		t.Fatal(err)
	}
	var first *memberlog.Entry
	if err := a.Do(ctx, func(_ *roster.Roster, logs *memberlog.Set) error {
		first = logs.Log(x.m1.Public()).Entry(1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"2", "3"} { // written after the backup
		if _, err := a.Post(ctx, []byte(b)); err != nil {
			t.Fatal(err)
		}
	}
	if err := owner.Call(ctx, x.m1.Public()); err != nil {
		t.Fatal(err)
	}
	if err := a.Leave(ctx); err != nil { // the device is lost
		t.Fatal(err)
	}
	backup := memberlogSet(t, x.r)
	if _, err := backup.Add(first); err != nil {
		t.Fatal(err)
	}
	b := x.joinWith(t, host(t, seed), x.m1, x.r, func(c *Config) { c.Logs, c.Restored = backup, true })
	if !b.Restoring() {
		t.Fatal("a restored node isn't restoring")
	}
	if queued, err := b.Post(ctx, []byte("4")); err != nil || !queued {
		t.Fatalf("a post while restoring: queued %v, %v", queued, err)
	}
	if _, err := b.Invite(ctx, 1, time.Hour, nil); !errors.Is(err, ErrRestoring) {
		t.Fatalf("an invite while restoring: %v, want ErrRestoring", err)
	}
	if err := b.Call(ctx, x.owner.Public()); err != nil {
		t.Fatal(err)
	}
	// A completed sync doesn't end it (the peer could have missed entries
	// 2 and 3): it's listed for the app, which ends it.
	if !b.Restoring() {
		t.Fatal("a sync ended the restore")
	}
	if s := b.Synced(); len(s) != 1 || s[0] != x.owner.Public() {
		t.Fatalf("synced %v, want the owner", s)
	}
	b.mu.Lock()
	held := len(b.queue)
	b.mu.Unlock()
	if held != 1 {
		t.Fatalf("%d held before EndRestore, want 1", held)
	}
	if err := b.EndRestore(ctx); err != nil {
		t.Fatal(err)
	}
	if b.Restoring() {
		t.Fatal("still restoring after EndRestore")
	}
	b.mu.Lock()
	l := b.cfg.Logs.Log(x.m1.Public())
	es, fork, queue := l.Entries(), l.Fork(), len(b.queue)
	b.mu.Unlock()
	if fork != nil || queue != 0 || len(es) != 4 {
		t.Fatalf("after the sync: %d entries, fork %v, %d held", len(es), fork != nil, queue)
	}
	if es[3].Seq != 4 {
		t.Fatalf("the held post landed at %d, want 4", es[3].Seq)
	}
}

// TestRestoredNodeDefersSigning: while restoring, a node answers no join
// under an invite it restored (an approval signs an add), and an admin's
// node writes no corrective rekey for an exposed roster.
func TestRestoredNodeDefersSigning(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := copyRoster(t, x.r)
	issued, _, err := join.Issue(&roster.Writer{R: c, Me: x.owner}, 1, time.Hour, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	o, err := host(t, seed).Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second, Restored: true, Issued: []*join.Issued{issued}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, me(70), "j", joinCfg); !errors.Is(err, join.ErrAdminBehind) {
		t.Fatalf("a join answered while restoring: %v, want ErrAdminBehind", err)
	}
	if !o.Restoring() {
		t.Fatal("a join attempt ended the restore")
	}

	y := newGroup(t)
	a := y.admins(t)
	if err := y.expose(y.r); err != nil {
		t.Fatal(err)
	}
	f, err := y.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	y.g = y.r.Keyring(a).Secrets[f.Current]
	n := y.joinWith(t, host(t, seed), a, y.r, func(c *Config) { c.Restored = true })
	if !n.Paused() { // Join ticks: a corrective rekey there lifts the pause
		t.Fatal("not paused: a corrective rekey was written while restoring")
	}
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var rekeyed bool
	if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		f, err := r.Fold()
		rekeyed = err == nil && !r.NeedsRekey(f)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rekeyed || !n.Restoring() {
		t.Fatal("a restoring admin's node wrote the corrective rekey")
	}
}

// TestDoHeld: DoHeld hands fn the posts held for publishing as they are,
// without taking them.
func TestDoHeld(t *testing.T) {
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx := context.Background()
	n.mu.Lock()
	n.queue = append(n.queue, &heldPost{kind: memberlog.App, body: []byte("held")})
	n.mu.Unlock()
	var got []Held
	if err := n.DoHeld(ctx, func(_ *roster.Roster, _ *memberlog.Set, h []Held) error {
		got = h
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || string(got[0].Body) != "held" {
		t.Fatalf("held %v", got)
	}
	// Not taken: Do's refresh flushes it (the node isn't paused) or it
	// stays held, but it isn't lost.
	n.mu.Lock()
	written := n.cfg.Logs.Log(x.m1.Public()) != nil && len(n.cfg.Logs.Log(x.m1.Public()).Entries()) == 1
	held := len(n.queue)
	n.mu.Unlock()
	if !written && held != 1 {
		t.Fatal("DoHeld took the held post")
	}
}

// TestWroteHook: Config.Wrote sees each entry this member's log gains,
// held posts appended once they may be included, with the queue as it is
// after. After a failure the call that appended still succeeds, but
// nothing more is signed (ErrUnsaved) until Wrote, called again before
// each attempt and at each refresh, succeeds: the last held post's
// failure too.
func TestWroteHook(t *testing.T) {
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx := context.Background()
	var calls, shown, held int
	var fail error
	n.mu.Lock()
	n.cfg.Wrote = func(_ *roster.Roster, logs *memberlog.Set, h []Held) error {
		calls++
		shown, held = len(logs.Log(x.m1.Public()).Entries()), len(h)
		return fail
	}
	n.mu.Unlock()
	if _, err := n.Post(ctx, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || shown != 1 || held != 0 {
		t.Fatalf("after a post: %d calls, %d shown, %d held", calls, shown, held)
	}
	fail = errors.New("disk full")
	if _, err := n.Post(ctx, []byte("b")); err != nil || n.Unsaved() == nil {
		t.Fatalf("a post Wrote failed: %v, unsaved %v", err, n.Unsaved())
	}
	if _, err := n.Post(ctx, []byte("refused")); !errors.Is(err, ErrUnsaved) {
		t.Fatalf("signed while unsaved: %v", err)
	}
	fail = nil
	if _, err := n.Post(ctx, []byte("c")); err != nil || n.Unsaved() != nil || shown != 3 {
		t.Fatalf("once Wrote works: %v, unsaved %v, %d shown", err, n.Unsaved(), shown)
	}
	refresh := func() { _ = n.Do(ctx, func(*roster.Roster, *memberlog.Set) error { return nil }) }
	queued := func() int {
		n.mu.Lock()
		defer n.mu.Unlock()
		return len(n.queue)
	}
	fail = errors.New("disk full")
	n.mu.Lock()
	n.queue = append(n.queue, &heldPost{kind: memberlog.App, body: []byte("d")}, &heldPost{kind: memberlog.App, body: []byte("e")})
	n.mu.Unlock()
	refresh() // appends d; its save fails, so e waits
	if left := queued(); left != 1 || shown != 4 || held != 1 {
		t.Fatalf("a failed Wrote didn't hold the rest: %d left, %d shown, %d held at the call", left, shown, held)
	}
	refresh() // still failing: e still waits
	if left := queued(); left != 1 || shown != 4 {
		t.Fatalf("appended while unsaved: %d left, %d shown", left, shown)
	}
	fail = nil
	refresh() // saved, then e appended
	if left := queued(); left != 0 || shown != 5 || n.Unsaved() != nil {
		t.Fatalf("held posts stayed once Wrote worked: %d left, %d shown, unsaved %v", left, shown, n.Unsaved())
	}
	// The last held post's save failing, then working: posting goes on.
	fail = errors.New("disk full")
	n.mu.Lock()
	n.queue = append(n.queue, &heldPost{kind: memberlog.App, body: []byte("f")})
	n.mu.Unlock()
	refresh()
	fail = nil
	if _, err := n.Post(ctx, []byte("g")); err != nil || shown != 7 {
		t.Fatalf("after the last held post's failed save: %v, %d shown", err, shown)
	}
}

// TestConfigHeld: posts held before a restart start held, and are appended
// first, in order.
func TestConfigHeld(t *testing.T) {
	x := newGroup(t)
	h := host(t, network(t, 5))
	if _, err := h.Join(context.Background(), Config{Me: x.m1, Group: x.g, Roster: copyRoster(t, x.r), Logs: memberlogSet(t, x.r),
		Held: []Held{{Kind: 99, Body: []byte("x")}}}); !errors.Is(err, ErrNoSuchKind) {
		t.Fatalf("a held post of no kind it takes: %v", err)
	}
	n := x.joinWith(t, h, x.m1, x.r, func(c *Config) {
		c.Held = []Held{{Kind: memberlog.App, Body: []byte("one")}, {Kind: memberlog.App, Body: []byte("two")}}
	})
	ctx := context.Background()
	if _, err := n.Post(ctx, []byte("three")); err != nil {
		t.Fatal(err)
	}
	var got []string
	_ = n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		key := r.Keyring(x.m1).Epochs
		for _, e := range logs.Log(x.m1.Public()).Entries() {
			_, body, err := e.Open(key[e.Epoch])
			if err != nil {
				return err
			}
			got = append(got, string(body))
		}
		return nil
	})
	if strings.Join(got, ",") != "one,two,three" {
		t.Fatalf("appended %v", got)
	}
}

// TestUnsavedRunsNoSession: while what a member signed isn't saved, it
// runs no session either way, so no peer holds an entry a restart would
// forget; once saved, the peer gets it.
func TestUnsavedRunsNoSession(t *testing.T) {
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var fail atomic.Bool
	fail.Store(true)
	a.mu.Lock()
	a.cfg.Wrote = func(*roster.Roster, *memberlog.Set, []Held) error {
		if fail.Load() {
			return errors.New("disk full")
		}
		return nil
	}
	a.mu.Unlock()
	if _, err := a.Post(ctx, []byte("unsaved")); err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		var ok bool
		_ = b.Do(ctx, func(_ *roster.Roster, logs *memberlog.Set) error {
			l := logs.Log(x.m1.Public())
			ok = l != nil && len(l.Entries()) == 1
			return nil
		})
		return ok
	}
	if err := b.Call(ctx, x.m1.Public()); err == nil || has() {
		t.Fatalf("a peer synced an unsaved entry (call %v)", err)
	}
	if err := a.Call(ctx, x.m2.Public()); !errors.Is(err, ErrBusy) || has() {
		t.Fatalf("an unsaved member called out: %v", err)
	}
	fail.Store(false)
	_ = a.Do(ctx, func(*roster.Roster, *memberlog.Set) error { return nil }) // a refresh retries the save (begin doesn't)
	if a.Unsaved() != nil {
		t.Fatalf("still unsaved after a refresh: %v", a.Unsaved())
	}
	if err := b.Call(ctx, x.m1.Public()); err != nil || !has() {
		t.Fatalf("once saved, the peer didn't get the entry: %v", err)
	}
}

// TestDuplicateJoinSignsNothing: a second Join of a membership the host
// runs is refused before its first refresh, so its held posts aren't
// appended to its logs, nor saved through its Wrote.
func TestDuplicateJoinSignsNothing(t *testing.T) {
	x := newGroup(t)
	h := host(t, network(t, 5))
	x.join(t, h, x.m1, x.r)
	logs := memberlogSet(t, x.r)
	wrote := 0
	_, err := h.Join(context.Background(), Config{Me: x.m1, Group: x.g, Roster: copyRoster(t, x.r), Logs: logs,
		Held:  []Held{{Kind: memberlog.App, Body: []byte("held")}},
		Wrote: func(*roster.Roster, *memberlog.Set, []Held) error { wrote++; return nil }})
	if !errors.Is(err, ErrJoined) {
		t.Fatalf("a second membership: %v", err)
	}
	if l := logs.Log(x.m1.Public()); wrote != 0 || (l != nil && len(l.Entries()) != 0) {
		t.Fatalf("the refused join signed: %d saves", wrote)
	}
}

// TestLeaveCause: what the node's life cuts short says ErrLeft, so a
// caller can tell it from its own cancel.
func TestLeaveCause(t *testing.T) {
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	ctx, stop, err := n.lived(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := n.Leave(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	if !errors.Is(context.Cause(ctx), ErrLeft) {
		t.Fatalf("cause %v, want ErrLeft", context.Cause(ctx))
	}
}

// TestHostCloseCause: what a host's close cuts short (a node still on it)
// says ErrClosed.
func TestHostCloseCause(t *testing.T) {
	x := newGroup(t)
	h := host(t, network(t, 5))
	n := x.join(t, h, x.m1, x.r)
	ctx, stop, err := n.lived(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	if !errors.Is(context.Cause(ctx), ErrClosed) {
		t.Fatalf("cause %v, want ErrClosed", context.Cause(ctx))
	}
}

// TestUnsavedDoesntWait: Unsaved answers while something holds the group
// (an app holding Do across Close mustn't block its caller), the failure
// included.
func TestUnsavedDoesntWait(t *testing.T) {
	x := newGroup(t)
	n := x.join(t, host(t, network(t, 5)), x.m1, x.r)
	n.mu.Lock()
	n.cfg.Wrote = func(*roster.Roster, *memberlog.Set, []Held) error { return errors.New("disk full") }
	n.mu.Unlock()
	ctx := context.Background()
	if _, err := n.Post(ctx, []byte("unsaved")); err != nil {
		t.Fatal(err)
	}
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- n.Do(ctx, func(*roster.Roster, *memberlog.Set) error {
			close(held)
			<-release
			return nil
		})
	}()
	select {
	case <-held:
	case err := <-done:
		t.Fatalf("Do didn't hold the group: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Do never held the group")
	}
	defer close(release)
	got := make(chan error, 1)
	go func() { got <- n.Unsaved() }()
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("Unsaved lost the failure")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Unsaved waited for the group")
	}
}

// TestDoEndsWithLife: a Do waiting for the group, with no deadline of its
// own, ends when the node's life does (the host closing under a group
// something holds), rather than wait on the holder forever.
func TestDoEndsWithLife(t *testing.T) {
	x := newGroup(t)
	h := host(t, network(t, 5))
	n := x.join(t, h, x.m1, x.r)
	held, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = n.Do(context.Background(), func(*roster.Roster, *memberlog.Set) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	defer close(release)
	waiting := make(chan error, 1)
	go func() {
		waiting <- n.Do(context.Background(), func(*roster.Roster, *memberlog.Set) error { return nil })
	}()
	time.Sleep(50 * time.Millisecond) // waiting on the holder
	closed := make(chan struct{})
	go func() { _ = h.Close(); close(closed) }()
	defer func() { <-closed }()
	select {
	case err := <-waiting:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("a waiting Do after the host closed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a waiting Do outlived the node's life")
	}
}

// TestLeaveWaitsAfterHostClose: a Leave with a deadline, after the host
// closed, waits out a brief holder of the group and takes it off, rather
// than give up at once.
func TestLeaveWaitsAfterHostClose(t *testing.T) {
	x := newGroup(t)
	h := host(t, network(t, 5))
	n := x.join(t, h, x.m1, x.r)
	held, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = n.Do(context.Background(), func(*roster.Roster, *memberlog.Set) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(200*time.Millisecond, func() { close(release) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := n.Leave(ctx); err != nil {
		t.Fatalf("Leave after the host closed: %v", err)
	}
	if !n.left.Load() {
		t.Fatal("not left")
	}
}
