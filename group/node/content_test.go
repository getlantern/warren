package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
	"github.com/getlantern/warren/transport/hy2"
)

// contentWith is how many content streams n keeps with member (one at
// most).
func contentWith(n *Node, member keys.PublicKey) int {
	n.cmu.Lock()
	defer n.cmu.Unlock()
	if n.contents[member] != nil {
		return 1
	}
	return 0
}

// publish seals size random bytes on n and returns the blob's description.
func publish(t *testing.T, n *Node, size int) content.Blob {
	t.Helper()
	d := make([]byte, size)
	if _, err := rand.Read(d); err != nil {
		t.Fatal(err)
	}
	id, _, err := n.PublishBlob(context.Background(), bytes.NewReader(d), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, ok := n.cfg.Store.Info(id)
	if !ok {
		t.Fatal("the published blob isn't described")
	}
	return b
}

// sameBlob reports whether b's pieces are the same in both stores.
func sameBlob(t *testing.T, a, b content.Store, blob content.Blob) bool {
	t.Helper()
	n, err := content.Pieces(blob.Size, blob.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		pa, errA := a.Get(blob.ID, i)
		pb, errB := b.Get(blob.ID, i)
		if errA != nil || errB != nil || !bytes.Equal(pa, pb) {
			return false
		}
	}
	return true
}

// TestContentFetch: a member fetches another's blob over a content stream,
// published after the stream opened: the publisher's Advertise is how it
// learns of it.
func TestContentFetch(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	opened := make(chan error, 1)
	go func() { opened <- b.openContent(ctx, x.m1.Public()) }()
	eventually(t, "the content stream never opened", func() bool {
		return contentWith(a, x.m2.Public()) == 1 && contentWith(b, x.m1.Public()) == 1
	})
	blob := publish(t, a, 3*content.DefaultPieceSize+5)
	if err := b.hub.Fetch(ctx, blob); err != nil {
		t.Fatal(err)
	}
	if !sameBlob(t, a.cfg.Store, b.cfg.Store, blob) {
		t.Fatal("the fetched blob differs")
	}
	cancel()
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("the content stream outlived its context")
	}
}

// TestContentNeedsMember: a content stream from a caller known only by a
// sync key (no member's key) is refused.
func TestContentNeedsMember(t *testing.T) { // not parallel: it bounds a wall-clock time tightly
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := keys.PeriodOf(time.Now())
	callee := x.m2.Rendezvous(x.g, p).Public()
	c, err := a.h.ep.Connect(ctx, keys.CryptoSigner(x.g.SyncKey(p, callee)), callee)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cl, err := hy2.Dial(ctx, c, c.Remote, c.PeerKey, hy2.FromSecret(c.Secret, hy2.ObfsUTP))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	stream, err := cl.DialConn(ctx, contentStreamName)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// Writing sends the stream's request (hysteria2 streams are lazy).
	if _, err := stream.Write([]byte{0, 0, 0, 1, 9}); err != nil {
		t.Fatal(err)
	}
	// Refused, the callee ends the connection once the stream's close has
	// had lingerFor (CallTimeout) to reach us; kept, the stream would hold
	// it open.
	start := time.Now()
	eventually(t, "the callee kept the connection", func() bool { return b.h.serving.Load() == 0 })
	if d := time.Since(start); d > b.cfg.CallTimeout*3/2 {
		t.Fatalf("the connection lasted %v, as if its stream were kept", d)
	}
	b.cmu.Lock()
	n := len(b.contents)
	b.cmu.Unlock()
	if n != 0 {
		t.Fatalf("%d members with content streams", n)
	}
}

// TestContentFallsBackToSuperseded: a member still on the secret a rekey
// superseded is reached for content under it, as a call reaches it.
func TestContentFallsBackToSuperseded(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	m1 := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rekey(t, ctx, owner) // m1 hasn't heard: it listens under the old secret only
	if m1.Group() == owner.Group() {
		t.Fatal("the member followed the rekey (the test needs it not to)")
	}
	go func() { _ = owner.openContent(ctx, x.m1.Public()) }()
	eventually(t, "no content stream to a member on the superseded secret", func() bool {
		return contentWith(m1, x.owner.Public()) == 1
	})
}

// TestRemovedMemberContentClosed: removing a member closes its content
// streams.
func TestRemovedMemberContentClosed(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	m := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	opened := make(chan error, 1)
	go func() { opened <- m.openContent(ctx, x.owner.Public()) }()
	eventually(t, "the content stream never opened", func() bool { return contentWith(owner, x.m2.Public()) == 1 })
	if err := owner.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Remove(x.m2.Public(), 0, [32]byte{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := contentWith(owner, x.m2.Public()); n != 0 {
		t.Fatalf("the removed member still has %d content streams", n)
	}
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("the removed member's side of the stream stayed open")
	}
}

// TestContentOutlastsSession: a content stream isn't ended by the session
// timeout, and a group session runs alongside it.
func TestContentOutlastsSession(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.joinWith(t, host(t, seed), x.m1, x.r, func(c *Config) { c.SessionTimeout = time.Second })
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go func() { _ = b.openContent(ctx, x.m1.Public()) }()
	eventually(t, "the content stream never opened", func() bool { return contentWith(a, x.m2.Public()) == 1 })
	if err := b.Call(ctx, x.m1.Public()); err != nil {
		t.Fatalf("a session alongside the content stream: %v", err)
	}
	time.Sleep(2500 * time.Millisecond) // past a's session timeout
	if contentWith(a, x.m2.Public()) != 1 {
		t.Fatal("the session timeout ended the content stream")
	}
	blob := publish(t, a, content.DefaultPieceSize)
	if err := b.hub.Fetch(ctx, blob); err != nil {
		t.Fatal(err)
	}
}

// TestServedConnectionsLeaveNothing: a served connection's transport
// goroutines end with it, not with the host. (hysteria2 keeps a watcher per
// authenticated connection until its context ends.)
func TestServedConnectionsLeaveNothing(t *testing.T) { // not parallel: it reads every goroutine's stack
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := a.Call(ctx, x.m2.Public()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the callee's connection didn't end", func() bool { return b.h.serving.Load() == 0 })
	eventually(t, "a served connection left its hysteria2 watcher running", func() bool {
		buf := make([]byte, 1<<22)
		buf = buf[:runtime.Stack(buf, true)]
		for _, g := range strings.Split(string(buf), "\n\n") {
			if strings.Contains(g, "hysteria2.(*serverSession") && strings.Contains(g, "ServeHTTP.func") {
				return false
			}
		}
		return true
	})
}

// TestContentRank: a member's content stream is replaced only by one that
// outranks it (both ends order them alike), and the one it replaces is
// closed.
func TestContentRank(t *testing.T) {
	t.Parallel()
	m := me(3)
	n := &Node{cfg: Config{Me: me(2)}, contents: map[keys.PublicKey]*contentSlot{}, draining: map[keys.PublicKey]*contentSlot{}}
	n.roles.Store(&rolesView{roles: map[keys.PublicKey]roster.Role{m.Public(): roster.Member}})
	slot := func(rank string) (*contentSlot, *closeRecorder) {
		c := &closeRecorder{}
		return &contentSlot{c: c, rank: []byte(rank), done: make(chan struct{})}, c
	}
	b, bc := slot("b")
	if prev, ok := n.addContent(m.Public(), b); !ok || prev != nil {
		t.Fatal("the first stream wasn't kept")
	}
	if c, _ := slot("c"); func() bool { _, ok := n.addContent(m.Public(), c); return ok }() {
		t.Fatal("a stream it outranks replaced the kept one")
	}
	if same, _ := slot("b"); func() bool { _, ok := n.addContent(m.Public(), same); return ok }() {
		t.Fatal("a stream of equal rank replaced the kept one")
	}
	a, _ := slot("a")
	prev, ok := n.addContent(m.Public(), a)
	if !ok || prev != b || !bc.closed {
		t.Fatal("a stream outranking the kept one didn't replace and close it")
	}
	n.removeContent(m.Public(), b) // the replaced one ending leaves the new one kept
	if n.contents[m.Public()] != a {
		t.Fatal("the replaced stream's end dropped its replacement")
	}
}

// closeRecorder notes being closed.
type closeRecorder struct{ closed bool }

func (c *closeRecorder) Close() error { c.closed = true; return nil }

// TestNoContentAfterLeave: once the group has left the host (a failed Join
// included), no content stream is kept.
func TestNoContentAfterLeave(t *testing.T) {
	t.Parallel()
	m := me(3)
	n := &Node{cfg: Config{Me: me(2)}, contents: map[keys.PublicKey]*contentSlot{}, draining: map[keys.PublicKey]*contentSlot{}}
	n.roles.Store(&rolesView{roles: map[keys.PublicKey]roster.Role{m.Public(): roster.Member}})
	n.closeContent()
	if _, ok := n.addContent(m.Public(), &contentSlot{c: &closeRecorder{}, rank: []byte("a"), done: make(chan struct{})}); ok {
		t.Fatal("a content stream was kept after the group left")
	}
}

// TestConcurrentContentStreams: streams opened at once between two
// members, either way and twice the same way, leave one kept, the same at
// both ends, which carries a fetch.
func TestConcurrentContentStreams(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go func() { _ = a.openContent(ctx, x.m2.Public()) }()
	go func() { _ = b.openContent(ctx, x.m1.Public()) }()
	go func() { _ = b.openContent(ctx, x.m1.Public()) }()
	rank := func(n *Node, m keys.PublicKey) []byte {
		n.cmu.Lock()
		defer n.cmu.Unlock()
		if s := n.contents[m]; s != nil {
			return s.rank
		}
		return nil
	}
	eventually(t, "the two ends didn't settle on one stream", func() bool {
		ra, rb := rank(a, x.m2.Public()), rank(b, x.m1.Public())
		return ra != nil && bytes.Equal(ra, rb)
	})
	blob := publish(t, a, content.DefaultPieceSize)
	if err := b.hub.Fetch(ctx, blob); err != nil {
		t.Fatalf("a fetch over the kept stream: %v", err)
	}
}

// TestHeldBlobAdvertised: a blob published while publishing is paused (its
// announcement held) is advertised to open content streams all the same:
// a stream can outlast the pause.
func TestHeldBlobAdvertised(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	x.admins(t)
	f, err := x.r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	seed := network(t, 10)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	m := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go func() { _ = owner.openContent(ctx, x.m1.Public()) }()
	eventually(t, "the content stream never opened", func() bool { return contentWith(m, x.owner.Public()) == 1 })
	// Concurrent removals call for a rekey m can't make: it pauses.
	if err := m.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error { return x.expose(r) }); err != nil {
		t.Fatal(err)
	}
	if !m.Paused() {
		t.Fatal("the member's publishing didn't pause (the test needs it to)")
	}
	d := make([]byte, content.DefaultPieceSize)
	if _, err := rand.Read(d); err != nil {
		t.Fatal(err)
	}
	id, queued, err := m.PublishBlob(ctx, bytes.NewReader(d), nil)
	if err != nil || !queued {
		t.Fatalf("publishing while paused: queued %v, %v", queued, err)
	}
	blob, _ := m.cfg.Store.Info(id)
	if err := owner.hub.Fetch(ctx, blob); err != nil {
		t.Fatalf("a held announcement's blob: %v", err)
	}
}

// TestReplacementWaitsThroughCancel: a stream that replaced another keeps
// its place until that one is done, even once its context ends, so a
// stream after it can't reach the hub while the first still might.
func TestReplacementWaitsThroughCancel(t *testing.T) {
	t.Parallel()
	m := me(3)
	n := &Node{cfg: Config{Me: me(2)}, contents: map[keys.PublicKey]*contentSlot{}, draining: map[keys.PublicKey]*contentSlot{}}
	n.roles.Store(&rolesView{roles: map[keys.PublicKey]roster.Role{m.Public(): roster.Member}})
	first := &contentSlot{c: &closeRecorder{}, rank: []byte("c"), done: make(chan struct{})}
	if _, ok := n.addContent(m.Public(), first); !ok {
		t.Fatal("the first stream wasn't kept")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a, b := net.Pipe()
	defer b.Close()
	returned := make(chan error, 1)
	go func() { returned <- n.content(ctx, m.Public(), a, []byte("b")) }()
	select {
	case err := <-returned:
		t.Fatalf("the cancelled replacement left before the one it replaced was done: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	n.cmu.Lock()
	kept := n.contents[m.Public()]
	n.cmu.Unlock()
	if kept == nil || string(kept.rank) != "b" {
		t.Fatal("the cancelled replacement gave up its place early")
	}
	close(first.done)
	if err := <-returned; !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled replacement: %v", err)
	}
}

// TestContentOpenOnce: openContent with a stream kept with the member
// already doesn't dial another.
func TestContentOpenOnce(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go func() { _ = a.openContent(ctx, x.m2.Public()) }()
	eventually(t, "the content stream never opened", func() bool { return contentWith(a, x.m2.Public()) == 1 })
	if err := a.openContent(ctx, x.m2.Public()); !errors.Is(err, errContentOpen) {
		t.Fatalf("a second openContent with a stream kept: %v", err)
	}
	if n := b.h.serving.Load(); n != 1 {
		t.Fatalf("the member serves %d connections from us", n)
	}
}

// TestDroppedStreamWaitedFor: a member's next stream after one dropped (its
// member left the roster, say) waits for the dropped one's hub session.
func TestDroppedStreamWaitedFor(t *testing.T) {
	t.Parallel()
	m := me(3)
	n := &Node{cfg: Config{Me: me(2)}, contents: map[keys.PublicKey]*contentSlot{}, draining: map[keys.PublicKey]*contentSlot{}}
	roles := map[keys.PublicKey]roster.Role{m.Public(): roster.Member}
	n.roles.Store(&rolesView{roles: roles})
	old := &contentSlot{c: &closeRecorder{}, rank: []byte("a"), done: make(chan struct{})}
	if _, ok := n.addContent(m.Public(), old); !ok {
		t.Fatal("the first stream wasn't kept")
	}
	n.dropContent(nil) // a roster that wouldn't fold, for one refresh
	next := &contentSlot{c: &closeRecorder{}, rank: []byte("z"), done: make(chan struct{})}
	prev, ok := n.addContent(m.Public(), next)
	if !ok || prev != old {
		t.Fatal("the next stream doesn't wait for the dropped one")
	}
	n.removeContent(m.Public(), old) // its content call returns
	if n.draining[m.Public()] != nil {
		t.Fatal("the dropped stream is still draining once done")
	}
}

// TestRemovedPastSessionTimeout: a member removed while a content stream
// that outlived the session timeout is open hears of it promptly: the
// stream's close isn't lost to the connection's teardown.
func TestRemovedPastSessionTimeout(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.joinWith(t, host(t, seed), x.owner, x.r, func(c *Config) { c.SessionTimeout = time.Second })
	m := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	opened := make(chan error, 1)
	go func() { opened <- m.openContent(ctx, x.owner.Public()) }()
	eventually(t, "the content stream never opened", func() bool { return contentWith(owner, x.m2.Public()) == 1 })
	time.Sleep(2 * time.Second) // past the owner's session timeout
	if err := owner.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Remove(x.m2.Public(), 0, [32]byte{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("the removed member's side stayed open: the stream's close was lost")
	}
}

// TestReplacedWhileWaitingStaysOff: a stream replaced, or closed by Leave,
// while it waited for the one before it doesn't reach the hub. (n has no
// hub: reaching it panics.)
func TestReplacedWhileWaitingStaysOff(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"replaced", "left"} {
		t.Run(how, func(t *testing.T) {
			m := me(3)
			n := &Node{cfg: Config{Me: me(2)}, contents: map[keys.PublicKey]*contentSlot{}, draining: map[keys.PublicKey]*contentSlot{}}
			n.roles.Store(&rolesView{roles: map[keys.PublicKey]roster.Role{m.Public(): roster.Member}})
			first := &contentSlot{c: &closeRecorder{}, rank: []byte("c"), done: make(chan struct{})}
			if _, ok := n.addContent(m.Public(), first); !ok {
				t.Fatal("the first stream wasn't kept")
			}
			a, b := net.Pipe()
			defer b.Close()
			returned := make(chan error, 1)
			go func() { returned <- n.content(context.Background(), m.Public(), a, []byte("b")) }()
			eventually(t, "the second stream wasn't kept", func() bool {
				n.cmu.Lock()
				defer n.cmu.Unlock()
				s := n.contents[m.Public()]
				return s != nil && string(s.rank) == "b"
			})
			if how == "replaced" {
				third := &contentSlot{c: &closeRecorder{}, rank: []byte("a"), done: make(chan struct{})}
				if _, ok := n.addContent(m.Public(), third); !ok {
					t.Fatal("the third stream wasn't kept")
				}
			} else {
				n.closeContent()
			}
			close(first.done)
			if err := <-returned; !errors.Is(err, errContentRefused) {
				t.Fatalf("the stream %s while waiting: %v", how, err)
			}
		})
	}
}

// TestRefusalsDontKeepConnection: content streams refused one after another
// on a connection don't put off its end: it's fixed when first asked for.
func TestRefusalsDontKeepConnection(t *testing.T) { // not parallel: it bounds a wall-clock time tightly
	seed := network(t, 10)
	x := newGroup(t)
	a := x.join(t, host(t, seed), x.m1, x.r)
	b := x.join(t, host(t, seed), x.m2, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := keys.PeriodOf(time.Now())
	callee := x.m2.Rendezvous(x.g, p).Public()
	c, err := a.h.ep.Connect(ctx, keys.CryptoSigner(x.g.SyncKey(p, callee)), callee)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cl, err := hy2.Dial(ctx, c, c.Remote, c.PeerKey, hy2.FromSecret(c.Secret, hy2.ObfsUTP))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	start := time.Now()
	for b.h.serving.Load() != 0 || time.Since(start) < 100*time.Millisecond {
		if time.Since(start) > 4*b.cfg.CallTimeout {
			t.Fatal("refused streams kept the connection")
		}
		if stream, err := cl.DialConn(ctx, contentStreamName); err == nil {
			_, _ = stream.Write([]byte{0, 0, 0, 1, 9}) // sends the request: refused
			_ = stream.Close()
		}
		time.Sleep(500 * time.Millisecond)
	}
	if d := time.Since(start); d > b.cfg.CallTimeout*2 {
		t.Fatalf("the connection lasted %v under a stream of refusals", d)
	}
}
