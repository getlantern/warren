package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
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

// contentWith is how many content streams n has open with member.
func contentWith(n *Node, member keys.PublicKey) int {
	n.cmu.Lock()
	defer n.cmu.Unlock()
	return len(n.contents[member])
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
func TestContentNeedsMember(t *testing.T) {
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
	// Refused, the callee ends the connection at once; kept, it would
	// stay until it went idle (2×CallTimeout, 6s here).
	start := time.Now()
	eventually(t, "the callee kept the connection", func() bool { return b.h.serving.Load() == 0 })
	if d := time.Since(start); d > b.cfg.CallTimeout {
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
func TestServedConnectionsLeaveNothing(t *testing.T) {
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

// TestContentTieBreak: with streams both ways between two members, the one
// the member with the smaller key dialed is kept on both sides.
func TestContentTieBreak(t *testing.T) {
	lo, hi := me(2), me(3)
	if l, h := lo.Public(), hi.Public(); bytes.Compare(l[:], h[:]) > 0 {
		lo, hi = hi, lo
	}
	node := func(id *keys.Identity, other *keys.Identity) *Node {
		n := &Node{cfg: Config{Me: id}, contents: map[keys.PublicKey]map[io.Closer]bool{}}
		n.roles.Store(&rolesView{roles: map[keys.PublicKey]roster.Role{other.Public(): roster.Member}})
		return n
	}
	type closer struct{ io.Closer }
	// The smaller key's side: its own dialed stream beats an incoming one.
	l := node(lo, hi)
	if !l.addContent(hi.Public(), &closer{}, true) {
		t.Fatal("the dialed stream was refused")
	}
	if l.addContent(hi.Public(), &closer{}, false) {
		t.Fatal("the smaller key's side took the other member's stream over its own")
	}
	// The larger key's side: an incoming stream (dialed by the smaller key)
	// is taken over its own, and its own is refused over an incoming one.
	h := node(hi, lo)
	if !h.addContent(lo.Public(), &closer{}, true) || !h.addContent(lo.Public(), &closer{}, false) {
		t.Fatal("the larger key's side refused the smaller key's stream")
	}
	h2 := node(hi, lo)
	if !h2.addContent(lo.Public(), &closer{}, false) {
		t.Fatal("the incoming stream was refused")
	}
	if h2.addContent(lo.Public(), &closer{}, true) {
		t.Fatal("the larger key's side kept its own stream over the smaller key's")
	}
}

// TestNoContentAfterLeave: once the group has left the host (a failed Join
// included), no content stream is recorded.
func TestNoContentAfterLeave(t *testing.T) {
	m := me(3)
	n := &Node{cfg: Config{Me: me(2)}, contents: map[keys.PublicKey]map[io.Closer]bool{}}
	n.roles.Store(&rolesView{roles: map[keys.PublicKey]roster.Role{m.Public(): roster.Member}})
	n.closeContent()
	if n.addContent(m.Public(), io.NopCloser(nil), false) {
		t.Fatal("a content stream was recorded after the group left")
	}
}

// TestHeldBlobAdvertised: a blob published while publishing is paused (its
// announcement held) is advertised to open content streams all the same:
// a stream can outlast the pause.
func TestHeldBlobAdvertised(t *testing.T) {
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
