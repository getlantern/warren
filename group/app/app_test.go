package app

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/driver"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/join"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/node"
	"github.com/getlantern/warren/group/roster"
	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/overlay"
)

var community = overlay.NewKey("fa")

func dhtConfig(readOnly bool) dht.Config {
	var id krpc.NodeID
	_, _ = crand.Read(id[:])
	return dht.Config{
		ID:           community.Tag(krpc.SecureID(netip.MustParseAddr("127.0.0.1"), id)),
		Community:    &community,
		ReadOnly:     readOnly,
		Unrestricted: true,
		QueryTimeout: time.Second,
	}
}

// network starts DHT routers on loopback and returns a seed address.
func network(t *testing.T, size int) netip.AddrPort {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var nodes []*driver.Node
	for i := range size {
		n, err := driver.Listen("127.0.0.1:0", dhtConfig(false))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		if i > 0 {
			_, _ = n.Bootstrap(ctx, []netip.AddrPort{nodes[0].Addr()})
		}
		nodes = append(nodes, n)
	}
	for _, n := range nodes {
		_, _ = n.Bootstrap(ctx, []netip.AddrPort{nodes[len(nodes)-1].Addr()})
	}
	return nodes[0].Addr()
}

// recorder collects an App's events.
type recorder struct {
	mu     sync.Mutex
	events []Event
	hook   func(Event) // called first, if set, outside mu
}

func (r *recorder) add(e Event) {
	r.mu.Lock()
	hook := r.hook
	r.mu.Unlock()
	if hook != nil {
		hook(e)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) has(kind, author string, seq uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		if e.Kind == kind && (author == "" || e.Author == author) && (seq == 0 || e.Seq == seq) {
			return true
		}
	}
	return false
}

// open starts an App on dir against seed, recording its events.
func open(t *testing.T, dir string, seed netip.AddrPort) (*App, *recorder) {
	t.Helper()
	rec := &recorder{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a, err := Open(ctx, Config{
		Dir:      dir,
		Endpoint: endpoint.Config{DHT: dhtConfig(true), DHTAddr: "127.0.0.1:0", DataIP: net.IPv4(127, 0, 0, 1)},
		Seeds:    []netip.AddrPort{seed},
		OnEvent:  rec.add,
		// Sync at most twice a minute: each sync is a new connection to every
		// member, and an endpoint takes three a minute from one caller (and
		// from one address: every host here is on 127.0.0.1), so faster syncs
		// lock out the connections a test is waiting on.
		Tick: 200 * time.Millisecond, Sync: 30 * time.Second, Directory: time.Hour,
		CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a, rec
}

func eventually(t *testing.T, msg string, ok func() bool) {
	t.Helper()
	eventuallyFor(t, 20*time.Second, msg, ok)
}

// eventuallyFor is eventually waiting up to d.
func eventuallyFor(t *testing.T, d time.Duration, msg string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(d); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
	}
}

// TestCreateInviteJoin: a group founded on one App takes a second through
// an invite link; a post from the joiner reaches the founder (an event and
// a message), and both list the two members.
func TestCreateInviteJoin(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, arec := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	link, err := g.Invite(ctx, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := open(t, t.TempDir(), seed)
	defer b.Close()
	gb, err := b.Join(ctx, link, "Bob")
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if gb.ID() != g.ID() || gb.Name() != "family" {
		t.Fatalf("joined %s %q, want %s %q", gb.ID(), gb.Name(), g.ID(), "family")
	}
	if _, err := gb.Post(ctx, []byte("hello from Bob")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the founder never heard of the joiner's post", func() bool {
		return arec.has(EventMessage, gb.Me(), 1)
	})
	msgs, err := g.Messages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range msgs {
		if m.Author == gb.Me() && string(m.Text) == "hello from Bob" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the founder's messages: %+v", msgs)
	}
	for _, grp := range []*Group{g, gb} {
		members, err := grp.Members(ctx)
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]string{}
		for _, m := range members {
			names[m.Key] = m.Name
		}
		if len(members) != 2 || names[gb.Me()] != "Bob" || names[g.Me()] != "Owner" {
			t.Fatalf("members as %s sees them: %+v", grp.Me(), members)
		}
	}
}

// TestReopenKeepsState: an App closed and opened again on its directory
// runs the same group, its posts kept, and posts on without forking its
// log.
func TestReopenKeepsState(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	a, _ := open(t, dir, seed)
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	id := g.ID()
	if _, err := g.Post(ctx, []byte("before")); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	again, _ := open(t, dir, seed)
	defer again.Close()
	g2 := again.Group(id)
	if g2 == nil {
		t.Fatalf("the group isn't back after reopening; have %d", len(again.Groups()))
	}
	if _, err := g2.Post(ctx, []byte("after")); err != nil {
		t.Fatal(err)
	}
	msgs, err := g2.Messages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 || string(msgs[0].Text) != "before" || string(msgs[1].Text) != "after" || msgs[1].Seq != 2 {
		t.Fatalf("messages after reopening: %+v", msgs)
	}
}

// TestShareAndFetch: a file shared on one App is fetched and read back,
// byte for byte, on another member's.
func TestShareAndFetch(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	link, err := g.Invite(ctx, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, brec := open(t, t.TempDir(), seed)
	defer b.Close()
	gb, err := b.Join(ctx, link, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 300<<10)
	_, _ = crand.Read(data)
	fileID, _, err := g.Share(ctx, bytes.NewReader(data), []byte("photo.jpg"))
	if err != nil {
		t.Fatal(err)
	}
	// Learned at the joiner's next sync: within one sync interval (30s).
	eventuallyFor(t, 40*time.Second, "the joiner never heard of the shared file", func() bool {
		return brec.has(EventMessage, g.Me(), 0)
	})
	if err := gb.Fetch(ctx, g.Me(), fileID); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	r, err := gb.Open(ctx, g.Me(), fileID)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read back %d bytes, %v", len(got), err)
	}
	// Range serving (a video, say): seek into it and read from there.
	if r.Size() != int64(len(data)) {
		t.Fatalf("size %d, want %d", r.Size(), len(data))
	}
	const off = 200 << 10
	if _, err := r.Seek(off, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	tail, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(tail, data[off:]) {
		t.Fatalf("read %d bytes from %d, %v", len(tail), off, err)
	}
	msgs, err := gb.Messages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if m.File != nil && m.File.ID == fileID && string(m.File.Meta) == "photo.jpg" {
			return
		}
	}
	t.Fatalf("the joiner's messages don't list the file: %+v", msgs)
}

// TestOpenSkipsBroken: a group whose state is damaged doesn't keep the
// others from running (it's reported by LoadErrors), and a directory a
// create or join left unfinished is skipped.
func TestOpenSkipsBroken(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	a, _ := open(t, dir, seed)
	good, err := a.Create(ctx, "good")
	if err != nil {
		t.Fatal(err)
	}
	bad, err := a.Create(ctx, "bad")
	if err != nil {
		t.Fatal(err)
	}
	goodID, badDir := good.ID(), bad.dir
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, stateFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, groupsDir, "unfinished"), 0o700); err != nil { // a join killed midway
		t.Fatal(err)
	}
	again, _ := open(t, dir, seed)
	defer again.Close()
	if again.Group(goodID) == nil || len(again.Groups()) != 1 {
		t.Fatalf("running %d groups, want the good one", len(again.Groups()))
	}
	if errs := again.LoadErrors(); len(errs) != 1 {
		t.Fatalf("load errors %v, want the damaged group's", errs)
	}
}

// TestMemberEvents: issuing an invite isn't a membership change, and a
// join is.
func TestMemberEvents(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, arec := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	link, err := g.Invite(ctx, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // a couple of ticks
	if arec.has(EventMembers, "", 0) {
		t.Fatal("an invite was reported as a membership change")
	}
	b, _ := open(t, t.TempDir(), seed)
	defer b.Close()
	if _, err := b.Join(ctx, link, "Bob"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a join wasn't reported as a membership change", func() bool { return arec.has(EventMembers, "", 0) })
}

// TestPostSavedAtOnce: a post is on disk when Post returns, before any
// Close, so a crash then can't make a restart sign another entry at its
// number (forking the log).
func TestPostSavedAtOnce(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Post(ctx, []byte("kept")); err != nil {
		t.Fatal(err)
	}
	_, _, logs, _, _, err := loadState(g.dir)
	if err != nil {
		t.Fatal(err)
	}
	if l := logs.Log(g.me.Public()); l == nil || len(l.Held()) != 1 {
		t.Fatal("a post isn't on disk when Post returns")
	}
}

// TestInviteSaved: an invite, a roster change no role sees, is on disk by
// the next tick, so a restart's roster still holds the invite its link
// names.
func TestInviteSaved(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	_, r0, _, _, _, err := loadState(g.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Invite(ctx, 1, time.Hour); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the invite never reached disk", func() bool {
		_, r, _, _, _, err := loadState(g.dir)
		return err == nil && r.Len() > r0.Len()
	})
}

// TestHeldPostsReturn: a post saved held (closed while it couldn't be
// appended) goes back to the node when the group runs again and is
// appended, then isn't saved as held any more.
func TestHeldPostsReturn(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	a, _ := open(t, dir, seed)
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	id, gdir := g.ID(), g.dir
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	// As if it closed with a post held.
	raw, err := os.ReadFile(filepath.Join(gdir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	raw = appendRecord(raw, recHeld, append([]byte{byte(memberlog.App)}, "held text"...))
	raw = appendRecord(raw, recHeld, append([]byte{0x7f}, "no such kind"...)) // left out at load: it could never be posted
	if err := os.WriteFile(filepath.Join(gdir, stateFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	again, _ := open(t, dir, seed)
	defer again.Close()
	// Appended while the node started, before the app's first tick: saved
	// already, as an entry rather than held.
	if _, _, logs, held, _, err := loadState(gdir); err != nil || len(held) != 0 || len(logs.Log(g.me.Public()).Held()) != 1 {
		t.Fatalf("held posts appended at start weren't saved at once: %d held, err %v", len(held), err)
	}
	g2 := again.Group(id)
	if g2 == nil {
		t.Fatal("the group isn't back")
	}
	eventually(t, "the held post was never appended", func() bool {
		msgs, err := g2.Messages(ctx)
		return err == nil && len(msgs) == 1 && string(msgs[0].Text) == "held text"
	})
	eventually(t, "the appended post is still saved as held", func() bool {
		_, _, _, held, _, err := loadState(gdir)
		return err == nil && len(held) == 0
	})
}

// TestRestoringKept: a group restoring stays so across restarts until the
// app ends it, and is saved as no longer restoring once it does.
func TestRestoringKept(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	a, _ := open(t, dir, seed)
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	id, gdir := g.ID(), g.dir
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(gdir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gdir, stateFile), appendRecord(raw, recRestoring, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the second open is after a save that didn't end it
		b, _ := open(t, dir, seed)
		if g := b.Group(id); g == nil || !g.Restoring() {
			t.Fatalf("open %d: not restoring", i+1)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := open(t, dir, seed)
	defer b.Close()
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		// Ended but not saved as ended: EndRestore says so, and calling it
		// again once saving works saves it.
		if err := os.Chmod(gdir, 0o500); err != nil {
			t.Fatal(err)
		}
		err := b.Group(id).EndRestore(ctx)
		_ = os.Chmod(gdir, 0o700)
		if err == nil {
			t.Fatal("EndRestore hid a failed save")
		}
	}
	if err := b.Group(id).EndRestore(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, restoring, err := loadState(gdir); err != nil || restoring {
		t.Fatalf("still saved restoring after EndRestore (err %v)", err)
	}
}

// TestJoinRetryKeepsIdentity: a join that fails leaves its identity, and
// joining again by the same link joins as that member; another link gets
// a new one.
func TestJoinRetryKeepsIdentity(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	link, err := g.Invite(ctx, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bdir := t.TempDir()
	b, _ := open(t, bdir, seed)
	defer b.Close()
	dead, stop := context.WithCancel(ctx)
	stop()
	if _, err := b.Join(dead, link, "Bob"); err == nil {
		t.Fatal("a join with its context ended went through")
	}
	dirs, err := os.ReadDir(filepath.Join(bdir, groupsDir))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("a failed join's identity wasn't kept: %d dirs, %v", len(dirs), err)
	}
	gb, err := b.Join(ctx, link, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	if gb.Me() != dirs[0].Name() {
		t.Fatal("the retry joined with a new identity")
	}
	other, err := g.Invite(ctx, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	iv, err := join.ParseLink(other)
	if err != nil {
		t.Fatal(err)
	}
	me, _, err := b.joinIdentity(iv)
	if err != nil || hex.EncodeToString(func() []byte { k := me.Public(); return k[:] }()) == gb.Me() {
		t.Fatalf("another link reused a finished join's identity (%v)", err)
	}
}

// TestSaveFailureStopsSigning: when what was just signed can't be saved,
// the app hears of it and nothing more is signed until a save succeeds.
func TestSaveFailureStopsSigning(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs directory permissions to bite")
	}
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, rec := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(g.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(g.dir, 0o700)
	if _, err := g.Post(ctx, []byte("signed, not saved")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "no save-failed event", func() bool { return rec.has(EventSaveFailed, "", 0) })
	if _, err := g.Post(ctx, []byte("refused")); !errors.Is(err, ErrUnsaved) {
		t.Fatalf("posted while unsaved: %v", err)
	}
	if err := os.Chmod(g.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Post(ctx, []byte("after")); err != nil {
		t.Fatalf("still refused once saving works: %v", err)
	}
	msgs, err := g.Messages(ctx)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("%d messages, %v", len(msgs), err)
	}
}

// TestSecondMembershipRefused: joining a group the App already runs, by
// another invite, is refused, and the first membership stays.
func TestSecondMembershipRefused(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	first, err := g.Invite(ctx, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	second, err := g.Invite(ctx, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bdir := t.TempDir()
	b, _ := open(t, bdir, seed)
	defer b.Close()
	gb, err := b.Join(ctx, first, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Join(ctx, second, "Bob again"); !errors.Is(err, ErrAlreadyMember) {
		t.Fatalf("a second membership: %v", err)
	}
	if got := b.Group(gb.ID()); got != gb || len(b.Groups()) != 1 {
		t.Fatal("the first membership was replaced")
	}
	if dirs, err := os.ReadDir(filepath.Join(bdir, groupsDir)); err != nil || len(dirs) != 1 {
		t.Fatalf("the second membership's directory stayed: %d, %v", len(dirs), err)
	}
}

// TestEventsInOrder: events reach OnEvent one at a time, in the order the
// App saw them, and OnEvent may call back into the App.
func TestEventsInOrder(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, rec := open(t, t.TempDir(), seed)
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	var inside, overlap atomic.Bool
	rec.mu.Lock()
	rec.hook = func(Event) {
		if inside.Swap(true) {
			overlap.Store(true)
		}
		if _, err := g.Messages(ctx); err != nil { // calling back in doesn't deadlock
			t.Error(err)
		}
		inside.Store(false)
	}
	rec.mu.Unlock()
	for i := 0; i < 5; i++ {
		if _, err := g.Post(ctx, []byte{byte('a' + i)}); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "not every post was reported", func() bool { return rec.has(EventMessage, g.Me(), 5) })
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if overlap.Load() {
		t.Fatal("OnEvent ran concurrently")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	var last uint64
	for _, e := range rec.events {
		if e.Kind != EventMessage {
			continue
		}
		if e.Seq <= last {
			t.Fatalf("messages out of order: %d after %d", e.Seq, last)
		}
		last = e.Seq
	}
}

// TestSaveMarkSeesHeldContents: a held queue emptied (TakeHeld) and
// refilled to the same length reads as changed, so it's saved.
func TestSaveMarkSeesHeldContents(t *testing.T) {
	me, err := keys.NewIdentity(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Found(me, "family", 1)
	if err != nil {
		t.Fatal(err)
	}
	logs, err := newLogs(r)
	if err != nil {
		t.Fatal(err)
	}
	a := markOf(r, logs, []node.Held{{Kind: memberlog.App, Body: []byte("a")}}, false)
	b := markOf(r, logs, []node.Held{{Kind: memberlog.App, Body: []byte("b")}}, false)
	if a == b {
		t.Fatal("held posts of the same count read as the same state")
	}
	if a != markOf(r, logs, []node.Held{{Kind: memberlog.App, Body: []byte("a")}}, false) {
		t.Fatal("the same state read as changed")
	}
}

// TestConcurrentClose: every Close returns only once the groups are
// saved, a concurrent one too.
func TestConcurrentClose(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Post(ctx, []byte("kept")); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			err := a.Close()
			if err == nil {
				select {
				case <-a.closeDone:
				default:
					err = errors.New("Close returned before closing finished")
				}
			}
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// TestNoStartAfterClose: a Create or Join after Close is refused, and
// leaves nothing on disk.
func TestNoStartAfterClose(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	a, _ := open(t, dir, seed)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, "late"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Create after Close: %v", err)
	}
	if dirs, err := os.ReadDir(filepath.Join(dir, groupsDir)); err != nil || len(dirs) != 0 {
		t.Fatalf("a refused Create left %d dirs (%v)", len(dirs), err)
	}
}

// TestJoinWaitEndsWithContext: a Join waiting for another to finish
// stops waiting when its context ends.
func TestJoinWaitEndsWithContext(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	link, err := g.Invite(ctx, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := open(t, t.TempDir(), seed)
	defer b.Close()
	b.joinMu <- struct{}{} // as if another Join were under way
	defer func() { <-b.joinMu }()
	short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
	defer stop()
	start := time.Now()
	if _, err := b.Join(short, link, "Bob"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a waiting Join: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("a waiting Join took %v to give up", d)
	}
}

// TestCallbacksBeforeShutdown: Close hands every queued event to OnEvent
// before the groups leave, so a callback can still read its group.
func TestCallbacksBeforeShutdown(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, rec := open(t, t.TempDir(), seed)
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	var readErr error
	var mu sync.Mutex
	rec.mu.Lock()
	rec.hook = func(e Event) {
		if e.Kind != EventMessage {
			return
		}
		time.Sleep(100 * time.Millisecond) // Close is under way by now
		_, err := g.Messages(ctx)
		mu.Lock()
		readErr = errors.Join(readErr, err)
		mu.Unlock()
	}
	rec.mu.Unlock()
	if _, err := g.Post(ctx, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if readErr != nil {
		t.Fatalf("a callback during Close couldn't read its group: %v", readErr)
	}
	if !rec.has(EventMessage, g.Me(), 1) {
		t.Fatal("the post's event never came")
	}
}

// TestOpenRefusesNegativeIntervals: a negative interval is refused before
// anything is made on disk (a negative Tick would panic the run loop).
func TestOpenRefusesNegativeIntervals(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	for _, cfg := range []Config{{Dir: dir, Tick: -time.Second}, {Dir: dir, Sync: -1}, {Dir: dir, Directory: -1},
		{Dir: dir, CallTimeout: -1}, {Dir: dir, SessionTimeout: -1}} {
		if _, err := Open(context.Background(), cfg); err == nil {
			t.Fatalf("opened with %+v", cfg)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("a refused Open made its directory: %v", err)
	}
}

// TestCloseWithBlockedCallback: a callback blocked until its group leaves
// doesn't hold Close forever: queued callbacks get drainWait against
// running groups, then the groups leave and free it.
func TestCloseWithBlockedCallback(t *testing.T) {
	old := drainWait
	drainWait = 300 * time.Millisecond
	defer func() { drainWait = old }()
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, rec := open(t, t.TempDir(), seed)
	a.leaveFor = 2 * time.Second // a regression shows in seconds, not a session's bound
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	rec.mu.Lock()
	rec.hook = func(e Event) {
		if e.Kind != EventMessage {
			return
		}
		for { // as a Fetch with no deadline would: ends only when the group leaves
			if _, err := g.Messages(context.Background()); err != nil {
				close(released)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	rec.mu.Unlock()
	if _, err := g.Post(ctx, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the callback is blocked by now
	closed := make(chan error, 1)
	go func() { closed <- a.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(a.leaveBound() + 15*time.Second):
		t.Fatal("Close waited on a callback blocked until shutdown")
	}
	select {
	case <-released:
	default:
		t.Fatal("Close returned before the blocked callback did")
	}
}

// TestClosedGroupWritesNothing: after Close, a Group kept by the app signs
// nothing, and its save hook refuses to write (as a node that outlived
// Close would call it), so it can't overwrite state a newer App uses.
func TestClosedGroupWritesNothing(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(g.dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Post(ctx, []byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Post after Close: %v", err)
	}
	if _, err := g.Invite(ctx, 1, time.Hour); !errors.Is(err, ErrClosed) {
		t.Fatalf("Invite after Close: %v", err)
	}
	if err := g.wrote(g.r, g.logs, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("the save hook after Close: %v", err)
	}
	if g.ref.fence.isStray() {
		t.Fatal("a group that left was marked stray")
	}
	gs := a.nodeConfig(g.dir, content.NewMemStore(), g.ref).Store.(*guardedStore)
	if _, err := gs.Create(); !errors.Is(err, ErrClosed) {
		t.Fatalf("a closed group's store took a new blob: %v", err)
	}
	if err := gs.Delete(content.ID{1}); !errors.Is(err, ErrClosed) {
		t.Fatalf("a closed group's store deleted: %v", err)
	}
	if err := g.closedErr(fmt.Errorf("posting: %w", node.ErrLeft)); !errors.Is(err, ErrClosed) {
		t.Fatalf("a call that reached the node after it left: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(g.dir, stateFile))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the state file changed after Close (%v)", err)
	}
}

// TestClosedAfterFailedLeave: when a group can't leave in time (something
// holds it), shutdown still marks it closed, so the node it leaves on the
// host until the host closes writes nothing to the group's directory: not
// the state file, not invite receipts.
func TestClosedAfterFailedLeave(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	a.leaveFor = 300 * time.Millisecond
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_ = g.n.Do(ctx, func(*roster.Roster, *memberlog.Set) error { // holds the group past the bound
			close(held)
			<-release
			return nil
		})
	}()
	released := false
	defer func() {
		if !released {
			close(release) // a check failed first: let the goroutine go
		}
		<-done // its refresh ends before the directory goes
	}()
	<-held
	before, err := os.ReadFile(filepath.Join(g.dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err == nil {
		t.Fatal("Close hid a group that couldn't leave")
	}
	close(release)
	released = true
	if _, err := g.Post(ctx, []byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Post after Close: %v", err)
	}
	if err := g.ref.wrote(g.r, g.logs, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("the save hook after Close: %v", err)
	}
	store := &inviteStore{dir: filepath.Join(g.dir, invitesDir), fence: &g.ref.fence}
	if err := store.Delete(keys.PublicKey{1}); !errors.Is(err, ErrClosed) {
		t.Fatalf("the invite store after Close: %v", err)
	}
	if !g.ref.fence.isStray() {
		t.Fatal("a group that couldn't leave wasn't marked stray")
	}
	gs, ok := a.nodeConfig(g.dir, content.NewMemStore(), g.ref).Store.(*guardedStore)
	if !ok {
		t.Fatal("the node's content store isn't guarded")
	}
	if err := gs.Delete(content.ID{1}); !errors.Is(err, ErrClosed) {
		t.Fatalf("the content store after Close: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(g.dir, stateFile))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the state file changed after Close (%v)", err)
	}
}

// TestFenceWaitsForWrites: closing waits for a write under way, then
// refuses new ones.
func TestFenceWaitsForWrites(t *testing.T) {
	var f fence
	inWrite, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = f.write(func() error {
			close(inWrite)
			<-release
			return nil
		})
	}()
	<-inWrite
	closed := make(chan struct{})
	go func() {
		f.close(false)
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("close didn't wait for the write under way")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	<-closed
	if err := f.write(func() error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("a write after close: %v", err)
	}
	f.close(true)
	if !f.isStray() {
		t.Fatal("not stray after stranding")
	}
}

// TestClosedStoreDeletesOwnSeal: once the group is closed, its store
// refuses deletes, except, after a normal leave, of a blob it sealed that
// no announcement named (a Share cut short by Close removes what it
// sealed); one announced is fenced like any other, and a stranded group
// deletes nothing.
func TestClosedStoreDeletesOwnSeal(t *testing.T) {
	ref := &groupRef{}
	gs := ref.guard(content.NewMemStore())
	seal := func() content.ID {
		t.Helper()
		s, err := content.SealTo(gs, bytes.NewReader(bytes.Repeat([]byte("x"), 100<<10)), 0)
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	own, announced := seal(), seal()
	gs.announced(announced)
	ref.fence.close(false)
	if err := gs.Delete(own); err != nil {
		t.Fatalf("deleting its own unannounced seal after the group left: %v", err)
	}
	if err := gs.Delete(announced); !errors.Is(err, ErrClosed) {
		t.Fatalf("deleting an announced blob after close: %v", err)
	}
	if err := gs.Delete(content.ID{9}); !errors.Is(err, ErrClosed) {
		t.Fatalf("deleting another blob after close: %v", err)
	}
	// Stranded (strand closes the fence as stray first): its node runs on,
	// so even its own seals stay.
	sref := &groupRef{}
	sgs := sref.guard(content.NewMemStore())
	s, err := content.SealTo(sgs, bytes.NewReader(bytes.Repeat([]byte("y"), 100<<10)), 0)
	if err != nil {
		t.Fatal(err)
	}
	sref.fence.close(true)
	if err := sgs.Delete(s.ID); !errors.Is(err, ErrClosed) {
		t.Fatalf("a stranded group deleted its own seal: %v", err)
	}
	if _, ok := sgs.Info(s.ID); !ok {
		t.Fatal("the stranded group's seal is gone")
	}
}

// TestCloseWithCallbackWaitingOnHeldGroup: a callback reading its group
// with no deadline, while app code holds the group across Close, doesn't
// keep Close from returning: the host closing ends the callback's wait.
func TestCloseWithCallbackWaitingOnHeldGroup(t *testing.T) {
	old := drainWait
	drainWait = 200 * time.Millisecond
	defer func() { drainWait = old }()
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, rec := open(t, t.TempDir(), seed)
	a.leaveFor = 300 * time.Millisecond
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	inCallback := make(chan struct{})
	rec.mu.Lock()
	rec.hook = func(e Event) {
		if e.Kind == EventMessage {
			<-held
			close(inCallback)
			_, _ = g.Messages(context.Background()) // waits on the held group
		}
	}
	rec.mu.Unlock()
	if _, err := g.Post(ctx, []byte("hi")); err != nil { // its event reaches the hook
		t.Fatal(err)
	}
	go func() {
		defer close(done)
		_ = g.n.Do(ctx, func(*roster.Roster, *memberlog.Set) error {
			close(held)
			<-release
			return nil
		})
	}()
	defer func() { close(release); <-done }()
	<-inCallback
	time.Sleep(50 * time.Millisecond) // the callback waits on the held group
	closed := make(chan error, 1)
	go func() { closed <- a.Close() }()
	select {
	case <-closed:
	case <-time.After(20 * time.Second):
		t.Fatal("Close waited on a callback waiting on a held group")
	}
}

// TestEndRestoreAfterOwnLeave: a group left through Node() while the App
// runs isn't the App closing: EndRestore says what happened (the node
// left), not ErrClosed.
func TestEndRestoreAfterOwnLeave(t *testing.T) {
	seed := network(t, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, _ := open(t, t.TempDir(), seed)
	defer a.Close()
	g, err := a.Create(ctx, "family")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Node().Leave(ctx); err != nil {
		t.Fatal(err)
	}
	err = g.EndRestore(ctx)
	if errors.Is(err, ErrClosed) || !errors.Is(err, node.ErrLeft) {
		t.Fatalf("EndRestore on a group left through Node(): %v", err)
	}
}

// TestDirInUse: a second App on a directory is refused until the first has
// closed.
func TestDirInUse(t *testing.T) {
	seed := network(t, 3)
	dir := t.TempDir()
	a, _ := open(t, dir, seed)
	t.Cleanup(func() { _ = a.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if b, err := Open(ctx, Config{Dir: dir}); !errors.Is(err, ErrDirInUse) {
		if b != nil {
			_ = b.Close()
		}
		t.Fatalf("second Open on a held directory: %v, want ErrDirInUse", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	b, _ := open(t, dir, seed)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}
