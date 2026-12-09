package groups

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/driver"
	"github.com/getlantern/warren/group/app"
	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/overlay"
)

var community = overlay.NewKey("groups-test")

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

// network starts overlay routers on loopback and returns a seed, as
// host:port.
func network(t *testing.T, size int) string {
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
	return nodes[0].Addr().String()
}

// loopback makes Open run on the loopback network rather than as a phone.
// Sync stays at group/app's 30s: an endpoint takes three connections a
// minute from one caller and address (all of them 127.0.0.1 here), so
// faster syncs lock out the connections the test waits on.
func loopback(t *testing.T) {
	testHook = func(c *app.Config) {
		c.Endpoint.DHT = dhtConfig(true)
		c.Endpoint.DHTAddr = "127.0.0.1:0"
		c.Endpoint.DataIP = net.IPv4(127, 0, 0, 1)
		c.Tick, c.Directory = 200*time.Millisecond, time.Hour
		c.CallTimeout, c.SessionTimeout = 3*time.Second, 15*time.Second
	}
	t.Cleanup(func() { testHook = nil })
}

type event struct {
	kind, group, author string
	seq                 int64
}

// recorder is a Listener keeping what it was told.
type recorder struct {
	mu     sync.Mutex
	events []event
}

func (r *recorder) OnEvent(kind, group, author string, seq int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event{kind, group, author, seq})
}

func (r *recorder) has(kind, author string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		if e.kind == kind && (author == "" || e.author == author) {
			return true
		}
	}
	return false
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(40 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never:", what)
		}
	}
}

func open(t *testing.T, dir, seed string) (*Client, *recorder) {
	t.Helper()
	rec := &recorder{}
	c, err := Open(&Options{Dir: dir, Seeds: seed, CallSeconds: 60}, rec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, rec
}

// TestTwoPhones drives the binding as an app would, across the bridge's
// types only: string IDs, JSON lists, files by path.
func TestTwoPhones(t *testing.T) {
	loopback(t)
	seed := network(t, 10)
	a, recA := open(t, t.TempDir(), seed)
	b, recB := open(t, t.TempDir(), seed)

	gid, err := a.Create("family")
	if err != nil {
		t.Fatal(err)
	}
	var groups []groupInfo
	if err := json.Unmarshal([]byte(a.Groups()), &groups); err != nil || len(groups) != 1 || groups[0].ID != gid || groups[0].Name != "family" {
		t.Fatalf("Groups = %s (%v)", a.Groups(), err)
	}
	link, err := a.Invite(gid, 1, 3600)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.Join(link, "Bob"); err != nil || got != gid {
		t.Fatalf("Join = %s, %v; want %s", got, err, gid)
	}

	if _, err := a.Post(gid, "hello from a"); err != nil {
		t.Fatal(err)
	}
	me := groups[0].Me
	eventually(t, "b told of a's post", func() bool { return recB.has("message", me) })
	var msgs []message
	eventually(t, "b lists a's post", func() bool {
		js, err := b.Messages(gid)
		msgs = nil // Unmarshal into a used slice keeps fields the new JSON lacks
		return err == nil && json.Unmarshal([]byte(js), &msgs) == nil && len(msgs) > 0 && msgs[0].Kind == "post" && msgs[0].Text != nil && *msgs[0].Text == "hello from a"
	})

	data := bytes.Repeat([]byte("photo "), 50000) // 300 KB, several pieces
	path := filepath.Join(t.TempDir(), "beach.jpg")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	shared, err := b.Share(gid, path, `{"name":"beach.jpg","type":"image/jpeg"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Sync(gid); err != nil { // rather than wait out Sync
		t.Fatal(err)
	}
	var author string
	eventually(t, "a lists b's file", func() bool {
		js, err := a.Messages(gid)
		msgs = nil
		if err != nil || json.Unmarshal([]byte(js), &msgs) != nil {
			return false
		}
		for _, m := range msgs {
			if m.Kind == "file" && m.File != nil && m.File.ID == shared.ID && m.File.Meta == `{"name":"beach.jpg","type":"image/jpeg"}` && m.File.Size == uint64(len(data)) {
				author = m.Author
				return true
			}
		}
		return false
	})
	// Messages reads the node at once; the event comes at the group's next
	// tick.
	eventually(t, "a told of b's file", func() bool { return recA.has("message", author) })
	// The raw keys: a file has no text, a post no file.
	js, err := a.Messages(gid)
	if err != nil {
		t.Fatal(err)
	}
	var raw []map[string]any
	if err := json.Unmarshal([]byte(js), &raw); err != nil {
		t.Fatal(err)
	}
	for _, m := range raw {
		_, text := m["text"]
		_, f := m["file"]
		if (m["kind"] == "file") != f || (m["kind"] == "post") != text {
			t.Errorf("entry %v: kind %v with text %v, file %v", m, m["kind"], text, f)
		}
	}
	fetched, err := a.Fetch(gid, author, shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(fetched); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("fetched %d bytes (%v), want %d", len(got), err, len(data))
	}
	if fi, err := os.Stat(fetched); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no such modes
		t.Fatalf("fetched file mode %v, want 0600", fi.Mode().Perm())
	}
	if left, _ := os.ReadDir(filepath.Join(a.opts.Dir, fetchingDir)); len(left) > 0 {
		t.Errorf("Fetch left %d temporary files", len(left))
	}
	if again, err := a.Fetch(gid, author, shared.ID); err != nil || again != fetched {
		t.Errorf("a second Fetch = %s, %v; want %s at once", again, err, fetched)
	}
	_, err = a.Fetch(gid, groups[0].Me, shared.ID) // fetched, but not a's to have shared
	if ErrCode(fmt.Sprint(err)) != CodeNotFound {
		t.Errorf("Fetch of a fetched file under the wrong author: %v, want not_found", err)
	}
	if _, err := os.Stat(fetched); err != nil {
		t.Errorf("a not_found under the wrong author removed the right author's copy: %v", err)
	}
	if upper, err := a.Fetch(gid, strings.ToUpper(author), strings.ToUpper(shared.ID)); err != nil || upper != fetched {
		t.Errorf("Fetch spelled in capitals = %s, %v; want the same file %s", upper, err, fetched)
	}
	if err := os.WriteFile(fetched, []byte("cropped"), 0o600); err != nil { // edited in place
		t.Fatal(err)
	}
	if again, err := a.Fetch(gid, author, shared.ID); err != nil {
		t.Fatal(err)
	} else if got, _ := os.ReadFile(again); !bytes.Equal(got, data) {
		t.Errorf("a copy edited in place came back as the file (%d bytes)", len(got))
	}
	if err := a.Forget(gid, author, shared.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fetched); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Forget left the file: %v", err)
	}
	if err := a.Forget(gid, author, shared.ID); err != nil {
		t.Errorf("Forget of a file not fetched: %v", err)
	}

	var members []member
	eventually(t, "a lists Bob", func() bool {
		js, err := a.Members(gid)
		if err != nil || json.Unmarshal([]byte(js), &members) != nil {
			return false
		}
		for _, m := range members {
			if m.Name == "Bob" && m.Role == "member" && !m.Me {
				return true
			}
		}
		return false
	})
}

// TestErrorCodes: errors cross the bridge as messages starting with their
// code.
func TestErrorCodes(t *testing.T) {
	loopback(t)
	seed := network(t, 3)
	dir := t.TempDir()
	c, _ := open(t, dir, seed)
	check := func(what string, err error, code string) {
		t.Helper()
		if err == nil || ErrCode(err.Error()) != code || !strings.HasPrefix(err.Error(), code+": ") {
			t.Errorf("%s: %v, want code %s", what, err, code)
		}
	}
	_, err := Open(&Options{Dir: dir, Seeds: seed}, nil)
	check("second Open on the directory", err, CodeDirInUse)
	_, err = c.Post("nope", "hi")
	check("Post to no group", err, CodeNotFound)
	_, err = Open(&Options{Dir: t.TempDir()}, nil)
	check("Open with no seeds", err, CodeInvalid)
	_, err = Open(&Options{Dir: t.TempDir(), Seeds: "127.0.0.1:0"}, nil)
	check("Open with a port-0 seed", err, CodeInvalid)
	gid, err := c.Create("g")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Share(gid, t.TempDir(), "")
	check("Share of a directory", err, CodeInvalid)
	_, err = c.Join("not a link", "Bob")
	check("Join with a bad link", err, CodeInvalid)
	_, err = Open(&Options{Dir: t.TempDir(), Seeds: "no-such-host.invalid:6881"}, nil)
	check("Open with a seed that doesn't resolve", err, CodeInvalid)
	_, err = c.Invite(gid, 1<<32, 60)
	check("Invite of 2^32 uses", err, CodeInvalid)
	_, err = c.Invite(gid, 1, 1<<62)
	check("Invite with a ttl past a Duration", err, CodeInvalid)
	_, err = c.Fetch(gid, "zz", strings.Repeat("ab", 32))
	check("Fetch with a bad author", err, CodeInvalid)
	_, err = c.Fetch(gid, strings.Repeat("ab", 40), strings.Repeat("ab", 32))
	check("Fetch with a too-long author", err, CodeInvalid)
	me := ""
	var gs []groupInfo
	if json.Unmarshal([]byte(c.Groups()), &gs) == nil && len(gs) == 1 {
		me = gs[0].Me
	}
	_, err = c.Fetch(gid, me, strings.Repeat("ab", 32))
	check("Fetch of a file nobody shared", err, CodeNotFound)
	if _, err := c.Create("a group"); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(c.Groups()), &gs); err != nil || len(gs) != 2 || gs[0].Name != "a group" || gs[1].Name != "g" {
		t.Errorf("Groups not by name: %s", c.Groups())
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = c.Create("after")
	check("Create after Close", err, CodeClosed)
	check("Sync of a lone member after Close", c.Sync(gid), CodeClosed)

	// A context the node cancels itself isn't the Client closing.
	if got := ErrCode(wrap(fmt.Errorf("member x: %w", context.Canceled)).Error()); got == CodeClosed {
		t.Errorf("a cancelled call reads closed while the Client is open")
	}
	if got := ErrCode(c.wrap(fmt.Errorf("member x: %w", context.Canceled)).Error()); got != CodeClosed {
		t.Errorf("after Close, a cancelled call reads %s, want closed", got)
	}
	if got := ErrCode("no code here"); got != CodeOther {
		t.Errorf("ErrCode of an uncoded message = %s", got)
	}
	if !errors.Is(wrap(app.ErrUnsaved), app.ErrUnsaved) || ErrCode(wrap(app.ErrUnsaved).Error()) != CodeUnsaved {
		t.Error("wrap(ErrUnsaved) lost its cause or its code")
	}
}

// TestCloseFromListener: a Listener may call Close (on a failed save,
// say) without waiting on itself.
func TestCloseFromListener(t *testing.T) {
	loopback(t)
	seed := network(t, 3)
	closed := make(chan error, 1)
	var c *Client
	var once sync.Once
	ready := make(chan struct{})
	l := listenerFunc(func(kind, group, author string, seq int64) {
		<-ready
		once.Do(func() { closed <- c.Close() })
	})
	c, err := Open(&Options{Dir: t.TempDir(), Seeds: seed}, l)
	if err != nil {
		t.Fatal(err)
	}
	close(ready)
	gid, err := c.Create("g")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Post(gid, "hi"); err != nil && ErrCode(err.Error()) != CodeClosed {
		t.Fatal(err)
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close from the listener: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Close from the listener never returned")
	}
}

type listenerFunc func(kind, group, author string, seq int64)

func (f listenerFunc) OnEvent(kind, group, author string, seq int64) { f(kind, group, author, seq) }

// TestCloseDropsQueued: Close doesn't wait on a Listener that's busy
// (handing an event to a UI thread, say), and once it returns no OnEvent
// starts.
func TestCloseDropsQueued(t *testing.T) {
	loopback(t)
	seed := network(t, 3)
	var mu sync.Mutex
	n := 0
	busy, release := make(chan struct{}, 1), make(chan struct{})
	l := listenerFunc(func(kind, group, author string, seq int64) {
		mu.Lock()
		n++
		mu.Unlock()
		select {
		case busy <- struct{}{}:
		default:
		}
		<-release // held, as by a UI thread busy closing
	})
	c, err := Open(&Options{Dir: t.TempDir(), Seeds: seed}, l)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := c.Create("g")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if _, err := c.Post(gid, fmt.Sprint("post ", i)); err != nil {
			t.Fatal(err)
		}
	}
	<-busy                             // the listener holds one event
	time.Sleep(500 * time.Millisecond) // and more queue behind it
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Close waited on a busy listener")
	}
	close(release)
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if n != 1 {
		t.Fatalf("the listener was told %d events; want just the one under way at Close", n)
	}
}

// TestEmptyPost: an empty post still says it's a post, with its (empty)
// text, so an app can tell it from a file.
func TestEmptyPost(t *testing.T) {
	loopback(t)
	seed := network(t, 3)
	c, _ := open(t, t.TempDir(), seed)
	gid, err := c.Create("g")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Post(gid, ""); err != nil {
		t.Fatal(err)
	}
	js, err := c.Messages(gid)
	if err != nil {
		t.Fatal(err)
	}
	var raw []map[string]any
	if err := json.Unmarshal([]byte(js), &raw); err != nil || len(raw) != 1 {
		t.Fatalf("Messages = %s (%v)", js, err)
	}
	if raw[0]["kind"] != "post" || raw[0]["text"] != "" {
		t.Fatalf("an empty post reads %s, want kind post with text \"\"", js)
	}
}

// TestOpenClearsFetching: what a killed fetch left in the Client's own
// directory is gone at the next Open.
func TestOpenClearsFetching(t *testing.T) {
	loopback(t)
	seed := network(t, 3)
	dir := t.TempDir()
	left := filepath.Join(dir, fetchingDir, "123")
	if err := os.MkdirAll(filepath.Dir(left), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(left, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	open(t, dir, seed)
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a killed fetch's file is still there: %v", err)
	}
}

// TestKeyed: a second lock of a key waits for the first, stops waiting
// at its context's end, and the entry goes once unused.
func TestKeyed(t *testing.T) {
	var k keyed
	ctx := context.Background()
	if err := k.lock(ctx, "f"); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := k.lock(short, "f"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a second lock while held: %v, want its deadline", err)
	}
	if err := k.lock(ctx, "g"); err != nil { // another key: free
		t.Fatal(err)
	}
	k.unlock("g")
	k.unlock("f")
	if err := k.lock(ctx, "f"); err != nil {
		t.Fatal(err)
	}
	k.unlock("f")
	if len(k.m) != 0 {
		t.Fatalf("%d entries left once unused", len(k.m))
	}
}

// Options.Promote reaches the endpoint: a device whose address a quorum of
// routers agree on tries routing, and Role says so.
func TestPromoteRole(t *testing.T) {
	loopback(t)
	hook := testHook
	testHook = func(c *app.Config) {
		hook(c)
		c.Endpoint.PromoteAfter, c.Endpoint.PromoteTrial, c.Endpoint.PromoteCheck = time.Millisecond, time.Minute, 50*time.Millisecond
	}
	seed := network(t, 8)
	c, err := Open(&Options{Dir: t.TempDir(), Seeds: seed, Promote: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	eventually(t, "the device tries routing", func() bool { return c.Role() == "trying" || c.Role() == "router" })

	plain, _ := open(t, t.TempDir(), seed)
	if got := plain.Role(); got != "read-only" {
		t.Fatalf("a device without Promote is %q", got)
	}
}
