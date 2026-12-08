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
	"github.com/getlantern/warren/internal/flock"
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
	out := filepath.Join(t.TempDir(), "got.jpg")
	// A killed fetch's temporary file, and another name's.
	stale := filepath.Join(filepath.Dir(out), ".got.jpg.123"+fetchSuffix)
	other := filepath.Join(filepath.Dir(out), ".got.jpg.x7"+fetchSuffix)
	old := time.Now().Add(-2 * freshFor)
	for _, p := range []string{stale, other} {
		if err := os.WriteFile(p, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Fetch(gid, author, shared.ID, out); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("fetched %d bytes (%v), want %d", len(got), err, len(data))
	}
	if fi, err := os.Stat(out); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no such modes
		t.Fatalf("fetched file mode %v, want 0600", fi.Mode().Perm())
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a killed fetch's temporary file is still there: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("%s, not a killed fetch's, was removed: %v", filepath.Base(other), err)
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
	err = c.Fetch(gid, "zz", strings.Repeat("ab", 32), filepath.Join(t.TempDir(), "x"))
	check("Fetch with a bad author", err, CodeInvalid)
	me := ""
	var gs []groupInfo
	if json.Unmarshal([]byte(c.Groups()), &gs) == nil && len(gs) == 1 {
		me = gs[0].Me
	}
	err = c.Fetch(gid, me, strings.Repeat("ab", 32), filepath.Join(t.TempDir(), "x"))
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

// TestClearStaleKeepsLive: a fetch under way keeps its temporary file,
// however long it has gone unwritten, whether it's this Client's (by name)
// or another process's (by its lock); a killed one's goes.
func TestClearStaleKeepsLive(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, ".f.1"+fetchSuffix)
	locked := filepath.Join(dir, ".f.3"+fetchSuffix)
	dead := filepath.Join(dir, ".f.2"+fetchSuffix)
	fresh := filepath.Join(dir, ".f.4"+fetchSuffix) // made, not yet locked
	old := time.Now().Add(-2 * freshFor)
	for _, p := range []string{live, dead, locked, fresh} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if p != fresh {
			if err := os.Chtimes(p, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Another process's fetch, standing in: locks are per open file.
	f, err := os.OpenFile(locked, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if ok, err := flock.TryLock(f); !ok || err != nil {
		t.Fatalf("locking: %v, %v", ok, err)
	}
	clearStale(dir, ".f.", map[string]bool{live: true})
	if _, err := os.Stat(live); err != nil {
		t.Errorf("this Client's live fetch's file was removed: %v", err)
	}
	if _, err := os.Stat(locked); err != nil {
		t.Errorf("another process's live fetch's file was removed: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("a file just made (not yet locked) was removed: %v", err)
	}
	if _, err := os.Stat(dead); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a killed fetch's file is still there: %v", err)
	}
}

// TestFetchDir: every spelling of out's directory (bare name, absolute,
// through a symlink) is one, and CreateTemp's name in it is the one
// clearStale joins, so a live fetch's file is kept from another's cleanup.
func TestFetchDir(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	t.Chdir(dir)
	want := fetchDir(filepath.Join(dir, "f"))
	for _, out := range []string{"f", "./f", filepath.Join(link, "f")} {
		if got := fetchDir(out); got != want {
			t.Errorf("fetchDir(%q) = %s, want %s", out, got, want)
		}
	}
	tmp, err := os.CreateTemp(fetchDir("f"), ".f.*"+fetchSuffix)
	if err != nil {
		t.Fatal(err)
	}
	_ = tmp.Close()
	old := time.Now().Add(-2 * freshFor) // past the grace, so only the live set keeps it
	if err := os.Chtimes(tmp.Name(), old, old); err != nil {
		t.Fatal(err)
	}
	clearStale(fetchDir("./f"), ".f.", map[string]bool{tmp.Name(): true})
	if _, err := os.Stat(tmp.Name()); err != nil {
		t.Fatalf("a live fetch's file was removed through another spelling of its directory: %v", err)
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

// TestFetchDest: out with a symlink and .. lands where it reads
// lexically, beside its temporary file, not in the link target's parent.
func TestFetchDest(t *testing.T) {
	base, other := t.TempDir(), t.TempDir()
	child := filepath.Join(other, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(child, filepath.Join(base, "link")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	out := filepath.Join(base, "link") + string(filepath.Separator) + ".." + string(filepath.Separator) + "x"
	dir := fetchDir(out)
	if want := fetchDir(filepath.Join(base, "x")); dir != want {
		t.Fatalf("fetchDir(%s) = %s, want %s (lexical)", out, dir, want)
	}
}

// TestCreateLocked: a temporary file comes back locked (a second open
// can't take it) and named by its path.
func TestCreateLocked(t *testing.T) {
	dir := t.TempDir()
	f, err := createLocked(dir, ".f.*"+fetchSuffix)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	held, _ := f.Stat()
	named, err := os.Stat(f.Name())
	if err != nil || !os.SameFile(held, named) {
		t.Fatalf("its name doesn't name it: %v", err)
	}
	other, err := os.OpenFile(f.Name(), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if ok, err := flock.TryLockStrict(other); ok || err != nil {
		t.Fatalf("a second open took its lock: %v, %v (TMPDIR on NFS, whose locks are per process?)", ok, err)
	}
}
