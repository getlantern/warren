package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/driver"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/app"
	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/overlay"
)

var community = overlay.NewKey("groupdemo-test")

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

// buffer is an output the command loop and the event goroutine share.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// device is one groupdemo on loopback: its session and what it printed.
type device struct {
	s   *session
	out *buffer
}

func start(t *testing.T, seed netip.AddrPort) *device {
	t.Helper()
	out := &buffer{}
	s := newSession(newPrinter(out))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a, err := app.Open(ctx, app.Config{
		Dir:      t.TempDir(),
		Endpoint: endpoint.Config{DHT: dhtConfig(true), DHTAddr: "127.0.0.1:0", DataIP: net.IPv4(127, 0, 0, 1)},
		Seeds:    []netip.AddrPort{seed},
		OnEvent:  s.event,
		// Sync at most twice a minute, as group/app's tests do: an endpoint
		// takes three connections a minute from one caller and from one
		// address, every host here is on 127.0.0.1, and faster syncs lock
		// out the fetch.
		Tick: 200 * time.Millisecond, Sync: 30 * time.Second, Directory: time.Hour,
		CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	s.attach(a)
	return &device{s: s, out: out}
}

// run runs a command line, failing the test if it reports an error.
func (d *device) run(t *testing.T, line string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := d.s.do(ctx, line); err != nil {
		t.Fatalf("%s: %v", line, err)
	}
}

// waitFor waits until d printed a line containing want.
func (d *device) waitFor(t *testing.T, want string) {
	t.Helper()
	for deadline := time.Now().Add(40 * time.Second); !strings.Contains(d.out.String(), want); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never printed %q; printed:\n%s", want, d.out.String())
		}
	}
}

// TestTwoDevices: one device creates a group and invites the other, which
// joins; a post and a shared file reach the other side, printed as they
// arrive, and the file fetches whole.
func TestTwoDevices(t *testing.T) {
	seed := network(t, 10)
	a, b := start(t, seed), start(t, seed)
	a.run(t, "create family")
	a.run(t, "invite")
	var link string
	for l := range strings.SplitSeq(a.out.String(), "\n") {
		if strings.HasPrefix(l, "warren-invite:") {
			link = l
		}
	}
	if link == "" {
		t.Fatalf("no invite link printed:\n%s", a.out.String())
	}
	b.run(t, "join "+link+" Bob")
	b.waitFor(t, `joined`)

	a.run(t, "post hello from a")
	b.waitFor(t, "hello from a")

	data := bytes.Repeat([]byte("groupdemo "), 30000) // 300 KB, several pieces
	path := filepath.Join(t.TempDir(), "photo.jpg")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	b.run(t, "share "+path)
	a.run(t, "sync") // rather than wait out Sync
	a.waitFor(t, `file "photo.jpg"`)
	var author, file string
	for l := range strings.SplitSeq(a.out.String(), "\n") {
		if strings.Contains(l, `file "photo.jpg"`) {
			f := strings.Fields(l)
			author, file = f[1], f[len(f)-1] // "[group] AUTHOR #N file "photo.jpg" N bytes, id FILE"
		}
	}
	got := filepath.Join(t.TempDir(), "got.jpg")
	a.run(t, "fetch "+author+" "+file+" "+got)
	b2, err := os.ReadFile(got)
	if err != nil || !bytes.Equal(b2, data) {
		t.Fatalf("fetched %d bytes (%v), want %d", len(b2), err, len(data))
	}
	for deadline := time.Now().Add(40 * time.Second); !strings.Contains(a.out.String(), `"Bob" member`); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("Bob never listed as a member; printed:\n%s", a.out.String())
		}
		a.run(t, "members") // a snapshot: again until it lists Bob
	}
}

func TestLineHelpers(t *testing.T) {
	for _, c := range []struct {
		line string
		n    int
		want string
	}{
		{"share  My Photos/beach.jpg ", 1, "My Photos/beach.jpg"},
		{"fetch ab cd out dir/x y.jpg", 3, "out dir/x y.jpg"},
		{"fetch ab cd", 3, ""},
	} {
		if got := rest(c.line, c.n); got != c.want {
			t.Errorf("rest(%q, %d) = %q, want %q", c.line, c.n, got, c.want)
		}
	}
	if got, want := printable("hi\n[x] \u202eevil\x1b[2J ok"), `hi\n[x] \u202eevil\x1b[2J ok`; got != want {
		t.Errorf("printable = %q, want %q", got, want)
	}
}

// TestLockDir: a second owner of a directory is refused until the first
// lets go.
func TestLockDir(t *testing.T) {
	dir := t.TempDir()
	first, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockDir(dir); err == nil {
		_ = second.Close()
		t.Fatal("a second lockDir on a held directory succeeded")
	}
	_ = first.Close()
	again, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lockDir after the first closed: %v", err)
	}
	_ = again.Close()
}
