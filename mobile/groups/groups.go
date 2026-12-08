// Package groups is the mobile binding for private groups (group/app),
// shaped for gomobile: plain types (string, []byte, int64, bool, error),
// lists as JSON strings, events through a Listener, and files by path,
// so a photo or video never crosses the bridge as bytes.
//
//	gomobile bind -target=android -androidapi 24 -o groups.aar ./mobile/groups
//	gomobile bind -target=ios,iossimulator -o Groups.xcframework ./mobile/groups
//
// A Client runs every group kept in Options.Dir. A device is read-only, as
// phones behind carrier NAT are, and reaches others through a community
// overlay's routers (Options.Seeds), as cmd/groupdemo does: public
// Mainline's nodes don't relay signaling.
//
// Calls block, each bounded by a timeout, so call them off the UI thread;
// Close cancels whatever is under way. Errors start with a stable code
// (ErrCode) a caller can branch on.
package groups

import (
	"cmp"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/app"
	"github.com/getlantern/warren/internal/flock"
	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/overlay"
)

// Options sets up a Client. Zero durations take group/app's defaults.
type Options struct {
	// Dir is the app's private storage directory for groups.
	Dir string
	// Seeds is the overlay's routers, comma-separated host:port.
	Seeds string
	// Community is the overlay's label (overlay.NewKey); "groupdemo" if
	// empty, to meet cmd/groupdemo's routers.
	Community string
	// TickMillis, SyncMillis: how often groups tick and sync (group/app's
	// Tick and Sync).
	TickMillis, SyncMillis int64
	// CallSeconds bounds each call but Open, Share and Fetch (2 minutes if
	// zero); TransferSeconds bounds Share and Fetch, which take as long as
	// a file does (10 minutes if zero).
	CallSeconds, TransferSeconds int64
}

// NewOptions returns Options with Dir set, the rest zero.
func NewOptions(dir string) *Options { return &Options{Dir: dir} }

// Listener is told what changes, one event at a time and in order, from
// a goroutine of the Client's own: hand it to the UI thread. It may call
// the Client, Close included. One event already taken may still reach it
// after Close returns (Close), so it should check its owner is alive. kind is one
// of "message", "members", "withdrawn", "save-failed" (group/app's Event
// kinds); author and seq are set for "message" and "withdrawn" (seq,
// unsigned in the group, held at 2^63-1 should a log ever pass it).
type Listener interface {
	OnEvent(kind, group, author string, seq int64)
}

// Client runs the groups kept in its directory.
type Client struct {
	a      *app.App
	opts   Options
	ctx    context.Context // ended by Close, cancelling every call under way
	cancel context.CancelFunc
	events *queue
	once   sync.Once
	err    error // Close's

	fmu      sync.Mutex
	fetching map[string]bool // Fetch's temporary files under way, kept from clearStale
}

// queue hands events to the Listener from a goroutine of its own, so the
// App's dispatcher never waits on it: app.Close waits for that dispatcher,
// and a Listener calling Close would otherwise wait on itself. It holds
// what the Listener hasn't taken yet without bound, so OnEvent should
// return quickly.
type queue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	q      []app.Event
	closed bool
}

func newQueue(l Listener) *queue {
	q := &queue{}
	q.cond = sync.NewCond(&q.mu)
	go func() {
		for {
			q.mu.Lock()
			for len(q.q) == 0 && !q.closed {
				q.cond.Wait()
			}
			if q.closed {
				q.mu.Unlock()
				return
			}
			e := q.q[0]
			q.q = q.q[1:]
			q.mu.Unlock()
			l.OnEvent(e.Kind, e.Group, e.Author, int64(min(e.Seq, math.MaxInt64))) // gomobile has no uint64
		}
	}()
	return q
}

func (q *queue) add(e app.Event) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.q = append(q.q, e)
		q.cond.Signal()
	}
}

// close drops what the Listener hasn't taken: past the one the worker may
// have taken already, nothing more is delivered. It never waits on the
// Listener: one may be calling Close, or waiting on a thread that is.
func (q *queue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.q = nil
	q.cond.Signal()
}

// testHook adjusts the app.Config, for tests on loopback.
var testHook func(*app.Config)

// Open starts a Client: it brings up the network, bootstraps from
// Options.Seeds (bounded by a minute) and starts every group in Dir.
// Another Client already on Dir fails it with code dir_in_use.
func Open(o *Options, l Listener) (*Client, error) {
	if o == nil || o.Dir == "" {
		return nil, coded(CodeInvalid, errors.New("Options.Dir is required"))
	}
	// One minute for it all, the seeds' DNS lookups too.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	seeds, err := resolve(ctx, o.Seeds)
	if err != nil {
		if ctx.Err() != nil {
			return nil, wrap(err)
		}
		return nil, coded(CodeInvalid, err)
	}
	label := o.Community
	if label == "" {
		label = "groupdemo"
	}
	k := overlay.NewKey(label)
	var id krpc.NodeID
	_, _ = crand.Read(id[:])
	cfg := app.Config{
		Dir: o.Dir,
		// Read-only: the ID isn't checked against an address, so any one
		// tagged for the community works.
		Endpoint: endpoint.Config{DHT: dht.Config{ID: k.Tag(id), Community: &k, ReadOnly: true}},
		Seeds:    seeds,
		Tick:     time.Duration(o.TickMillis) * time.Millisecond,
		Sync:     time.Duration(o.SyncMillis) * time.Millisecond,
	}
	var events *queue
	if l != nil {
		events = newQueue(l)
		cfg.OnEvent = events.add
	}
	if testHook != nil {
		testHook(&cfg)
	}
	a, err := app.Open(ctx, cfg)
	if err != nil {
		if events != nil {
			events.close()
		}
		return nil, wrap(err)
	}
	c := &Client{a: a, opts: *o, events: events}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c, nil
}

// Close stops every group, saving its state, and the network. Calls under
// way end with code closed. Events the Listener hasn't taken are dropped;
// at most one, already taken, may still be delivered (or be under way)
// after Close returns, so a Listener should check its owner is alive.
// Close never waits on the Listener, which may call it. A second Close
// returns the first's result. An
// error here is a failure to shut down cleanly (a group not saved, say),
// never code closed.
func (c *Client) Close() error {
	c.once.Do(func() {
		c.cancel()
		if c.events != nil {
			c.events.close() // first: the groups are going, and calls from OnEvent would say closed
		}
		if err := c.a.Close(); err != nil {
			c.err = coded(CodeOther, err)
		}
	})
	return c.err
}

// wrap codes err as the package's wrap does, but closed only if this
// Client has closed (or the App says so): a context the node cancels for
// its own reasons (an admission timeout, say) isn't the Client closing,
// and an app told closed would throw away a healthy Client.
func (c *Client) wrap(err error) error {
	if err != nil && c.ctx.Err() != nil {
		var ce *codedError
		if errors.As(err, &ce) && ce.code == CodeClosed {
			return err
		}
		return coded(CodeClosed, err)
	}
	return wrap(err)
}

func (c *Client) call() (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.ctx, seconds(c.opts.CallSeconds, 2*time.Minute))
}

func (c *Client) transfer() (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.ctx, seconds(c.opts.TransferSeconds, 10*time.Minute))
}

func (c *Client) group(id string) (*app.Group, error) {
	g := c.a.Group(id)
	if g == nil {
		return nil, coded(CodeNotFound, fmt.Errorf("no group %s", id))
	}
	return g, nil
}

// GroupInfo is one group, as Groups lists it.
type groupInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Me        string `json:"me"`
	Restoring bool   `json:"restoring"`
}

// Groups lists the groups, as a JSON array of {id, name, me, restoring},
// by name.
func (c *Client) Groups() string {
	var out []groupInfo
	for _, g := range c.a.Groups() {
		out = append(out, groupInfo{ID: g.ID(), Name: g.Name(), Me: g.Me(), Restoring: g.Restoring()})
	}
	slices.SortFunc(out, func(x, y groupInfo) int { // a stable order for a list on screen
		return cmp.Or(strings.Compare(x.Name, y.Name), strings.Compare(x.ID, y.ID))
	})
	return marshal(out)
}

// LoadErrors lists, as a JSON array of strings, the groups Open couldn't
// start and why; their state is kept for a later Open.
func (c *Client) LoadErrors() string {
	out := []string{}
	for _, err := range c.a.LoadErrors() {
		out = append(out, wrap(err).Error())
	}
	return marshal(out)
}

// Create founds a group named name, this device its owner, and returns
// its ID.
func (c *Client) Create(name string) (string, error) {
	ctx, cancel := c.call()
	defer cancel()
	g, err := c.a.Create(ctx, name)
	if err != nil {
		return "", c.wrap(err)
	}
	return g.ID(), nil
}

// Join joins the group an invite link is for, as a member named name, and
// returns its ID. A join that fails may have gone through: calling it
// again with the same link joins as the same member.
func (c *Client) Join(link, name string) (string, error) {
	ctx, cancel := c.call()
	defer cancel()
	g, err := c.a.Join(ctx, link, name)
	if err != nil {
		return "", c.wrap(err)
	}
	return g.ID(), nil
}

// Invite returns a link admitting up to uses joiners for ttlSeconds, to
// hand out of band (a message, a QR code). Only an owner or admin can.
func (c *Client) Invite(group string, uses int64, ttlSeconds int64) (string, error) {
	g, err := c.group(group)
	if err != nil {
		return "", err
	}
	// Checked as int64: int is 32 bits on armv7, and the duration overflows.
	if uses < 1 || uses > min(math.MaxUint32, math.MaxInt) {
		return "", coded(CodeInvalid, fmt.Errorf("uses %d out of range", uses))
	}
	if ttlSeconds < 1 || ttlSeconds > math.MaxInt64/int64(time.Second) {
		return "", coded(CodeInvalid, fmt.Errorf("ttlSeconds %d out of range", ttlSeconds))
	}
	ctx, cancel := c.call()
	defer cancel()
	link, err := g.Invite(ctx, int(uses), time.Duration(ttlSeconds)*time.Second)
	return link, c.wrap(err)
}

// Post posts text, reporting whether it's held (publishing paused while
// keys are corrected) rather than sent yet.
func (c *Client) Post(group, text string) (queued bool, err error) {
	g, err := c.group(group)
	if err != nil {
		return false, err
	}
	ctx, cancel := c.call()
	defer cancel()
	queued, err = g.Post(ctx, []byte(text))
	return queued, c.wrap(err)
}

// Shared is what Share returns: the file's ID, and whether its
// announcement is held rather than sent yet.
type Shared struct {
	ID     string
	Queued bool
}

// Share shares the file at path with the group, with meta (a name and a
// type, say: members see it), bounded by TransferSeconds: sealing a large
// video takes a while. Only a regular file.
func (c *Client) Share(group, path, meta string) (*Shared, error) {
	g, err := c.group(group)
	if err != nil {
		return nil, err
	}
	f, err := openRegular(path)
	if err != nil {
		return nil, coded(CodeInvalid, err)
	}
	defer f.Close()
	ctx, cancel := c.transfer()
	defer cancel()
	id, queued, err := g.Share(ctx, f, []byte(meta))
	if err != nil {
		return nil, c.wrap(err)
	}
	return &Shared{ID: id, Queued: queued}, nil
}

type member struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	Me       bool   `json:"me"`
	LastSeen int64  `json:"lastSeen"` // unix milliseconds; 0 for never
}

// Members lists the group's members, as a JSON array of {key, name, role,
// me, lastSeen} (lastSeen in unix milliseconds, 0 for never), by role
// (owner, admin, member, mirror), then name.
func (c *Client) Members(group string) (string, error) {
	g, err := c.group(group)
	if err != nil {
		return "", err
	}
	ctx, cancel := c.call()
	defer cancel()
	ms, err := g.Members(ctx)
	if err != nil {
		return "", c.wrap(err)
	}
	out := make([]member, 0, len(ms))
	for _, m := range ms {
		var seen int64
		if !m.LastSeen.IsZero() {
			seen = m.LastSeen.UnixMilli()
		}
		out = append(out, member{Key: m.Key, Name: m.Name, Role: m.Role, Me: m.Me, LastSeen: seen})
	}
	rank := map[string]int{"owner": 0, "admin": 1, "member": 2, "mirror": 3}
	slices.SortFunc(out, func(x, y member) int {
		return cmp.Or(cmp.Compare(rank[x.Role], rank[y.Role]), strings.Compare(x.Name, y.Name), strings.Compare(x.Key, y.Key))
	})
	return marshal(out), nil
}

type file struct {
	ID   string `json:"id"`
	Size uint64 `json:"size"`
	Meta string `json:"meta"`
}

type message struct {
	Kind   string  `json:"kind"` // "post" or "file"
	Author string  `json:"author"`
	Seq    int64   `json:"seq"`
	Text   *string `json:"text,omitempty"` // a post's, present even when empty
	File   *file   `json:"file,omitempty"`
}

// Messages lists the posts and shared files this device can show, as a
// JSON array of {kind: "post", author, seq, text} or {kind: "file",
// author, seq, file: {id, size, meta}}, author by author in sequence
// order; withheld entries (their epoch stopped counting) are left out.
// Either kind is announced by the Listener's "message" event, its author
// and seq naming the entry here (seq held at 2^63-1, as there).
func (c *Client) Messages(group string) (string, error) {
	g, err := c.group(group)
	if err != nil {
		return "", err
	}
	ctx, cancel := c.call()
	defer cancel()
	ms, err := g.Messages(ctx)
	if err != nil {
		return "", c.wrap(err)
	}
	out := make([]message, 0, len(ms))
	for _, m := range ms {
		if m.Withheld {
			continue
		}
		e := message{Kind: "post", Author: m.Author, Seq: int64(min(m.Seq, math.MaxInt64))} // as OnEvent's
		if m.File != nil {
			e.Kind, e.File = "file", &file{ID: m.File.ID, Size: m.File.Size, Meta: string(m.File.Meta)}
		} else {
			text := string(m.Text)
			e.Text = &text
		}
		out = append(out, e)
	}
	return marshal(out), nil
}

// Fetch fetches a shared file whole into out, bounded by TransferSeconds.
// It writes a temporary file beside out, synced, and renames it into
// place, so a fetch cut short leaves neither a partial file nor a
// clobbered one; a new file is private to the app (0600), a replaced one
// keeps its mode. out is read lexically (link/../x is ./x). A temporary
// file a killed fetch left (the app killed mid-fetch, say) is removed by a
// later fetch into out, once it's past freshFor, on a filesystem that
// takes locks: without them a file can't be told from another process's
// fetch under way, so it's left. An author or file ID that isn't one is code
// invalid; a file no member announced, code not_found.
func (c *Client) Fetch(group, author, fileID, out string) error {
	g, err := c.group(group)
	if err != nil {
		return err
	}
	if !isID(author) || !isID(fileID) {
		return coded(CodeInvalid, errors.New("author and file are 64 hex digits"))
	}
	ctx, cancel := c.transfer()
	defer cancel()
	r, err := g.Open(ctx, author, fileID)
	if err != nil {
		return c.wrap(err)
	}
	defer func() { _ = r.Close() }()
	dir := fetchDir(out)
	// The destination beside the temporary file, so the rename stays in one
	// directory and the sync after it covers it: out read lexically, as the
	// App reads its paths (link/../x is ./x, not the link target's parent's x).
	dest := filepath.Join(dir, filepath.Base(out))
	prefix := "." + shorten(filepath.Base(out), 100) + "." // room for the rest under NAME_MAX
	c.fmu.Lock()
	clearStale(dir, prefix, c.fetching)
	tmp, err := createLocked(dir, prefix+"*"+fetchSuffix)
	if err == nil {
		if c.fetching == nil {
			c.fetching = map[string]bool{}
		}
		c.fetching[tmp.Name()] = true // dir is clean, so as clearStale joins it
	}
	c.fmu.Unlock()
	if errors.Is(err, errLock) {
		return c.wrap(err) // the filesystem's trouble, not the path's
	} else if err != nil {
		return coded(CodeInvalid, err)
	}
	var once sync.Once
	closeTmp := func() error {
		var err error
		once.Do(func() {
			flock.Unlock(tmp)
			err = tmp.Close()
		})
		return err
	}
	defer func() {
		_ = closeTmp()
		c.fmu.Lock()
		delete(c.fetching, tmp.Name())
		c.fmu.Unlock()
	}()
	_, err = io.Copy(tmp, r)
	if err == nil {
		err = tmp.Sync() // on disk before the rename can replace a good file
	}
	if fi, serr := os.Stat(dest); err == nil && serr == nil {
		err = os.Chmod(tmp.Name(), fi.Mode().Perm())
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dest) // still open and locked, until it has its name (createTemp shares deletion)
	}
	if cerr := closeTmp(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return c.wrap(err)
	}
	syncDir(dir) // the rename durable
	return nil
}

// fetchDir is out's directory in one spelling, for the temporary file and
// the cleanup alike (CreateTemp doesn't clean "./", and a relative path or
// a symlink is another), so a fetch's live file is known under any name
// for out.
func fetchDir(out string) string {
	dir := filepath.Dir(out)
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			dir = real
		}
	}
	return dir
}

// createLocked makes a temporary file and locks it while it's written, so
// another process's cleanup (a second Client fetching into the same name)
// leaves it be; this Client's fetches are known by name too, for where
// locks are per process. A cleanup can take the file in the moment between
// its making and its lock (the app suspended there past freshFor), so once
// locked it checks its name still names it, and makes another if not. A
// lock that can't be taken now (ENOLCK) fails it, rather than fetch
// unguarded.
func createLocked(dir, pattern string) (*os.File, error) {
	for range 3 {
		f, err := createTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		ok, err := flock.TryLock(f)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return nil, fmt.Errorf("%w: %w", errLock, err)
		}
		if !ok {
			_ = f.Close() // a cleanup holds it, to remove it: another
			continue
		}
		held, herr := f.Stat()
		named, nerr := os.Stat(f.Name())
		if herr == nil && nerr == nil && os.SameFile(held, named) {
			return f, nil
		}
		flock.Unlock(f)
		_ = f.Close()
		if herr != nil || (nerr != nil && !errors.Is(nerr, os.ErrNotExist)) {
			_ = os.Remove(f.Name()) // couldn't tell, so not left behind
		} // else removed under it, or its name now another's: left be
	}
	return nil, fmt.Errorf("%w: temporary files keep being taken", errLock)
}

// errLock marks createLocked's failures that aren't the path's: the lock,
// or a cleanup winning every try.
var errLock = errors.New("locking a temporary file")

// fetchSuffix marks Fetch's temporary files, for the next to clear.
const fetchSuffix = ".fetching"

// freshFor is how long clearStale leaves a temporary file just written,
// whatever its lock: another process's fetch makes its file a moment
// before it locks it.
const freshFor = 30 * time.Second

// clearStale removes the temporary files killed fetches into the same
// name left in dir: exactly prefix, CreateTemp's digits and fetchSuffix,
// not one of this Client's fetches under way (live), not locked by a
// fetch under way in another process, and not written in the last
// freshFor (another process's, made but not yet locked).
func clearStale(dir, prefix string, live map[string]bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		mid, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		if mid, ok = strings.CutSuffix(mid, fetchSuffix); !ok || mid == "" || strings.Trim(mid, "0123456789") != "" {
			continue
		}
		p := filepath.Join(dir, name)
		if live[p] || !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err != nil || time.Since(fi.ModTime()) < freshFor {
			continue
		}
		f, err := openShared(p) // removable while held, on Windows too
		if err != nil {
			continue
		}
		if ok, err := flock.TryLockStrict(f); ok && err == nil { // a real lock: none taken (no locks here) leaves it
			_ = os.Remove(p) // held while removed, so no fetch takes it between
			flock.Unlock(f)
		}
		_ = f.Close()
	}
}

// shorten cuts s to at most n bytes, on a rune boundary.
func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func isID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

// syncDir makes a rename in dir durable, where the OS can (not Windows).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// EndRestore lets the device sign again in a restoring group, once the app
// judges it has caught up (see Groups' restoring).
func (c *Client) EndRestore(group string) error {
	g, err := c.group(group)
	if err != nil {
		return err
	}
	ctx, cancel := c.call()
	defer cancel()
	return c.wrap(g.EndRestore(ctx))
}

// Sync syncs the group with every member now, rather than at its next
// round. Each sync is a new connection to every member, and a member takes
// three a minute from one caller, so syncing often locks out fetches. An
// error lists the members it couldn't reach; the rest synced.
func (c *Client) Sync(group string) error {
	g, err := c.group(group)
	if err != nil {
		return err
	}
	if err := c.ctx.Err(); err != nil {
		return coded(CodeClosed, errors.New("closed")) // SyncAll of a lone member wouldn't notice
	}
	ctx, cancel := c.call()
	defer cancel()
	return c.wrap(g.Node().SyncAll(ctx)) // Close racing it: the node says it left, and c.wrap says closed
}

func seconds(n int64, def time.Duration) time.Duration {
	if n <= 0 {
		return def
	}
	return time.Duration(n) * time.Second
}

func marshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return "[]"
	}
	return string(b)
}

func resolve(ctx context.Context, list string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, h := range strings.Split(list, ",") {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(h)
		if err != nil {
			return nil, fmt.Errorf("seed %s: %w", h, err)
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("seed %s has no port", h) // lookups drop port 0
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, fmt.Errorf("seed %s: %w", h, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("seed %s: no IPv4 address", h)
		}
		out = append(out, netip.AddrPortFrom(ips[0].Unmap(), uint16(port)))
	}
	if len(out) == 0 {
		return nil, errors.New("Options.Seeds is required: the overlay's routers")
	}
	return out, nil
}
