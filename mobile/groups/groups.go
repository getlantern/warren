// Package groups is the mobile binding for private groups (group/app),
// shaped for gomobile: plain types (string, []byte, int64, bool, error),
// lists as JSON strings, events through a Listener, and files by path,
// so a photo or video never crosses the bridge as bytes.
//
//	gomobile bind -target=ios,android ./mobile/groups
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
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/app"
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
	// CallSeconds bounds each call but Fetch and Open (2 minutes if zero);
	// FetchSeconds bounds Fetch (10 minutes if zero).
	CallSeconds, FetchSeconds int64
}

// NewOptions returns Options with Dir set, the rest zero.
func NewOptions(dir string) *Options { return &Options{Dir: dir} }

// Listener is told what changes, one event at a time and in order, from
// a goroutine of the Client's own: hand it to the UI thread. kind is one
// of "message", "members", "withdrawn", "save-failed" (group/app's Event
// kinds); author and seq are set for "message" and "withdrawn".
type Listener interface {
	OnEvent(kind, group, author string, seq int64)
}

// Client runs the groups kept in its directory.
type Client struct {
	a      *app.App
	opts   Options
	ctx    context.Context // ended by Close, cancelling every call under way
	cancel context.CancelFunc
	once   sync.Once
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
	seeds, err := resolve(o.Seeds)
	if err != nil {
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
	if l != nil {
		cfg.OnEvent = func(e app.Event) { l.OnEvent(e.Kind, e.Group, e.Author, int64(e.Seq)) }
	}
	if testHook != nil {
		testHook(&cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	a, err := app.Open(ctx, cfg)
	if err != nil {
		return nil, wrap(err)
	}
	c := &Client{a: a, opts: *o}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c, nil
}

// Close stops every group, saving its state, and the network. Calls under
// way end with code closed. A second Close returns the first's result.
func (c *Client) Close() error {
	c.once.Do(c.cancel)
	return wrap(c.a.Close())
}

func (c *Client) call() (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.ctx, seconds(c.opts.CallSeconds, 2*time.Minute))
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

// Groups lists the groups, as a JSON array of {id, name, me, restoring}.
func (c *Client) Groups() string {
	var out []groupInfo
	for _, g := range c.a.Groups() {
		out = append(out, groupInfo{ID: g.ID(), Name: g.Name(), Me: g.Me(), Restoring: g.Restoring()})
	}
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
		return "", wrap(err)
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
		return "", wrap(err)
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
	ctx, cancel := c.call()
	defer cancel()
	link, err := g.Invite(ctx, int(uses), time.Duration(ttlSeconds)*time.Second)
	return link, wrap(err)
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
	return queued, wrap(err)
}

// Shared is what Share returns: the file's ID, and whether its
// announcement is held rather than sent yet.
type Shared struct {
	ID     string
	Queued bool
}

// Share shares the file at path with the group, with meta (a name and a
// type, say: members see it). Only a regular file: opening a FIFO would
// block past the call's timeout.
func (c *Client) Share(group, path, meta string) (*Shared, error) {
	g, err := c.group(group)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err != nil {
		return nil, coded(CodeInvalid, err)
	} else if !fi.Mode().IsRegular() {
		return nil, coded(CodeInvalid, fmt.Errorf("%s isn't a regular file", path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, coded(CodeInvalid, err)
	}
	defer f.Close()
	ctx, cancel := c.call()
	defer cancel()
	id, queued, err := g.Share(ctx, f, []byte(meta))
	if err != nil {
		return nil, wrap(err)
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
// me, lastSeen} (lastSeen in unix milliseconds, 0 for never).
func (c *Client) Members(group string) (string, error) {
	g, err := c.group(group)
	if err != nil {
		return "", err
	}
	ctx, cancel := c.call()
	defer cancel()
	ms, err := g.Members(ctx)
	if err != nil {
		return "", wrap(err)
	}
	out := make([]member, 0, len(ms))
	for _, m := range ms {
		var seen int64
		if !m.LastSeen.IsZero() {
			seen = m.LastSeen.UnixMilli()
		}
		out = append(out, member{Key: m.Key, Name: m.Name, Role: m.Role, Me: m.Me, LastSeen: seen})
	}
	return marshal(out), nil
}

type file struct {
	ID   string `json:"id"`
	Size uint64 `json:"size"`
	Meta string `json:"meta"`
}

type message struct {
	Author string `json:"author"`
	Seq    uint64 `json:"seq"`
	Text   string `json:"text,omitempty"`
	File   *file  `json:"file,omitempty"`
}

// Messages lists the posts and shared files this device can show, as a
// JSON array of {author, seq, text} or {author, seq, file: {id, size,
// meta}}, author by author in sequence order. Withheld entries (their
// epoch stopped counting) are left out.
func (c *Client) Messages(group string) (string, error) {
	g, err := c.group(group)
	if err != nil {
		return "", err
	}
	ctx, cancel := c.call()
	defer cancel()
	ms, err := g.Messages(ctx)
	if err != nil {
		return "", wrap(err)
	}
	out := make([]message, 0, len(ms))
	for _, m := range ms {
		if m.Withheld {
			continue
		}
		e := message{Author: m.Author, Seq: m.Seq}
		if m.File != nil {
			e.File = &file{ID: m.File.ID, Size: m.File.Size, Meta: string(m.File.Meta)}
		} else {
			e.Text = string(m.Text)
		}
		out = append(out, e)
	}
	return marshal(out), nil
}

// Fetch fetches a shared file whole into out. It writes a temporary file
// beside out and renames it into place, so a fetch cut short leaves
// neither a partial file nor a clobbered one; a new file is private to
// the app (0600), a replaced one keeps its mode.
func (c *Client) Fetch(group, author, fileID, out string) error {
	g, err := c.group(group)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.ctx, seconds(c.opts.FetchSeconds, 10*time.Minute))
	defer cancel()
	r, err := g.Open(ctx, author, fileID)
	if err != nil {
		return wrap(err)
	}
	defer func() { _ = r.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+".*")
	if err != nil {
		return coded(CodeInvalid, err)
	}
	_, err = io.Copy(tmp, r)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if fi, serr := os.Stat(out); err == nil && serr == nil {
		err = os.Chmod(tmp.Name(), fi.Mode().Perm())
	}
	if err == nil {
		err = os.Rename(tmp.Name(), out)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return wrap(err)
	}
	return nil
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
	return wrap(g.EndRestore(ctx))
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
	ctx, cancel := c.call()
	defer cancel()
	return wrap(g.Node().SyncAll(ctx))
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

func resolve(list string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, h := range strings.Split(list, ",") {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}
		a, err := net.ResolveUDPAddr("udp4", h)
		if err != nil {
			return nil, fmt.Errorf("seed %s: %w", h, err)
		}
		if a.Port == 0 {
			return nil, fmt.Errorf("seed %s has no port", h) // lookups drop port 0
		}
		out = append(out, a.AddrPort())
	}
	if len(out) == 0 {
		return nil, errors.New("Options.Seeds is required: the overlay's routers")
	}
	return out, nil
}
