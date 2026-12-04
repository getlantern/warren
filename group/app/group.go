package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/node"
	"github.com/getlantern/warren/group/roster"
)

// Group is one group the App runs.
type Group struct {
	app  *App
	dir  string
	me   *keys.Identity
	n    *node.Node
	id   string
	name string

	// r and logs are the node's roster and logs: read through its Do,
	// and directly once it has left, to save them.
	r    *roster.Roster
	logs *memberlog.Set

	mu     sync.Mutex
	seen   map[keys.PublicKey]uint64      // the last entry reported, per author
	roles  map[keys.PublicKey]roster.Role // the members when last checked
	dirty  bool                           // changed since the last save that succeeded
	saveMu sync.Mutex                     // one save at a time, in order
}

// Member is one member of a group, as Members lists it.
type Member struct {
	Key      string // the member key, hex
	Name     string // its display name ("Owner" for the founder, who has none)
	Role     string // "owner", "admin", "member" or "mirror"
	Me       bool   // this device
	LastSeen time.Time
}

// Message is one log entry, as Messages lists it: a post or a shared file.
type Message struct {
	Author   string // as Member.Key
	Seq      uint64
	Text     []byte // a post's body
	File     *File  // a shared file, for a blob announcement
	Withheld bool   // its epoch stopped counting: don't show it
}

// File is a file shared in a group.
type File struct {
	ID   string // the blob's ID, hex
	Size uint64
	Meta []byte // what the sharer attached (a name, a type)
}

// load starts the group kept in dir.
func (a *App) load(ctx context.Context, dir string) (*Group, error) {
	me, r, logs, held, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	store, err := content.NewDirStore(filepath.Join(dir, storeDir))
	if err != nil {
		return nil, err
	}
	invites := &inviteStore{dir: filepath.Join(dir, invitesDir)}
	issued, err := invites.load()
	if err != nil {
		return nil, err
	}
	cfg := a.nodeConfig(dir, store)
	cfg.Me, cfg.Roster, cfg.Logs, cfg.Issued = me, r, logs, issued
	cfg.Group, err = currentSecret(r, me)
	if err != nil {
		return nil, err
	}
	n, err := a.host.Join(ctx, cfg)
	if err != nil {
		return nil, err
	}
	g := a.newGroup(dir, me, n)
	// Posts held when it last closed: appended now, or held again.
	for _, h := range held {
		if _, err := n.Repost(ctx, h); err != nil {
			g.dirty = true // saved again, with what's held then
		}
	}
	return g, nil
}

// currentSecret is the group secret me holds that the roster calls
// current, or, pending a deliver, the newest me holds.
func currentSecret(r *roster.Roster, me *keys.Identity) (keys.Secret, error) {
	f, err := r.Fold()
	if err != nil {
		return keys.Secret{}, err
	}
	k := r.Keyring(me)
	if g, ok := k.Secrets[f.Current]; ok {
		return g, nil
	}
	for i := len(f.Order) - 1; i >= 0; i-- {
		if g, ok := k.Secrets[f.Order[i].ID()]; ok {
			return g, nil
		}
	}
	return keys.Secret{}, errBadState
}

func (a *App) newGroup(dir string, me *keys.Identity, n *node.Node) *Group {
	g := &Group{app: a, dir: dir, me: me, n: n, seen: map[keys.PublicKey]uint64{}}
	_ = n.Do(context.Background(), func(r *roster.Roster, logs *memberlog.Set) error {
		g.r, g.logs = r, logs
		id := r.Group()
		g.id = hex.EncodeToString(id[:])
		g.name = r.Op(id).Name
		g.roles = rolesOf(r)
		for _, au := range logs.Authors() {
			if h := logs.Log(au).Head(); h != nil {
				g.seen[au] = h.Seq // what's held already isn't news
			}
		}
		return nil
	})
	return g
}

// rolesOf is r's members and roles, or nil if it won't fold.
func rolesOf(r *roster.Roster) map[keys.PublicKey]roster.Role {
	f, err := r.Fold()
	if err != nil {
		return nil
	}
	return maps.Clone(f.Roles)
}

// ID is the group's ID: the hash of its founding operation, hex.
func (g *Group) ID() string { return g.id }

// Name is the group's name, as its founder gave it.
func (g *Group) Name() string { return g.name }

// Me is this device's member key in the group, hex.
func (g *Group) Me() string {
	pub := g.me.Public()
	return hex.EncodeToString(pub[:])
}

// Node is the group's node, for what this package doesn't wrap.
func (g *Group) Node() *node.Node { return g.n }

// Invite issues an invite admitting up to uses joiners for ttl and returns
// its link, to hand out of band (a message, a QR code). Only an owner or
// admin can.
func (g *Group) Invite(ctx context.Context, uses int, ttl time.Duration) (string, error) {
	if uses <= 0 || uses > math.MaxUint32 {
		return "", fmt.Errorf("app: an invite takes 1 to %d uses, not %d", uint32(math.MaxUint32), uses)
	}
	is, err := g.n.Invite(ctx, uint32(uses), ttl, nil)
	if is == nil {
		return "", err
	}
	// A listener that failed is retried at the next tick: the invite is
	// recorded and held, so the link stands.
	g.changed(ctx)
	return is.Invite.Link(), nil
}

// Post appends a post to this device's log. queued reports it's held
// rather than sent yet (publishing is paused while keys are corrected).
func (g *Group) Post(ctx context.Context, text []byte) (queued bool, err error) {
	queued, err = g.n.Post(ctx, text)
	if err == nil {
		g.signed()
	}
	return queued, err
}

// signed saves the group right after this device signed something (a
// post, a shared file), whatever the caller's context: a restart that
// forgot an entry peers may hold would sign another at its number,
// forking the log. A failed save is retried at every tick.
func (g *Group) signed() {
	g.mu.Lock()
	g.dirty = true
	g.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	g.changed(ctx)
}

// Share seals r into the store and announces it in this device's log,
// with meta (a file name and type, say: members see it), returning the
// file's ID.
func (g *Group) Share(ctx context.Context, r io.Reader, meta []byte) (id string, queued bool, err error) {
	cid, queued, err := g.n.PublishBlob(ctx, r, meta)
	if err != nil {
		return "", false, err
	}
	g.signed()
	return hex.EncodeToString(cid[:]), queued, nil
}

// Members lists the group's members, in no particular order.
func (g *Group) Members(ctx context.Context) ([]Member, error) {
	seen := g.n.Seen()
	var out []Member
	err := g.n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		f, err := r.Fold()
		if err != nil {
			return err
		}
		names := map[keys.PublicKey]string{}
		for _, o := range f.Order {
			if o.Kind == roster.Add && f.Counts[o.ID()] {
				names[o.Target] = o.Name
			}
		}
		for k, role := range f.Roles {
			if role == roster.None {
				continue
			}
			name := names[k]
			if name == "" && role == roster.Owner {
				name = "Owner"
			}
			out = append(out, Member{Key: hex.EncodeToString(k[:]), Name: name, Role: roleName(role),
				Me: k == g.me.Public(), LastSeen: seen[k]})
		}
		return nil
	})
	return out, err
}

func roleName(r roster.Role) string {
	switch r {
	case roster.Owner:
		return "owner"
	case roster.Admin:
		return "admin"
	case roster.Mirror:
		return "mirror"
	}
	return "member"
}

// Messages lists every entry of every member's log this device can show,
// author by author in sequence order; entries it can't open (under an
// epoch key it lacks) are left out.
func (g *Group) Messages(ctx context.Context) ([]Message, error) {
	var out []Message
	err := g.n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		epochs := r.Keyring(g.me).Epochs
		authors := logs.Authors()
		sort.Slice(authors, func(i, j int) bool { return string(authors[i][:]) < string(authors[j][:]) })
		for _, au := range authors {
			for _, e := range logs.Log(au).Entries() {
				m, ok := message(e, epochs)
				if ok {
					out = append(out, m)
				}
			}
		}
		return nil
	})
	return out, err
}

// message opens e, if a key for it is held.
func message(e *memberlog.Entry, epochs map[roster.ID]keys.EpochKey) (Message, bool) {
	m := Message{Author: hex.EncodeToString(e.Author[:]), Seq: e.Seq, Withheld: e.Withheld}
	key, ok := epochs[e.Epoch]
	if !ok {
		return m, false
	}
	kind, body, err := e.Open(key)
	if err != nil {
		return m, false
	}
	switch kind {
	case memberlog.App:
		m.Text = body
	case memberlog.Blob:
		a, err := content.DecodeAnnouncement(body)
		if err != nil {
			return m, false
		}
		m.File = &File{ID: hex.EncodeToString(a.ID[:]), Size: a.Size, Meta: a.Meta}
	default:
		return m, false
	}
	return m, true
}

// announcement finds a shared file by its author and ID.
func (g *Group) announcement(ctx context.Context, author, file string) (*content.Announcement, error) {
	var au keys.PublicKey
	var id content.ID
	if err := decodeHex(au[:], author); err != nil {
		return nil, fmt.Errorf("app: author: %w", err)
	}
	if err := decodeHex(id[:], file); err != nil {
		return nil, fmt.Errorf("app: file: %w", err)
	}
	return g.n.Announcement(ctx, au, id)
}

func decodeHex(dst []byte, s string) error {
	if hex.DecodedLen(len(s)) != len(dst) {
		return errors.New("wrong length")
	}
	_, err := hex.Decode(dst, []byte(s))
	return err
}

// Fetch fetches a shared file whole into the store, from every member
// holding it.
func (g *Group) Fetch(ctx context.Context, author, file string) error {
	a, err := g.announcement(ctx, author, file)
	if err != nil {
		return err
	}
	return g.n.Fetch(ctx, a)
}

// Open reads a shared file, fetching it as it's read; Close it when done.
func (g *Group) Open(ctx context.Context, author, file string) (io.ReadCloser, error) {
	a, err := g.announcement(ctx, author, file)
	if err != nil {
		return nil, err
	}
	return g.n.Open(ctx, a)
}

// run drives the group until ctx ends: ticks, syncs with members, writes
// its directory entry, and reports and saves what changed.
func (g *Group) run(ctx context.Context) {
	cfg := g.app.cfg
	tick := time.NewTicker(cfg.Tick)
	defer tick.Stop()
	var lastSync, lastDir time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		_ = g.n.Tick(ctx)
		if time.Since(lastSync) >= cfg.Sync {
			lastSync = time.Now()
			sctx, cancel := context.WithTimeout(ctx, cfg.Sync)
			_ = g.n.SyncAll(sctx)
			cancel()
		}
		if time.Since(lastDir) >= cfg.Directory {
			lastDir = time.Now()
			dctx, cancel := context.WithTimeout(ctx, time.Minute)
			_ = g.n.Publish(dctx)
			cancel()
		}
		g.changed(ctx)
	}
}

// changed reports what changed since it last looked, and saves the state
// if anything did, or an earlier save failed.
func (g *Group) changed(ctx context.Context) {
	var events []Event
	err := g.n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		g.mu.Lock()
		defer g.mu.Unlock()
		if roles := rolesOf(r); roles != nil && !maps.Equal(roles, g.roles) {
			g.roles = roles
			events = append(events, Event{Kind: EventMembers, Group: g.id})
		}
		for _, e := range logs.Withdrawn() {
			events = append(events, Event{Kind: EventWithdrawn, Group: g.id, Author: hex.EncodeToString(e.Author[:]), Seq: e.Seq})
		}
		epochs := r.Keyring(g.me).Epochs
		for _, au := range logs.Authors() {
			l := logs.Log(au)
			h := l.Head()
			if h == nil {
				g.seen[au] = 0 // cut back to nothing: what shows again is news again
				continue
			}
			for seq := g.seen[au] + 1; seq <= h.Seq; seq++ {
				if _, ok := message(l.Entry(seq), epochs); ok { // only what Messages lists
					events = append(events, Event{Kind: EventMessage, Group: g.id, Author: hex.EncodeToString(au[:]), Seq: seq})
				}
			}
			g.seen[au] = h.Seq // cut back (a removal, a fork): later ones count again as they show
		}
		if len(events) > 0 {
			g.dirty = true
		}
		return nil
	})
	if err != nil {
		return
	}
	g.mu.Lock()
	dirty := g.dirty
	g.mu.Unlock()
	if dirty {
		if err := g.save(ctx); err == nil {
			g.mu.Lock()
			g.dirty = false
			g.mu.Unlock()
		}
	}
	for _, e := range events {
		g.app.emit(e)
	}
}

// save writes the group's state to its directory.
func (g *Group) save(ctx context.Context) error {
	g.saveMu.Lock()
	defer g.saveMu.Unlock()
	var s snapshot
	err := g.n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		var err error
		s, err = takeSnapshot(r, logs, nil) // held posts are saved at shutdown
		return err
	})
	if err != nil {
		return err
	}
	return s.write(g.dir)
}

// shutdown takes the group off the host, then saves it, with the posts
// still held: after Leave its roster and logs are this App's alone, so
// nothing changes between the save and the end.
func (g *Group) shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := g.n.Leave(ctx); err != nil && !errors.Is(err, node.ErrLeft) {
		return errors.Join(err, g.save(ctx)) // still on the host: saved through it
	}
	held := g.n.TakeHeld()
	g.saveMu.Lock()
	defer g.saveMu.Unlock()
	s, err := takeSnapshot(g.r, g.logs, held)
	if err != nil {
		return err
	}
	return s.write(g.dir)
}
