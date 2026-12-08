package app

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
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
	seen   map[keys.PublicKey]uint64          // the last entry looked at, per author
	unread map[keys.PublicKey]map[uint64]bool // entries looked at that couldn't be opened yet (no key)
	// withheld is entries reported withdrawn as withheld, which may show
	// again if their epoch counts once more.
	withheld map[keys.PublicKey]map[uint64]bool
	epochs   map[roster.ID]bool             // epoch keys held when unread was last checked
	roles    map[keys.PublicKey]roster.Role // the members when last checked
	saved    saveMark                       // the state the last successful save wrote
	unsaved  bool                           // the node's Unsaved when last checked
	ref      *groupRef                      // its closed is set once shutdown has saved the group for the last time
	// closing is set when shutdown begins: Post, Share, Invite and
	// EndRestore are refused from then on, rather than wait for it.
	closing atomic.Bool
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
	me, r, logs, held, ownDropped, err := loadState(dir)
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
	ref := &groupRef{dir: dir, restoring: ownDropped}
	cfg := a.nodeConfig(dir, store, ref)
	cfg.Me, cfg.Roster, cfg.Logs, cfg.Issued = me, r, logs, issued
	cfg.Group, err = currentSecret(r, me)
	if err != nil {
		return nil, err
	}
	// Own entries the reload couldn't take back (this member since made a
	// mirror, say) are ones peers may hold: until the app judges it has
	// caught up (EndRestore), signing at their numbers could fork the log.
	cfg.Restored = ownDropped
	cfg.Held = held // posts held when it last closed: the node appends them first, in order
	n, err := a.host.Join(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return a.newGroup(dir, me, n, ref), nil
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

func (a *App) newGroup(dir string, me *keys.Identity, n *node.Node, ref *groupRef) *Group {
	g := &Group{app: a, dir: dir, me: me, n: n, seen: map[keys.PublicKey]uint64{},
		unread: map[keys.PublicKey]map[uint64]bool{}, withheld: map[keys.PublicKey]map[uint64]bool{}}
	g.ref = ref
	defer ref.g.Store(g) // once its fields are set: Wrote reads them
	_ = n.Do(context.Background(), func(r *roster.Roster, logs *memberlog.Set) error {
		g.r, g.logs = r, logs
		id := r.Group()
		g.id = hex.EncodeToString(id[:])
		g.name = r.Op(id).Name
		g.roles = rolesOf(r)
		epochs := r.Keyring(me).Epochs
		g.epochs = keySet(epochs)
		for _, au := range logs.Authors() {
			l := logs.Log(au)
			h := l.Head()
			if h == nil {
				continue
			}
			g.seen[au] = h.Seq // what's held already isn't news, unless its key isn't held yet
			for _, e := range l.Entries() {
				if e.Withheld {
					g.markWithheld(au, e.Seq) // shows again, with an event, if its epoch counts once more
				}
				if _, ok := epochs[e.Epoch]; !ok { // no decrypting: only whether its key is held
					seq := e.Seq
					if g.unread[au] == nil {
						g.unread[au] = map[uint64]bool{}
					}
					g.unread[au][seq] = true
				}
			}
		}
		return nil
	})
	return g
}

// markWithheld records that entry seq of au's log shows withheld, so
// changed reports it if its epoch counts again. mu held.
func (g *Group) markWithheld(au keys.PublicKey, seq uint64) {
	if g.withheld[au] == nil {
		g.withheld[au] = map[uint64]bool{}
	}
	g.withheld[au][seq] = true
}

// keySet is the epoch keys held, by the operation that made each.
func keySet(epochs map[roster.ID]keys.EpochKey) map[roster.ID]bool {
	out := make(map[roster.ID]bool, len(epochs))
	for id := range epochs {
		out[id] = true
	}
	return out
}

// sameKeys reports whether epochs holds exactly the keys in set.
func sameKeys(epochs map[roster.ID]keys.EpochKey, set map[roster.ID]bool) bool {
	if len(epochs) != len(set) {
		return false
	}
	for id := range epochs {
		if !set[id] {
			return false
		}
	}
	return true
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

// Node is the group's node, for what this package doesn't wrap. Holding
// its Do across Close keeps the group from leaving: Close then saves it
// as best it can and reports the failure, and calls racing that Close
// may misreport whether they posted.
func (g *Group) Node() *node.Node { return g.n }

// Invite issues an invite admitting up to uses joiners for ttl and returns
// its link, to hand out of band (a message, a QR code). Only an owner or
// admin can.
func (g *Group) Invite(ctx context.Context, uses int, ttl time.Duration) (string, error) {
	if g.closing.Load() {
		return "", ErrClosed
	}
	if uses <= 0 || uint64(uses) > math.MaxUint32 {
		return "", fmt.Errorf("app: an invite takes 1 to %d uses, not %d", uint32(math.MaxUint32), uses)
	}
	is, err := g.n.Invite(ctx, uint32(uses), ttl, nil)
	if is == nil {
		return "", g.closedErr(err)
	}
	if g.ref.fence.isStray() {
		return "", ErrClosed // issued after a stranded group's last save: no restart would know it
	}
	// A listener that failed is retried at the next tick: the invite is
	// recorded and held, so the link stands.
	_ = g.signed() // bounded, whatever ctx: the invite stands, and a failed save is retried at the next tick
	return is.Invite.Link(), nil
}

// Post appends a post to this device's log. queued reports it's held
// rather than sent yet (publishing is paused while keys are corrected).
//
// The post is saved before any peer can read it (node.Config.Wrote). If
// that save fails, EventSaveFailed reports it, and nothing more is signed
// (ErrUnsaved) until a save, retried at every tick, succeeds.
func (g *Group) Post(ctx context.Context, text []byte) (queued bool, err error) {
	if g.closing.Load() {
		return false, ErrClosed
	}
	queued, err = g.n.Post(ctx, text)
	if err == nil && g.lateForClose(queued) {
		return false, ErrClosed
	}
	err = g.closedErr(err)
	if err == nil {
		_ = g.signed() // the post itself is saved (Config.Wrote); the rest retries at the next tick
	}
	return queued, err
}

// lateForClose reports whether a post a call just signed or queued came
// after a stranded group's last save (strand): queued, it's in no state
// file; signed, Config.Wrote refused it, so the node holds it unsaved and
// serves it to no one. Either way a restart won't have it, so the call
// reports ErrClosed. Only for a group that couldn't leave, where calls
// racing Close are best-effort (Node). A group that left refuses them
// itself (closedErr).
func (g *Group) lateForClose(queued bool) bool {
	return g.ref.fence.isStray() && (queued || g.n.Unsaved() != nil)
}

// closedErr is err as a caller of a closing group should see it: the
// node's ErrLeft (a call that began before Close reached the node after
// it left) or ErrClosed (the host closed under a group that couldn't
// leave) is ErrClosed.
func (g *Group) closedErr(err error) error {
	if err != nil && g.closing.Load() && (errors.Is(err, node.ErrLeft) || errors.Is(err, node.ErrClosed)) {
		return ErrClosed // the node left, or the host closed under a group that couldn't
	}
	return err
}

// ErrUnsaved means nothing was signed because what this device signed
// before isn't saved yet (the disk is full, say): node.ErrUnsaved.
var ErrUnsaved = node.ErrUnsaved

// Restoring reports whether the group waits for EndRestore before this
// device signs anything: its saved state may be older than what it signed
// (node.Config.Restored).
func (g *Group) Restoring() bool { return g.n.Restoring() }

// EndRestore lets the device sign again once the app judges it has caught
// up with the group (node.Node.EndRestore). ErrClosed means the App was
// closing: the restore may not have ended at all, or ended and been
// saved only if Close's last save recorded it. Either way a restart may
// restore again.
func (g *Group) EndRestore(ctx context.Context) error {
	if g.closing.Load() {
		return ErrClosed
	}
	if err := g.n.EndRestore(ctx); err != nil {
		return g.closedErr(err)
	}
	if err := g.signed(); err != nil {
		if g.closing.Load() && (errors.Is(err, node.ErrLeft) || errors.Is(err, node.ErrClosed) || errors.Is(err, ErrClosed)) {
			// Close took the group before this call could save the end:
			// Close's last save may or may not record it (it does when the
			// group left; a stranded group may have been saved first), and
			// Close reports its own failures.
			return ErrClosed
		}
		// Ended, but not saved as ended: retried at every tick, and by
		// calling EndRestore again. A restart before then restores again.
		return fmt.Errorf("app: the restore's end wasn't saved: %w", err)
	}
	return nil
}

// signed reports and saves what changed right after this device signed
// something (a post, a shared file, an invite, the end of a restore), whatever the
// caller's context: what it signed is saved already (node.Config.Wrote);
// this saves the rest, the restore's end included.
func (g *Group) signed() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return g.changed(ctx) // a failed save is retried at the next tick
}

// Share seals r into the store and announces it in this device's log,
// with meta (a file name and type, say: members see it), returning the
// file's ID.
func (g *Group) Share(ctx context.Context, r io.Reader, meta []byte) (id string, queued bool, err error) {
	if g.closing.Load() {
		return "", false, ErrClosed
	}
	cid, queued, err := g.n.PublishBlob(ctx, r, meta)
	if err == nil && g.lateForClose(queued) {
		err = ErrClosed // a stranded group: its blob is left (guardedStore)
	}
	if err == nil {
		g.ref.store.announced(cid)
	}
	err = g.closedErr(err)
	if err != nil {
		return "", false, err
	}
	_ = g.signed() // the announcement itself is saved (Config.Wrote); the rest retries at the next tick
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
	return out, g.closedErr(err)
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
	return out, g.closedErr(err)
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
	a, err := g.n.Announcement(ctx, au, id)
	return a, g.closedErr(err)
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
	return g.closedErr(g.n.Fetch(ctx, a))
}

// Open reads a shared file, fetching it as it's read; Close it when done.
// The file seeks (for range serving, a video say); FileReader.Size is its
// size. A read that fails because the App closed says ErrClosed.
func (g *Group) Open(ctx context.Context, author, file string) (*FileReader, error) {
	if g.closing.Load() {
		return nil, ErrClosed
	}
	a, err := g.announcement(ctx, author, file)
	if err != nil {
		return nil, err
	}
	r, err := g.n.Open(ctx, a)
	if err != nil {
		return nil, g.closedErr(err)
	}
	return &FileReader{BlobReader: r, g: g}, nil
}

// FileReader is a shared file Open returned: the node's reader (Read,
// Seek, Size, Close), its reads saying ErrClosed when they fail because
// the App closed (the node's life ends with Close, which cancels them).
type FileReader struct {
	*node.BlobReader
	g *Group
}

func (r *FileReader) Read(p []byte) (int, error) {
	n, err := r.BlobReader.Read(p)
	return n, r.g.closedErr(err) // Close ending the node's life (node.ErrLeft, or ErrClosed with the host) says ErrClosed; other failures keep their cause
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
		_ = g.changed(ctx) // a failed save is retried at the next tick
	}
}

// changed reports what changed since it last looked, and saves the state
// if anything did, or an earlier save didn't cover everything.
func (g *Group) changed(ctx context.Context) error {
	var events []Event
	var dirty bool
	err := g.n.DoHeld(ctx, func(r *roster.Roster, logs *memberlog.Set, held []node.Held) error {
		g.mu.Lock()
		defer g.mu.Unlock()
		dirty = markOf(r, logs, held, g.n.Restoring()) != g.saved
		if roles := rolesOf(r); roles != nil && !maps.Equal(roles, g.roles) {
			g.roles = roles
			events = append(events, Event{Kind: EventMembers, Group: g.id})
		}
		for _, e := range logs.Withdrawn() {
			events = append(events, Event{Kind: EventWithdrawn, Group: g.id, Author: hex.EncodeToString(e.Author[:]), Seq: e.Seq})
			if e.Withheld {
				g.markWithheld(e.Author, e.Seq) // still there, flagged: reported again if its epoch counts once more
			} else if g.seen[e.Author] >= e.Seq {
				// Gone, not withheld: what shows from its number on (another
				// entry there, a fork's head's chain) is news again.
				g.seen[e.Author] = e.Seq - 1
				for seq := range g.unread[e.Author] {
					if seq >= e.Seq {
						delete(g.unread[e.Author], seq)
					}
				}
			}
		}
		epochs := r.Keyring(g.me).Epochs
		report := func(au keys.PublicKey, seq uint64) {
			events = append(events, Event{Kind: EventMessage, Group: g.id, Author: hex.EncodeToString(au[:]), Seq: seq})
		}
		newKeys := !sameKeys(epochs, g.epochs)
		for au, seqs := range g.withheld {
			l := logs.Log(au)
			for seq := range seqs {
				var e *memberlog.Entry
				if l != nil {
					e = l.Entry(seq)
				}
				switch {
				case e == nil || seq > g.seen[au]:
					delete(seqs, seq) // gone, or not yet reported: the usual paths cover it
				case !e.Withheld:
					if _, ok := message(e, epochs); ok {
						report(au, seq)           // its epoch counts again: shows again
						delete(g.unread[au], seq) // reported: not again below, if its key just came
					}
					delete(seqs, seq)
				}
			}
			if len(seqs) == 0 {
				delete(g.withheld, au)
			}
		}
		for _, au := range logs.Authors() {
			l := logs.Log(au)
			h := l.Head()
			if h == nil {
				g.seen[au] = 0 // cut back to nothing: what shows again is news again
				delete(g.unread, au)
				continue
			}
			// Entries looked at before without their key: news once it's
			// held (a deliver came), so looked at again only then.
			for seq := range g.unread[au] {
				if seq <= h.Seq && !newKeys {
					continue
				}
				if seq > h.Seq {
					delete(g.unread[au], seq)
				} else if _, ok := message(l.Entry(seq), epochs); ok {
					report(au, seq)
					delete(g.unread[au], seq)
				}
			}
			for seq := g.seen[au] + 1; seq <= h.Seq; seq++ {
				e := l.Entry(seq)
				if e.Withheld {
					g.markWithheld(au, seq) // arrived withheld: reported again if its epoch counts once more
				}
				if _, ok := message(e, epochs); ok { // only what Messages lists
					report(au, seq)
				} else {
					if g.unread[au] == nil {
						g.unread[au] = map[uint64]bool{}
					}
					g.unread[au][seq] = true
				}
			}
			g.seen[au] = h.Seq // cut back (a removal, a fork): later ones count again as they show
		}
		g.epochs = keySet(epochs)
		// Queued while collecting: a concurrent changed's events come
		// before or after these, never among or ahead of them.
		g.app.emit(events...)
		return nil
	})
	if err != nil {
		return err
	}
	unsaved := g.n.Unsaved() != nil
	g.mu.Lock()
	if unsaved != g.unsaved {
		g.unsaved = unsaved
		if unsaved {
			g.app.emit(Event{Kind: EventSaveFailed, Group: g.id})
		}
	}
	g.mu.Unlock()
	if dirty {
		err = g.save(ctx) // a failure is retried at the next tick
	}
	return err
}

// save writes the group's state to its directory. No lock of its own:
// every write while the group runs is under the group (DoHeld,
// Config.Wrote) and its fence, which order them; shutdown's last write
// comes after Leave, which waited out any under way, and no save writes
// once the node has left. A lock held while waiting for the group would
// hold the run loop, and Close, on an app holding Node().Do.
func (g *Group) save(ctx context.Context) error {
	return g.writeState(ctx)
}

// writeState writes the group's state with the group held (DoHeld), as
// node's Config.Wrote does: writes happen in the order of what they saw,
// and each is marked saved before the group is released, so an older
// state never replaces, or is taken for, a newer one.
func (g *Group) writeState(ctx context.Context) error {
	return g.n.DoHeld(ctx, func(r *roster.Roster, logs *memberlog.Set, held []node.Held) error {
		return g.wrote(r, logs, held)
	})
}

// wrote writes the state file from the roster, logs and the node's held
// posts, and records what it wrote. The group held: it is node's
// Config.Wrote too, called when this device's log gains an entry, so the
// save after a post finds nothing left to write.
func (g *Group) wrote(r *roster.Roster, logs *memberlog.Set, held []node.Held) error {
	return g.ref.fence.write(func() error { return g.writeFile(r, logs, held) })
}

// writeFile is wrote inside the fence.
func (g *Group) writeFile(r *roster.Roster, logs *memberlog.Set, held []node.Held) error {
	restoring := g.n.Restoring() // under the group, as EndRestore clears it
	s, err := takeSnapshot(r, logs, held, restoring)
	if err == nil {
		err = s.write(g.dir)
	}
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.saved = markOf(r, logs, held, restoring)
	g.mu.Unlock()
	return nil
}

// saveMark is what a save wrote, in brief: the roster only grows, the
// logs count every change (memberlog.Set.Changes), and the held posts are
// digested whole (TakeHeld can empty the queue and a post refill it to
// the same length), so a state that differs from a saved one differs in
// one of these.
type saveMark struct {
	roster    int
	logs      uint64
	held      [32]byte // the held posts' digest: their kinds and bodies, in order
	restoring bool
}

func markOf(r *roster.Roster, logs *memberlog.Set, held []node.Held, restoring bool) saveMark {
	h := sha256.New()
	for _, p := range held {
		var n [9]byte
		n[0] = byte(p.Kind)
		binary.BigEndian.PutUint64(n[1:], uint64(len(p.Body)))
		h.Write(n[:])
		h.Write(p.Body)
	}
	return saveMark{roster: r.Len(), logs: logs.Changes(), held: [32]byte(h.Sum(nil)), restoring: restoring}
}

// shutdown takes the group off the host, then saves it, with the posts
// still held: after Leave its roster and logs are this App's alone, so
// nothing changes between the save and the end.
func (g *Group) shutdown() error {
	g.closing.Store(true)
	defer g.ref.fence.close(false) // after the last save, and once writes under way end: nothing writes to the directory from then on
	// Leave waits for a session under way, and none begins meanwhile, so
	// it ends within a session's bound and its admission. Once left, the
	// node refuses everything (node.ErrLeft), so a call that started
	// before signs nothing after the snapshot below.
	ctx, cancel := context.WithTimeout(context.Background(), g.app.leaveBound())
	defer cancel()
	if err := g.n.Leave(ctx); err != nil && !errors.Is(err, node.ErrLeft) {
		return errors.Join(err, g.strand())
	}
	held := g.n.TakeHeld() // left: no save writes now (DoHeld says ErrLeft), and Leave waited out any under way
	s, err := takeSnapshot(g.r, g.logs, held, g.n.Restoring())
	if err != nil {
		return err
	}
	return s.write(g.dir)
}

// strand saves a group that couldn't leave (something holds it past the
// bound: only app code holding Node().Do can) and marks it closed and
// stray in the same hold, so nothing it does until the host closes is
// written to its directory, and a call that signs or queues after
// reports ErrClosed. Every entry this device's log gained is saved
// already (Config.Wrote); if the group can't be had for this save either,
// what changed since the last tick's save is lost: entries peers sent (a
// later sync brings them back), and roster changes not yet saved, such as
// an invite issued since or a restore's end; a call whose save was
// already under way may still write the state file once more; and a
// Share that sealed its blob before the marks but had its announcement
// refused after leaves the blob in the store.
func (g *Group) strand() error {
	defer g.ref.fence.close(true) // if the group couldn't be had, after all
	ctx, cancel := context.WithTimeout(context.Background(), min(10*time.Second, g.app.leaveBound()))
	defer cancel()
	return g.n.DoHeld(ctx, func(r *roster.Roster, logs *memberlog.Set, held []node.Held) error {
		err := g.wrote(r, logs, held)
		g.ref.fence.close(true) // with the last write, under the group: no call runs between
		return err
	})
}
