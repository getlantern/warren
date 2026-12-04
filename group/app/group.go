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

	mu        sync.Mutex
	seen      map[keys.PublicKey]uint64          // the last entry looked at, per author
	unread    map[keys.PublicKey]map[uint64]bool // entries looked at that couldn't be opened yet (no key)
	epochs    map[roster.ID]bool                 // epoch keys held when unread was last checked
	roles     map[keys.PublicKey]roster.Role     // the members when last checked
	rosterLen int                                // the roster's size when last checked
	logsSeen  uint64                             // the logs' Changes when last checked
	gen       uint64                             // bumped by every change to save
	savedGen  uint64                             // the generation the last successful save covered
	unposted  []node.Held                        // held posts from the last session not yet back in the node, in order
	unsaved   error                              // why what this device signed last isn't on disk yet, or nil
	failed    bool                               // a save failed under the node's lock: changed reports it
	saveMu    sync.Mutex                         // one save at a time, in order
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
	ref := &groupRef{}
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
	n, err := a.host.Join(ctx, cfg)
	if err != nil {
		return nil, err
	}
	g := a.newGroup(dir, me, n, ref)
	// Posts held when it last closed go back to the node at its first tick
	// (repost), in order; saved as held meanwhile.
	g.unposted = held
	return g, nil
}

// ErrHeldPending means a post was refused because posts held from the last
// session haven't gone back to the node yet: taking it first would put it
// ahead of them. They're retried at every tick.
var ErrHeldPending = errors.New("app: earlier posts are still held")

// repost gives the posts held from the last session back to the node, in
// order, stopping at the first it refuses (to keep the order), and saves
// once any went back: the node holds or appends them from then on, and
// saves include what it holds.
func (g *Group) repost(ctx context.Context) {
	if !g.pending() || g.canSign(ctx) != nil { // canSign saves: before saveMu
		return
	}
	dropped := 0
	var saveErr error
	defer func() { // after saveMu is released: a handler may call back in (EndRestore saves)
		for ; dropped > 0; dropped-- {
			g.app.emit(Event{Kind: EventHeldDropped, Group: g.id})
		}
		if saveErr != nil {
			g.failedSave(saveErr)
		}
	}()
	g.saveMu.Lock() // no save between a post going back and the list shrinking
	defer g.saveMu.Unlock()
	for {
		g.mu.Lock()
		if len(g.unposted) == 0 {
			g.mu.Unlock()
			return
		}
		h := g.unposted[0]
		g.mu.Unlock()
		queued, err := g.n.Repost(ctx, h)
		notSaved := errors.Is(err, node.ErrNotSaved) // appended: Wrote recorded why it isn't saved
		if notSaved {
			err = nil
		}
		if err != nil && !permanent(err) {
			return // waits, and later ones behind it, to keep the order
		}
		g.mu.Lock()
		g.unposted = g.unposted[1:]
		g.gen++
		g.mu.Unlock()
		if err != nil {
			dropped++
		}
		if err == nil && !queued || err != nil {
			// Appended (signed: saved before the next, so a crash can't
			// sign it again at its number), or dropped.
			if serr := g.writeState(ctx); serr != nil {
				saveErr = serr // the rest wait until it's saved
				return
			}
		}
	}
}

// permanent reports whether Repost refused a post for good: this member's
// log is forked, it may not post (a mirror, removed), or the post's kind
// is none it takes.
func permanent(err error) bool {
	return errors.Is(err, memberlog.ErrForked) || errors.Is(err, roster.ErrNotAllowed) || errors.Is(err, node.ErrNoSuchKind)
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
		unread: map[keys.PublicKey]map[uint64]bool{}}
	defer ref.g.Store(g) // once its fields are set: Wrote reads them
	_ = n.Do(context.Background(), func(r *roster.Roster, logs *memberlog.Set) error {
		g.r, g.logs = r, logs
		id := r.Group()
		g.id = hex.EncodeToString(id[:])
		g.name = r.Op(id).Name
		g.roles = rolesOf(r)
		g.rosterLen = r.Len()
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

// Node is the group's node, for what this package doesn't wrap.
func (g *Group) Node() *node.Node { return g.n }

// Invite issues an invite admitting up to uses joiners for ttl and returns
// its link, to hand out of band (a message, a QR code). Only an owner or
// admin can.
func (g *Group) Invite(ctx context.Context, uses int, ttl time.Duration) (string, error) {
	if uses <= 0 || uint64(uses) > math.MaxUint32 {
		return "", fmt.Errorf("app: an invite takes 1 to %d uses, not %d", uint32(math.MaxUint32), uses)
	}
	is, err := g.n.Invite(ctx, uint32(uses), ttl, nil)
	if is == nil {
		return "", err
	}
	// A listener that failed is retried at the next tick: the invite is
	// recorded and held, so the link stands.
	_ = g.changed(ctx) // an invite isn't signed by this member's log: a failed save is retried at the next tick
	return is.Invite.Link(), nil
}

// Post appends a post to this device's log. queued reports it's held
// rather than sent yet (publishing is paused while keys are corrected).
func (g *Group) Post(ctx context.Context, text []byte) (queued bool, err error) {
	if g.pending() {
		return false, ErrHeldPending
	}
	if err := g.canSign(ctx); err != nil {
		return false, err
	}
	queued, err = g.n.Post(ctx, text)
	if errors.Is(err, node.ErrNotSaved) {
		queued, err = false, nil // appended; saving it is retried, and nothing more signed till then
	}
	if err == nil {
		g.signed()
	}
	return queued, err
}

// pending reports whether posts from the last session are still to go
// back to the node.
func (g *Group) pending() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.unposted) > 0
}

// Restoring reports whether the group waits for EndRestore before this
// device signs anything: its saved state may be older than what it signed
// (node.Config.Restored).
func (g *Group) Restoring() bool { return g.n.Restoring() }

// EndRestore lets the device sign again once the app judges it has caught
// up with the group (node.Node.EndRestore).
func (g *Group) EndRestore(ctx context.Context) error {
	if err := g.canSign(ctx); err != nil {
		return err
	}
	err := g.n.EndRestore(ctx)
	if err == nil {
		g.signed()
	}
	return err
}

// signed saves the group right after this device signed something (a
// post, a shared file), whatever the caller's context: a restart that
// forgot an entry peers may hold would sign another at its number,
// forking the log. If the save fails, EventSaveFailed reports it, and
// nothing more is signed (ErrUnsaved) until a save succeeds: a failed
// save is retried at every tick, and before each signing.
func (g *Group) signed() {
	g.mu.Lock()
	g.gen++
	g.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := g.changed(ctx); err != nil {
		g.failedSave(err)
	}
}

// failedSave records that what this device signed isn't on disk, and
// reports it.
func (g *Group) failedSave(err error) {
	g.mu.Lock()
	g.unsaved = err
	g.mu.Unlock()
	g.app.emit(Event{Kind: EventSaveFailed, Group: g.id})
}

// canSign refuses to sign more while what this device signed last isn't
// on disk, unless a save now succeeds.
func (g *Group) canSign(ctx context.Context) error {
	g.mu.Lock()
	unsaved := g.unsaved
	g.mu.Unlock()
	if unsaved == nil {
		return nil
	}
	if err := g.save(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsaved, err)
	}
	return nil
}

// ErrUnsaved means nothing was signed because what this device signed
// before isn't saved yet (the disk is full, say): a restart would forget
// it and could sign another entry at its number. Saving is retried at
// every tick.
var ErrUnsaved = errors.New("app: what was signed before isn't saved yet")

// Share seals r into the store and announces it in this device's log,
// with meta (a file name and type, say: members see it), returning the
// file's ID.
func (g *Group) Share(ctx context.Context, r io.Reader, meta []byte) (id string, queued bool, err error) {
	if g.pending() {
		return "", false, ErrHeldPending
	}
	if err := g.canSign(ctx); err != nil {
		return "", false, err
	}
	cid, queued, err := g.n.PublishBlob(ctx, r, meta)
	if errors.Is(err, node.ErrNotSaved) {
		queued, err = false, nil // announced; saving it is retried, and nothing more signed till then
	}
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
	g.repost(ctx) // posts held from the last session go back at once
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
		g.repost(ctx)
		_ = g.changed(ctx) // a failed save is retried at the next tick
	}
}

// changed reports what changed since it last looked, and saves the state
// if anything did, or an earlier save didn't cover everything.
func (g *Group) changed(ctx context.Context) error {
	var events []Event
	err := g.n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		g.mu.Lock()
		defer g.mu.Unlock()
		if n := r.Len(); n != g.rosterLen {
			g.rosterLen = n // an invite, a rekey, a deliver: saved, reported only if roles moved
			g.gen++
		}
		if c := logs.Changes(); c != g.logsSeen {
			g.logsSeen = c // a fork proof, an entry held past a gap: saved though nothing shows
			g.gen++
		}
		if roles := rolesOf(r); roles != nil && !maps.Equal(roles, g.roles) {
			g.roles = roles
			events = append(events, Event{Kind: EventMembers, Group: g.id})
		}
		for _, e := range logs.Withdrawn() {
			events = append(events, Event{Kind: EventWithdrawn, Group: g.id, Author: hex.EncodeToString(e.Author[:]), Seq: e.Seq})
		}
		epochs := r.Keyring(g.me).Epochs
		report := func(au keys.PublicKey, seq uint64) {
			events = append(events, Event{Kind: EventMessage, Group: g.id, Author: hex.EncodeToString(au[:]), Seq: seq})
		}
		newKeys := !sameKeys(epochs, g.epochs)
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
				if _, ok := message(l.Entry(seq), epochs); ok { // only what Messages lists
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
		if len(events) > 0 {
			g.gen++
		}
		return nil
	})
	if err != nil {
		return err
	}
	g.mu.Lock()
	dirty := g.gen != g.savedGen
	g.mu.Unlock()
	if dirty {
		err = g.save(ctx) // marks only what its snapshot covered; a failure is retried at the next tick
	}
	g.mu.Lock()
	failed := g.failed
	g.failed = false
	g.mu.Unlock()
	if failed {
		events = append(events, Event{Kind: EventSaveFailed, Group: g.id})
	}
	for _, e := range events {
		g.app.emit(e)
	}
	return err
}

// save writes the group's state to its directory.
func (g *Group) save(ctx context.Context) error {
	g.saveMu.Lock()
	defer g.saveMu.Unlock()
	return g.writeState(ctx)
}

// writeState writes the group's state with the group held (DoHeld), as
// node's Config.Wrote does: writes happen in the order of what they
// saw, so an older state never replaces a newer one. saveMu held.
func (g *Group) writeState(ctx context.Context) error {
	var gen uint64
	err := g.n.DoHeld(ctx, func(r *roster.Roster, logs *memberlog.Set, held []node.Held) error {
		var err error
		gen, err = g.writeLocked(r, logs, held)
		return err
	})
	if err != nil {
		return err
	}
	g.markSaved(gen)
	return nil
}

// writeLocked writes the state file from the roster, logs and the node's
// held posts, then the posts from the last session not yet back in the
// node, which come after them; it returns the generation it covers. The
// group held.
func (g *Group) writeLocked(r *roster.Roster, logs *memberlog.Set, held []node.Held) (uint64, error) {
	restoring := g.n.Restoring() // under the group, as EndRestore clears it: consistent with gen
	g.mu.Lock()
	held = append(held, g.unposted...)
	gen := g.gen // what this covers: changes after it aren't saved by it
	g.mu.Unlock()
	s, err := takeSnapshot(r, logs, held, restoring)
	if err != nil {
		return 0, err
	}
	return gen, s.write(g.dir)
}

// wrote is node's Config.Wrote: this device's log just gained an entry,
// which is saved before any peer can read it. A failure is reported by
// changed, outside the node's lock.
func (g *Group) wrote(r *roster.Roster, logs *memberlog.Set, held []node.Held) error {
	gen, err := g.writeLocked(r, logs, held)
	if err != nil {
		g.mu.Lock()
		g.unsaved, g.failed = err, true
		g.mu.Unlock()
		return err
	}
	g.markSaved(gen)
	return nil
}

// markSaved records that a save covered every change up to gen, and so
// everything signed before it.
func (g *Group) markSaved(gen uint64) {
	g.mu.Lock()
	g.unsaved = nil
	if gen > g.savedGen {
		g.savedGen = gen
	}
	g.mu.Unlock()
}

// shutdown takes the group off the host, then saves it, with the posts
// still held: after Leave its roster and logs are this App's alone, so
// nothing changes between the save and the end.
func (g *Group) shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := g.n.Leave(ctx); err != nil && !errors.Is(err, node.ErrLeft) {
		// Still on the host: saved through it, with a context of its own
		// (this one ran out), the held posts taken along.
		sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer scancel()
		taken := g.n.TakeHeld() // older than those not yet back in the node
		g.mu.Lock()
		g.unposted = append(taken, g.unposted...)
		g.mu.Unlock()
		return errors.Join(err, g.save(sctx))
	}
	taken := g.n.TakeHeld() // older than those not yet back in the node
	g.mu.Lock()
	held := append(taken, g.unposted...)
	g.mu.Unlock()
	g.saveMu.Lock()
	defer g.saveMu.Unlock()
	s, err := takeSnapshot(g.r, g.logs, held, g.n.Restoring())
	if err != nil {
		return err
	}
	return s.write(g.dir)
}
