// Package app runs private groups for an application: it keeps each
// group's state in a directory, runs its node (ticks, syncs with members,
// the directory), and reports what changes. It is the layer an app (a
// desktop tool, a mobile binding) builds on, over group/node.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/join"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/node"
	"github.com/getlantern/warren/group/roster"
	"github.com/getlantern/warren/portmap"
)

// Config sets up an App.
type Config struct {
	// Dir holds every group's state; it is created if need be. One App
	// owns it: Open holds it until Close, and a second Open on it fails
	// with ErrDirInUse, from this process or (through an OS file lock)
	// another. On a local filesystem that holds; on a network one it is
	// best effort, and Open fails while the lock can't be taken (NFS with
	// its lock daemon down); on one that takes no locks only this
	// process's Apps are refused.
	Dir string
	// Endpoint configures the host's network endpoint (its DHT, its
	// sockets).
	Endpoint endpoint.Config
	// Seeds are DHT nodes to bootstrap from (natprobe.DefaultBootstrap
	// resolved, say); an invite's hints are tried as well when joining.
	Seeds []netip.AddrPort
	// OnEvent, if set, is told what changes (Event), one event at a time
	// and in the order the App saw them, from a goroutine of the App's own.
	// It may call into the App (to read Messages, say), but not Close.
	OnEvent func(Event)
	// Tick is how often each group's node is ticked and checked for
	// changes (5s if zero); Sync how often it syncs with every member (30s
	// if zero); Directory how often it writes its directory entry (10m if
	// zero).
	Tick, Sync, Directory time.Duration
	// CallTimeout and SessionTimeout are each node's (node.Config).
	CallTimeout, SessionTimeout time.Duration
}

func (c Config) withDefaults() Config {
	if c.Tick == 0 {
		c.Tick = 5 * time.Second
	}
	if c.Sync == 0 {
		c.Sync = 30 * time.Second
	}
	if c.Directory == 0 {
		c.Directory = 10 * time.Minute
	}
	return c
}

// App runs the groups kept in a directory on one host.
type App struct {
	cfg  Config
	host *node.Host
	ctx  context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup // run loops
	// starts counts Creates and Joins under way (starting).
	starts sync.WaitGroup
	// leaveFor, for tests, replaces leaveBound's bound, and the fallback
	// save's after a failed Leave, when set.
	leaveFor time.Duration

	// joinMu is held for the whole of a Join (a caller whose context
	// ends stops waiting for it), so joins by one link at
	// once share an identity to retry with, and none reopens another's
	// store.
	joinMu chan struct{} // a lock a caller can stop waiting for (one slot)

	mu       sync.Mutex
	groups   map[string]*Group // by ID
	closed   bool
	loadErrs []error

	// Events wait in evQueue for dispatch to hand them to OnEvent, in
	// order, outside every lock that collects them.
	evMu     sync.Mutex
	evCond   *sync.Cond
	evQueue  []Event
	evClosed bool
	evBusy   bool // dispatch is handing a batch to OnEvent
	evDone   chan struct{}

	// lock is Dir's, held from Open until Close has finished.
	lock *dirLock

	// closeDone is closed once Close has finished, closeErr its result.
	closeDone chan struct{}
	closeErr  error
}

// Open starts an App on cfg.Dir: it brings up the host, bootstraps the
// DHT, and starts every group kept there.
func Open(ctx context.Context, cfg Config) (*App, error) {
	cfg = cfg.withDefaults()
	for _, d := range []struct {
		name string
		v    time.Duration
	}{{"Tick", cfg.Tick}, {"Sync", cfg.Sync}, {"Directory", cfg.Directory},
		{"CallTimeout", cfg.CallTimeout}, {"SessionTimeout", cfg.SessionTimeout}} {
		if d.v < 0 {
			return nil, fmt.Errorf("app: Config.%s is negative (%v)", d.name, d.v)
		}
	}
	if err := mkdirDurable(filepath.Join(cfg.Dir, groupsDir)); err != nil {
		return nil, fmt.Errorf("app: opening %s: %w", cfg.Dir, err)
	}
	lock, err := lockDir(cfg.Dir)
	if err != nil {
		return nil, err
	}
	h, err := node.NewHost(cfg.Endpoint)
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("app: starting the host: %w", err)
	}
	if len(cfg.Seeds) > 0 {
		if _, err := h.Endpoint().DHT().Bootstrap(ctx, cfg.Seeds); err != nil {
			_ = h.Close()
			_ = lock.Close()
			return nil, fmt.Errorf("app: bootstrapping the DHT: %w", err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(cfg.Dir, groupsDir))
	if err != nil {
		_ = h.Close()
		_ = lock.Close()
		return nil, err
	}
	a := &App{cfg: cfg, host: h, lock: lock, groups: map[string]*Group{}, evDone: make(chan struct{}), closeDone: make(chan struct{}), joinMu: make(chan struct{}, 1)}
	a.evCond = sync.NewCond(&a.evMu)
	go a.dispatch()
	a.ctx, a.stop = context.WithCancel(context.Background())
	for _, e := range entries {
		dir := filepath.Join(cfg.Dir, groupsDir, e.Name())
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, stateFile)); errors.Is(err, os.ErrNotExist) {
			// A create or join that never finished: nothing to run. Its
			// identity is kept (a join may have gone through), and reported.
			if _, ierr := os.Stat(filepath.Join(dir, identityFile)); ierr == nil {
				a.loadErrs = append(a.loadErrs, fmt.Errorf("app: group %s: %w", e.Name(), ErrUnfinished))
			}
			continue
		}
		g, err := a.load(ctx, dir)
		if err != nil {
			// One group that won't load doesn't keep the rest from running.
			a.loadErrs = append(a.loadErrs, fmt.Errorf("app: loading group %s: %w", e.Name(), err))
			continue
		}
		if err := a.add(g); err != nil {
			_ = a.detach(g.n, g.ref) // a second membership of a group already running: kept on disk as it is, not run
			a.loadErrs = append(a.loadErrs, err)
		}
	}
	return a, nil
}

// Role is what this device's DHT node does for its overlay: read-only,
// trying routing, or routing (endpoint.Config.Promote).
func (a *App) Role() endpoint.Role { return a.host.Endpoint().Role() }

// PortMapping is the port the router forwards to this device's DHT socket
// (endpoint.Config.PortMap), if one is held.
func (a *App) PortMapping() (portmap.Mapping, bool) { return a.host.Endpoint().PortMapping() }

// LoadErrors lists the groups Open couldn't start, and why: their state is
// kept, for a later Open to try again.
func (a *App) LoadErrors() []error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.loadErrs)
}

// Create founds a group named name, with this device as its owner.
func (a *App) Create(ctx context.Context, name string) (*Group, error) {
	ctx, done, err := a.starting(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	me, err := keys.NewIdentity(rand.Reader)
	if err != nil {
		return nil, err
	}
	r, err := roster.Found(me, name, 1)
	if err != nil {
		return nil, err
	}
	logs, err := newLogs(r)
	if err != nil {
		return nil, err
	}
	dir := a.dirFor(me)
	store, err := openGroupDir(dir, me)
	if err != nil {
		return nil, err
	}
	ref := &groupRef{dir: dir}
	cfg := a.nodeConfig(dir, store, ref)
	cfg.Me, cfg.Roster, cfg.Logs = me, r, logs
	cfg.Group = r.Keyring(me).Secrets[r.Group()]
	n, err := a.host.Join(ctx, cfg)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return a.started(ctx, dir, me, n, ref, false)
}

// started saves a group just created or joined and runs it; if it can't
// be saved, or the App is closing, the group is taken off the host and its
// directory removed, unless keep: a join's identity may be a member now,
// and only it can join again by the same invite.
func (a *App) started(ctx context.Context, dir string, me *keys.Identity, n *node.Node, ref *groupRef, keep bool) (*Group, error) {
	g := a.newGroup(dir, me, n, ref)
	err := g.save(ctx)
	if err == nil {
		err = a.add(g)
	}
	if err != nil {
		stranded := a.detach(n, ref)
		if !stranded && (!keep || errors.Is(err, ErrAlreadyMember)) { // a stranded node still runs on it: kept
			_ = os.RemoveAll(dir) // a second membership isn't run: the first stays
		}
		return nil, err
	}
	return g, nil
}

// Join joins the group an invite link is for, as a new member named name.
//
// A join that fails may still have gone through (the admin added this
// device, spending a use, and its answer was lost), so its identity is
// kept: calling Join again with the same link joins as the same member,
// which the admin admits again, rather than as a new one the spent invite
// might refuse. Open reports such a directory as ErrUnfinished.
func (a *App) Join(ctx context.Context, link, name string) (*Group, error) {
	iv, err := join.ParseLink(link)
	if err != nil {
		return nil, err
	}
	ctx, done, err := a.starting(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	// One join at a time, start to finish: an overlapping one could pick
	// this one's identity to retry with, and reopening its store would
	// clear the staging files of a share it started meanwhile.
	select {
	case a.joinMu <- struct{}{}: // free: taken, whatever ctx says (select would pick at random)
	default:
		select {
		case a.joinMu <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err() // another Join holds it: this caller stops waiting
		}
	}
	defer func() { <-a.joinMu }()
	me, dir, err := a.joinIdentity(iv)
	var store *content.DirStore
	if err == nil {
		store, err = openGroupDir(dir, me)
	}
	if err == nil {
		err = writeAtomic(filepath.Join(dir, joinFile), iv.Key[:])
	}
	if err != nil {
		return nil, err
	}
	ref := &groupRef{dir: dir}
	n, err := a.host.JoinByInvite(ctx, iv, me, name, a.nodeConfig(dir, store, ref))
	if err != nil {
		return nil, err
	}
	return a.started(ctx, dir, me, n, ref, true)
}

// joinIdentity is the identity to join by invite iv with: the one an
// earlier join by it left unfinished, or a new one.
func (a *App) joinIdentity(iv join.Invite) (*keys.Identity, string, error) {
	root := filepath.Join(a.cfg.Dir, groupsDir)
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, "", err
	}
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, stateFile)); !errors.Is(err, os.ErrNotExist) {
			continue // finished (or unreadable): not a join to retry
		}
		key, err := os.ReadFile(filepath.Join(dir, joinFile))
		if err != nil || string(key) != string(iv.Key[:]) {
			continue
		}
		seed, err := os.ReadFile(filepath.Join(dir, identityFile))
		if err != nil || len(seed) != 32 {
			continue
		}
		me := keys.IdentityFromSeed([32]byte(seed))
		if a.dirFor(me) == dir {
			return me, dir, nil
		}
	}
	me, err := keys.NewIdentity(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	return me, a.dirFor(me), nil
}

// Groups lists the groups the App runs.
func (a *App) Groups() []*Group {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*Group, 0, len(a.groups))
	for _, g := range a.groups {
		out = append(out, g)
	}
	return out
}

// Group returns the group with ID id, or nil.
func (a *App) Group(id string) *Group {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.groups[id]
}

// Close stops every group, saving its state, and the host.
//
// Every call returns once the groups are saved and the host is down, a
// second or concurrent one too, with the first's result.
func (a *App) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		<-a.closeDone
		return a.closeErr
	}
	a.closed = true
	a.mu.Unlock()
	a.closeErr = a.closeAll()
	close(a.closeDone)
	return a.closeErr
}

func (a *App) closeAll() error {
	a.stop()        // cancels what starting began, and every run loop
	a.starts.Wait() // a Create or Join under way ends (ErrClosed) before groups are saved
	a.wg.Wait()
	a.drainFor(drainWait) // callbacks for what's queued still find the groups running
	// All at once: each may wait a session's bound to leave, and an app
	// suspended by its OS may not get many of those.
	groups := a.Groups()
	errs := make([]error, len(groups), len(groups)+1)
	var down sync.WaitGroup
	for i, g := range groups {
		down.Add(1)
		go func() {
			defer down.Done()
			errs[i] = g.shutdown()
		}()
	}
	down.Wait()
	errs = append(errs, a.host.Close())
	a.evMu.Lock()
	a.evClosed = true
	a.evCond.Broadcast()
	a.evMu.Unlock()
	<-a.evDone                          // every event out before Close returns
	errs = append(errs, a.lock.Close()) // last: everything is saved, and another App may open Dir
	return errors.Join(errs...)
}

// leaveBound is how long a group's Leave may wait at Close: a session
// under way ends within SessionTimeout plus its admission (CallTimeout),
// each at node's default when unset.
func (a *App) leaveBound() time.Duration {
	if a.leaveFor > 0 {
		return a.leaveFor
	}
	sess, call := a.cfg.SessionTimeout, a.cfg.CallTimeout
	if sess == 0 {
		sess = node.DefaultSessionTimeout
	}
	if call == 0 {
		call = node.DefaultCallTimeout
	}
	return sess + call + 5*time.Second
}

// detach takes a membership the App won't run off the host, within
// leaveBound whatever the caller's context, and closes its fence, so it
// writes nothing more to its directory even if it couldn't leave (its
// node then runs on until the host closes, stray).
// It reports whether the node couldn't leave.
func (a *App) detach(n *node.Node, ref *groupRef) (stranded bool) {
	ctx, cancel := context.WithTimeout(context.Background(), a.leaveBound())
	defer cancel()
	err := n.Leave(ctx)
	stranded = err != nil && !errors.Is(err, node.ErrLeft)
	ref.fence.close(stranded)
	return stranded
}

// starting counts in a Create or Join, unless the App is closing, with
// ctx ended too when it closes; done counts it out. Close waits for every
// one under way, so none ends (and cleans up its directory) after Close
// returns, when a later Open may run the group.
func (a *App) starting(ctx context.Context) (context.Context, func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, nil, ErrClosed
	}
	a.starts.Add(1)
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(a.ctx, cancel)
	return ctx, func() { stop(); cancel(); a.starts.Done() }, nil
}

// add runs g, unless the App is closing.
func (a *App) add(g *Group) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	if a.groups[g.ID()] != nil {
		return fmt.Errorf("%w: %s", ErrAlreadyMember, g.ID())
	}
	a.groups[g.ID()] = g
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		g.run(a.ctx)
	}()
	return nil
}

// ErrUnfinished means a group's directory holds an identity but no
// state: a create or join stopped before it was saved. A join's is used
// again by Join with the same link; the app may remove others.
var ErrUnfinished = errors.New("app: group never finished being created or joined")

// ErrAlreadyMember means a group was refused because the App already
// runs it under another member key: joining a group it's in, by another
// invite, say. The App runs one membership per group.
var ErrAlreadyMember = errors.New("app: already a member of the group")

// ErrClosed means the App was closed.
var ErrClosed = errors.New("app: closed")

// ErrDirInUse means another App has Dir open, in this process or, where
// Dir's OS file lock holds, another (Config.Dir).
var ErrDirInUse = errors.New("app: another App has the directory open")

// dirFor is the directory a membership's state is kept in: named by this
// device's member key for the group, which a joiner knows before it learns
// the group's ID.
func (a *App) dirFor(me *keys.Identity) string {
	pub := me.Public()
	return filepath.Join(a.cfg.Dir, groupsDir, hex.EncodeToString(pub[:]))
}

// nodeConfig is a node's configuration for the group kept in dir, with
// its content in store and its invites saved beside it.
func (a *App) nodeConfig(dir string, store content.Store, ref *groupRef) node.Config {
	return node.Config{CallTimeout: a.cfg.CallTimeout, SessionTimeout: a.cfg.SessionTimeout,
		Store: ref.guard(store), Invites: &inviteStore{dir: filepath.Join(dir, invitesDir), fence: &ref.fence},
		Wrote: ref.wrote}
}

// fence admits a group's writes to its directory until the group closes,
// and makes closing wait for those under way: each writer holds it (read)
// across both the check and its filesystem operation, never across a wait
// for the network or a caller's reader, and close takes it (write) to set
// the flags. So once Close returns, nothing an earlier call began can
// still write in a directory a newer App may own, but for one delete: a
// Share cut short by a normal close removing the blob it sealed and never
// announced (guardedStore), which nobody else holds.
type fence struct {
	mu sync.RWMutex
	// closed: the group's last save is done; nothing more is written or
	// deleted (blobs are named by their content, so a late delete could
	// take one a newer App holds; see guardedStore for the one exception).
	// stray: it couldn't leave (Group.strand), so its node runs on until
	// the host closes.
	closed, stray bool
}

// write runs op unless the group is closed.
func (f *fence) write(op func() error) error {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed {
		return ErrClosed
	}
	return op()
}

// close marks the group closed (and stray, if it couldn't leave), once
// every write under way is done.
func (f *fence) close(stray bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.stray = f.stray || stray
}

// writeOrLeft runs op unless the group is closed and stranded: op may
// run after a normal close (the group left, its node signs and evicts
// nothing more), checked and run under one hold.
func (f *fence) writeOrLeft(op func() error) error {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed && f.stray {
		return ErrClosed
	}
	return op()
}

func (f *fence) isStray() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.stray
}

// guardedStore is a group's content store whose changes pass its fence:
// a Share still sealing, a peer's piece landing late, or a node stranded
// on the host writes nothing once the group's last save is done. Blobs
// are named by their content, so a late delete could take one a newer
// App holds: deletes are fenced too, with one exception. Once a group has
// left (a normal close), a blob this store sealed that no announcement
// named may still be deleted: nothing can announce it any more and nobody
// else holds it (its key is random), so a Share cut short by Close still
// removes what it sealed. A stranded group leaves such a blob.
type guardedStore struct {
	content.Store
	fence *fence

	mu     sync.Mutex
	sealed map[content.ID]bool // sealed here, not yet announced
}

func (s *guardedStore) Create() (content.BlobWriter, error) {
	var w content.BlobWriter
	err := s.fence.write(func() error {
		var err error
		w, err = s.Store.Create()
		return err
	})
	if err != nil {
		return nil, err
	}
	return &guardedWriter{BlobWriter: w, s: s}, nil
}

func (s *guardedStore) Put(b content.Blob, i uint32, piece []byte, proof []content.Hash) error {
	return s.fence.write(func() error { return s.Store.Put(b, i, piece, proof) })
}

func (s *guardedStore) Delete(id content.ID) error {
	s.mu.Lock()
	own := s.sealed[id]
	s.mu.Unlock()
	op := func() error { return s.Store.Delete(id) }
	var err error
	if own {
		// Sealed here: once the group has left, nothing can announce it and
		// nobody else holds it (its key is random). A stranded group's node
		// runs on, so its deletes stay fenced (the blob is left). Checked
		// again under the fence: announced since, it's fenced as any other.
		err = s.fence.writeOrLeft(func() error {
			s.mu.Lock()
			still := s.sealed[id]
			s.mu.Unlock()
			if !still && s.fence.closed {
				return ErrClosed
			}
			return op()
		})
	} else {
		err = s.fence.write(op)
	}
	if err == nil {
		s.announced(id) // gone: no longer ours to track
	}
	return err
}

// announced records that blob id, sealed here, is announced: a delete of
// it is fenced from then on, as any other.
func (s *guardedStore) announced(id content.ID) {
	s.mu.Lock()
	delete(s.sealed, id)
	s.mu.Unlock()
}

type guardedWriter struct {
	content.BlobWriter
	s *guardedStore
}

func (w *guardedWriter) Put(i uint32, piece []byte) error {
	return w.s.fence.write(func() error { return w.BlobWriter.Put(i, piece) })
}

func (w *guardedWriter) Commit(b content.Blob) error {
	err := w.s.fence.write(func() error { return w.BlobWriter.Commit(b) })
	if err == nil {
		w.s.mu.Lock()
		if w.s.sealed == nil {
			w.s.sealed = map[content.ID]bool{}
		}
		w.s.sealed[b.ID] = true
		w.s.mu.Unlock()
	}
	return err
}

// Abort is not fenced: the staging files are this writer's alone.

// groupRef is the Group a node's Config.Wrote saves, set once the Group
// exists. The node starts first, and may append posts held before a
// restart (Config.Held) while it does: those are saved to dir directly,
// with the restore flag the node started with (only EndRestore, on the
// running node, changes it).
type groupRef struct {
	g         atomic.Pointer[Group]
	dir       string
	restoring bool
	// fence admits the group's writes to dir (its state file, invite
	// receipts, content) until shutdown closes it.
	fence fence
	store *guardedStore // the node's content store, once guard made it
}

// guard wraps store in the group's fence.
func (r *groupRef) guard(store content.Store) *guardedStore {
	r.store = &guardedStore{Store: store, fence: &r.fence}
	return r.store
}

func (r *groupRef) wrote(ro *roster.Roster, logs *memberlog.Set, held []node.Held) error {
	// Refused once closed (a newer App may own dir), the node signs
	// nothing more (node.ErrUnsaved).
	return r.fence.write(func() error {
		if g := r.g.Load(); g != nil {
			return g.writeFile(ro, logs, held)
		}
		s, err := takeSnapshot(ro, logs, held, r.restoring)
		if err != nil {
			return err
		}
		return s.write(r.dir)
	})
}

// emit queues events for OnEvent, after any queued before.
func (a *App) emit(events ...Event) {
	if a.cfg.OnEvent == nil || len(events) == 0 {
		return
	}
	a.evMu.Lock()
	a.evQueue = append(a.evQueue, events...)
	a.evCond.Broadcast() // dispatch, and drain's waiters
	a.evMu.Unlock()
}

// drainWait bounds how long Close lets queued callbacks run against
// running groups: one blocked on a group operation that only shutdown ends
// (a Fetch with no deadline, say) would otherwise hold Close forever.
// Callbacks still running after it see the groups leave; Close returns
// once they have all returned (evDone).
var drainWait = 5 * time.Second

// drainFor drains for at most d.
func (a *App) drainFor(d time.Duration) {
	done := make(chan struct{})
	go func() {
		a.drain() // ends once the queue empties, after shutdown if not before
		close(done)
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

// drain waits until every queued event has been handed to OnEvent and
// returned. Events a callback causes meanwhile are waited for too.
func (a *App) drain() {
	if a.cfg.OnEvent == nil {
		return
	}
	a.evMu.Lock()
	defer a.evMu.Unlock()
	for len(a.evQueue) > 0 || a.evBusy {
		a.evCond.Wait()
	}
}

// dispatch hands queued events to OnEvent, in order, until the App closes
// and the queue is empty.
func (a *App) dispatch() {
	defer close(a.evDone)
	for {
		a.evMu.Lock()
		for len(a.evQueue) == 0 && !a.evClosed {
			a.evCond.Wait()
		}
		batch := a.evQueue
		a.evQueue = nil
		closed := a.evClosed
		a.evBusy = len(batch) > 0
		a.evMu.Unlock()
		for _, e := range batch {
			a.cfg.OnEvent(e)
		}
		a.evMu.Lock()
		a.evBusy = false
		a.evCond.Broadcast()
		a.evMu.Unlock()
		if closed && len(batch) == 0 {
			return
		}
	}
}
