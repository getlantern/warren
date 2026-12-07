// Package node is a group member's runtime (docs/groups-design.md,
// *Sessions*, *Discovery*): a Host owns the warren endpoint, and each group
// it joins is a Node that listens under its member's rendezvous keys,
// admits callers the roster lets in, calls members, runs group/session
// over hysteria2 on each connection, moves blobs' pieces with members over
// content streams (group/transfer), keeps when it last reached each
// member, and publishes its liveness to the group directory.
package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/directory"
	"github.com/getlantern/warren/group/join"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
	"github.com/getlantern/warren/group/session"
	"github.com/getlantern/warren/group/transfer"
	"github.com/getlantern/warren/transport/hy2"
)

// streamName is the hysteria2 destination a session stream asks for.
const streamName = "warren-group:1"

// contentStreamName is the hysteria2 destination of a stream carrying
// blobs' pieces (group/transfer). It needs no session: the connection's
// verified caller key, a member's rendezvous key, says who's at the other
// end.
const contentStreamName = "warren-content:1"

// maxStreams caps the streams a caller may have open at once on a served
// connection: its session tries (busyTries) and a content stream, with
// room for ones closing. The connection can live as long as a content
// stream does, so without it a member could open streams it never
// finishes asking on, each held below the stream handler.
const maxStreams = 8

// serveOptions are the transport options for serving a caller: one caller,
// one QUIC connection, a few streams. Member and invite sessions both use
// them, since an invite caller is unverified until its join request.
func serveOptions(secret []byte) hy2.Options {
	opts := hy2.FromSecret(secret, hy2.ObfsUTP)
	opts.MaxStreams, opts.SingleConn = maxStreams, true
	return opts
}

// errContentRefused means a content stream wasn't taken: its member has
// left the roster, the group the host, or the stream kept with it
// outranks this one (Node.addContent).
var errContentRefused = errors.New("node: content stream refused")

// errContentOpen means openContent found a content stream with the member
// kept already.
var errContentOpen = errors.New("node: a content stream with the member is open")

// Grace is how long after a node first sees the group secret replaced (a
// remove or rekey) it keeps listening under, and admitting members' keys
// from, the superseded secret: a member that missed the change reaches it
// there and gets the change by gossip (docs/groups-design.md, *Removal*,
// step 4). Operations carry no time, so it runs from this node's own
// observation. With the listener table full, the current secret takes
// the listeners of the superseded secret whose window ends soonest: that
// secret is still admitted and called under for its window, but no longer
// listened under.
const Grace = 24 * time.Hour

// MaxQueued bounds the posts held while publishing is paused (Node.Post).
var MaxQueued = 1000

// busyTries and busyWait bound a call's tries of a busy group.
const (
	busyTries = 3
	busyWait  = 500 * time.Millisecond
)

// A caller writes preamble as soon as it opens the stream: a hysteria2
// server isn't handed a stream until its client writes, and a sync-key
// caller writes nothing of the session until it has the callee's hello.
// The callee answers go, or busy if it's in another session (see
// Node.active).
// It answers rather than just closing, since a close can be lost with the
// connection's teardown and leave the caller waiting out its session.
const (
	preamble = 'g'
	answerGo = 'y'
	busy     = 'b'
	doneMark = 'd' // after a session; see Node.linger
)

var (
	// ErrNotMember means a member the roster doesn't hold was called.
	ErrNotMember = errors.New("node: not a member")
	// ErrBusy means the group was in another session when its call
	// connected.
	ErrBusy = errors.New("node: in another session")
	// ErrClosed means the host was closed.
	ErrClosed = errors.New("node: host closed")
	// ErrJoined means the host has already joined the group as that
	// member: the two would listen under the same keys.
	ErrJoined = errors.New("node: already joined")
	// ErrLeft means the node has left its host (Node.Leave).
	ErrLeft = errors.New("node: left")
	// ErrQueueFull means a post found the publish queue full (MaxQueued)
	// while publishing is paused.
	ErrQueueFull = errors.New("node: publish queue full")
	// ErrNoStore means PublishBlob found no Config.Store to seal into.
	ErrNoStore = errors.New("node: no content store")
	// ErrHeldFailed means held posts failed to append (Node.Post); the
	// error wraps why.
	ErrHeldFailed = errors.New("node: held posts failed to append")
	// ErrHidden means a post wasn't appended because this member's own log
	// holds entries that don't show: past a gap sync hasn't filled, or
	// under an epoch whose operation it doesn't hold yet, which a new entry
	// would fork against, or short of entries it once held (dropped by a
	// removal's cut that stopped counting) until sync brings them back. An
	// entry under an epoch that stopped counting (an admin's rekey racing
	// its demotion) doesn't stall it: memberlog shows it withheld, and the
	// chain goes on.
	ErrHidden = errors.New("node: own log stalled behind entries that don't show")
	// ErrRestoring means the node won't sign this yet: it was started from
	// a backup (Config.Restored), and the app hasn't ended the restore
	// (EndRestore).
	ErrRestoring = errors.New("node: restored from a backup, signing waits for EndRestore")
)

// Host owns a warren endpoint and routes its listeners and connections to
// the groups joined on it.
type Host struct {
	ep      *endpoint.Endpoint
	mu      sync.Mutex
	groups  []*Node
	ctx     context.Context // ends at Close
	cancel  context.CancelFunc
	closed  bool // under mu: no new calls
	done    chan struct{}
	serves  sync.WaitGroup // inbound connections
	calls   sync.WaitGroup // outbound calls
	serving atomic.Int32   // inbound connections being served
}

// NewHost starts an endpoint from cfg, deciding admission itself: cfg's
// AuthorizeListener is replaced (Authorize, if set, still applies first).
func NewHost(cfg endpoint.Config) (*Host, error) {
	h := &Host{done: make(chan struct{})}
	cfg.AuthorizeListener = h.authorize
	ep, err := endpoint.New(cfg)
	if err != nil {
		return nil, err
	}
	h.ep = ep
	ctx, cancel := context.WithCancelCause(context.Background())
	h.ctx, h.cancel = ctx, func() { cancel(ErrClosed) } // what the host's end cuts short says ErrClosed
	go h.accept(h.ctx)
	return h, nil
}

// Endpoint is the host's endpoint, for bootstrapping its DHT.
func (h *Host) Endpoint() *endpoint.Endpoint { return h.ep }

// Close stops every group and the endpoint, and waits for sessions in and
// out to end, so the rosters and logs are the caller's again.
func (h *Host) Close() error {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.cancel()
	err := h.ep.Close()
	<-h.done
	h.serves.Wait()
	h.calls.Wait()
	return err
}

// call registers an outbound call, which Close cancels and waits for; the
// returned context ends with ctx or the host, and done must be called.
func (h *Host) call(ctx context.Context) (context.Context, func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, nil, ErrClosed
	}
	h.calls.Add(1)
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(h.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
		h.calls.Done()
	}, nil
}

// groupFor is the group listening under key, or nil.
func (h *Host) groupFor(key keys.PublicKey) *Node {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, n := range h.groups {
		if n.ready.Load() && n.listensUnder(key) {
			return n
		}
	}
	return nil
}

// authorize admits a caller by what it called: a live invite key admits
// anyone (the join session checks them), a rendezvous key the members the
// group admits, and anything else no one, so a killed invite's listener
// left behind by a failed removal admits not even a member.
func (h *Host) authorize(listener, caller [32]byte) bool {
	n := h.groupFor(listener)
	return n != nil && (n.isInviteKey(listener) || (n.isRendezvousKey(listener) && n.admits(caller)))
}

func (h *Host) accept(ctx context.Context) {
	defer close(h.done)
	for {
		c, err := h.ep.Accept(ctx)
		if err != nil {
			return
		}
		n := h.groupFor(c.LocalKey)
		if n == nil {
			_ = c.Close()
			continue
		}
		h.serves.Add(1)
		h.serving.Add(1)
		go func() {
			defer h.serves.Done()
			defer h.serving.Add(-1)
			n.serve(ctx, c)
		}()
	}
}

// Config is one group a host joins. Once joined, its Roster and Logs are
// shared with the group's sessions: use Node.Do to reach them.
type Config struct {
	// Me is this member's identity in the group.
	Me *keys.Identity
	// Group is the group secret the node starts on. It follows the
	// roster's current secret from then on (Node.Group), keeping
	// superseded ones for Grace.
	Group keys.Secret
	// Roster is the group's membership as this member holds it, and Logs
	// the members' logs, brought up to the roster's fold
	// (memberlog.Set.Update).
	Roster *roster.Roster
	Logs   *memberlog.Set
	// Now is the clock that places the group in a period; nil means
	// time.Now.
	Now func() time.Time
	// CallTimeout bounds one attempt to reach a member, the wait between
	// tries of a busy one, and a session's admission (a caller holding an
	// admitted key, such as any holder of G with a sync key, can't hold the
	// group busy past it without proving it's a member). A connection with
	// no session and no new try for twice it is let go. Zero means 15s.
	CallTimeout time.Duration
	// SessionTimeout bounds one session; zero means a minute.
	SessionTimeout time.Duration
	// Approve decides a join or rejoin request under one of this node's
	// invites, its proofs checked; nil approves every request the invite
	// covers. It runs with the group free, so it may run alongside sessions
	// and other approvals: it must reach the roster and logs only through
	// Node.Do. It is given the session's context (bounded by
	// SessionTimeout), should return when that ends, and nothing is
	// committed once it has. A retry after a lost answer isn't put to it.
	Approve func(context.Context, join.Request) bool
	// Restored says the roster and logs come from a backup, possibly older
	// than what this member has signed since (docs/groups-design.md,
	// *Device restore*): the node signs nothing (Restoring) until the app
	// calls EndRestore, once it judges it has this member's latest roster
	// operations and log head (from the members Synced lists; a member
	// that missed them can't tell, so one sync may not be enough). Posts
	// are held, invites and joins refused, a corrective rekey waits, and
	// nothing is evicted; then it carries on, held posts first. Signing
	// anything else through Do meanwhile is the caller's to avoid.
	Restored bool
	// Invites, if set, keeps the invites this node issues, so they are
	// served again after a restart (pass them back as Issued): each is
	// saved when issued, and again before a rejoin it answers with the
	// roster alone is sent (that approval leaves no trace in the roster),
	// and deleted once the node drops it (past its join.Invite.Deadline,
	// or killed by a removal).
	Invites InviteStore
	// Wrote, if set, is called with the group held each time this member's
	// log gains an entry (a post written, or a held post appended once it
	// may be), with the posts still held: before any session can read the
	// entry, so an app can save it before a peer holds what a restart would
	// forget. The call that appended it succeeds whatever Wrote returns,
	// but after a failure the node signs no entry (ErrUnsaved, Unsaved) and
	// runs no session, either way (a peer would read the entry), until
	// Wrote succeeds: it's called again before each attempt to sign and at
	// every refresh (Tick, Do), not when a session begins, so sessions
	// resume at the first refresh after the disk recovers.
	Wrote func(r *roster.Roster, logs *memberlog.Set, held []Held) error
	// Held is posts held for publishing before a restart (TakeHeld,
	// DoHeld), oldest first: the node starts with them held, appended in
	// order once it may append, before any later post. Only memberlog.App
	// and memberlog.Blob are kinds it takes.
	Held []Held
	// Issued is invites this node issued before a restart, as Invites
	// saved them, to serve again: ones killed or past their deadline are
	// dropped (and deleted from Invites) at once.
	Issued []*join.Issued
	// Store holds blobs' pieces: those this member publishes (PublishBlob),
	// and those it fetches and serves to other members over content
	// streams. Without one, PublishBlob refuses (ErrNoStore) and content
	// streams are refused.
	Store content.Store
	// NoServe starts the node not serving pieces to other members
	// (Node.SetServing); it still fetches.
	NoServe bool
	// Rate caps what the node serves, in bytes a second across members
	// (Node.SetRate); zero is no cap.
	Rate int64
	// Budget caps what Store keeps of blobs, in bytes: past it, the least
	// recently used (fetched, read, or served) are deleted after a fetch
	// and on Tick, never one in use, nor one this member published. Zero is
	// no cap. A mirror fetches every blob its members hold that fits.
	Budget int64
	// mirrorEvery, mirrorStall and mirrorTurn, for tests, replace the
	// constants of those names when set.
	mirrorEvery, mirrorStall, mirrorTurn time.Duration
}

// DefaultCallTimeout and DefaultSessionTimeout are what Config's
// CallTimeout and SessionTimeout mean when zero.
const (
	DefaultCallTimeout    = 15 * time.Second
	DefaultSessionTimeout = time.Minute
)

func withDefaults(cfg Config) Config {
	if cfg.CallTimeout == 0 {
		cfg.CallTimeout = DefaultCallTimeout
	}
	if cfg.SessionTimeout == 0 {
		cfg.SessionTimeout = DefaultSessionTimeout
	}
	return cfg
}

// Node is one group on a host.
type Node struct {
	h   *Host
	cfg Config
	// mu holds the roster, logs and admission set; a session holds it
	// throughout, and other readers only briefly.
	mu sync.Mutex
	// active is set while a session or a Do runs: one at a time per group.
	// No session waits for another: a call in that finds one running is
	// answered busy, and a call out gives up with ErrBusy. A session that
	// waited could hold up its peer's, and two members calling each other
	// could each end up waiting on the other until the session timed out.
	active atomic.Bool
	// doWaiting counts Do calls waiting for the group; see Do.
	doWaiting atomic.Int32
	// left is set by Leave, under the group: no session or Do begins after.
	left atomic.Bool

	lmu       sync.Mutex
	listening map[listenKey]keys.Signer  // the rendezvous keys listened under
	invites   map[keys.PublicKey]*invite // by invite key
	// encoded is the roster as join answers send it, shared by those
	// prepared from the same roster; it keeps the last one's until the
	// roster changes.
	encoded join.Encoded
	// joining is the member keys a join session is under way for, past
	// its proofs: one at a time each, so stalled sessions, each holding an
	// encoded roster, are bounded by the keys that can pass them (amu).
	amu     sync.Mutex
	joining map[keys.PublicKey]bool
	admit   atomic.Pointer[map[keys.PublicKey]bool]
	// roles is the roster's members as of the last refresh, read without
	// mu so a call or a directory write doesn't wait out a session.
	roles atomic.Pointer[rolesView]

	shards uint32 // the genesis op's, fixed for the group's life

	// ready is set once Join succeeds: until then the host routes nothing
	// to the group, so a failed join is never reached.
	ready atomic.Bool

	smu  sync.Mutex
	seen map[keys.PublicKey]sighting // member → last session with it

	// gmu holds the group secrets: the current one and those superseded
	// within Grace. It is taken last, under mu or lmu.
	gmu        sync.Mutex
	current    keys.Secret
	superseded []supersededSecret
	// seenKeys is, per counting key-making operation the node has seen,
	// until when its secret is kept once superseded: Grace from when the
	// node first saw the operation, whether or not it held the secret then.
	// The roster's history at the first refresh is past its window, so a
	// secret delivered late (even a hand-made deliver of an old one) never
	// starts one. nil until the first refresh. mu held.
	seenKeys map[roster.ID]time.Time
	// rekeyed is set when refresh moves to a new secret, so whoever ends
	// the session or Do rotates the listeners onto it; inviteKilled when it
	// finds an invite this node serves killed by a removal, so they drop it.
	rekeyed      atomic.Bool
	inviteKilled atomic.Bool

	// paused is set while the roster calls for a corrective rekey
	// (roster.NeedsRekey): the current keys have reached a key that isn't
	// a member, so the node publishes nothing until the rekey lands.
	paused atomic.Bool
	// restoring: started from a backup (Config.Restored), and the app
	// hasn't ended it (EndRestore): the node signs nothing. synced is the
	// members a session completed with meanwhile (smu).
	restoring atomic.Bool
	synced    map[keys.PublicKey]bool
	// queue is the posts held while paused, in order. flushErr is the last
	// flush's failure, nil once one succeeds. mu held.
	queue    []*heldPost
	flushErr error
	// unsaved is why Config.Wrote last failed, nil once it succeeds: no
	// entry is signed meanwhile. mu held.
	unsaved error
	// unsavedNow mirrors unsaved (setUnsaved writes both) for Unsaved,
	// which mustn't wait for the group (an app holding Do across Close
	// would hold Unsaved's caller).
	unsavedNow atomic.Pointer[error]
	// logsAt is the roster's size (it only grows) when Post or a flush
	// last gave the logs its fold, so an unchanged roster isn't applied
	// again: Set.Update re-walks every log. mu held.
	logsAt int

	// hub moves blobs' pieces over content streams; nil without a Store.
	hub     *transfer.Hub
	fetcher fetcher // fetches running, and the content streams kept for them
	usage   usage   // blobs' last use, and those in use, for Config.Budget
	// life ends when the group leaves the host, or the host closes: fetches
	// and their dialing end with it.
	life    context.Context
	endLife context.CancelFunc
	// byRendezvous is, as of the last refresh, the member each admitted
	// rendezvous key belongs to (sync keys name no member): who a content
	// stream's caller is.
	byRendezvous atomic.Pointer[map[keys.PublicKey]keys.PublicKey]
	// contents is the content stream kept with each member, either way:
	// closed when the member leaves the roster, or the group the host
	// (contentDone, after which none is kept).
	cmu         sync.Mutex
	contents    map[keys.PublicKey]*contentSlot
	contentDone bool
	// draining is the streams dropped (their member left the roster, or a
	// roster wouldn't fold) whose hub sessions may not have ended: a
	// member's next stream waits for its one before reaching the hub.
	draining map[keys.PublicKey]*contentSlot
}

// contentSlot is a member's content stream.
type contentSlot struct {
	c io.Closer
	// rank orders streams alike at both ends: its connection's secret,
	// which both hold.
	rank []byte
	done chan struct{} // closed once its content call returns
}

// sighting is a session with a member: when, and under which group secret.
type sighting struct {
	at time.Time
	g  keys.Secret
}

// listenKey is a rendezvous listener's secret and period.
type listenKey struct {
	g keys.Secret
	q uint64
}

type supersededSecret struct {
	g     keys.Secret
	until time.Time
	// ranOn is set for a secret the node ran on itself, kept for Grace
	// whatever becomes of its operation (members may still be on it). The
	// rest come from the roster each refresh, and go when their operation
	// stops counting.
	ranOn bool
}

// Group is the group secret the node runs on now: the roster's current one
// once its keyring holds it.
func (n *Node) Group() keys.Secret {
	n.gmu.Lock()
	defer n.gmu.Unlock()
	return n.current
}

// secrets is the current group secret, then those superseded within Grace
// at now, by when their window ends, latest first: the last is the one a
// full listener table gives up first.
func (n *Node) secrets(now time.Time) []keys.Secret {
	n.gmu.Lock()
	live := make([]supersededSecret, 0, len(n.superseded))
	for _, s := range n.superseded {
		if now.Before(s.until) {
			live = append(live, s)
		}
	}
	out := []keys.Secret{n.current}
	n.gmu.Unlock()
	slices.SortStableFunc(live, func(a, b supersededSecret) int { return b.until.Compare(a.until) })
	for _, s := range live {
		out = append(out, s.g)
	}
	return out
}

// follow moves n to g if it isn't on it already, keeping the secret it
// leaves for Grace, and replaces the secrets kept from the roster with
// cands (superseded secrets of counting operations, with their own
// deadlines). It reports whether the secrets n listens under changed.
func (n *Node) follow(g keys.Secret, cands []supersededSecret, now time.Time) bool {
	n.gmu.Lock()
	defer n.gmu.Unlock()
	before := map[keys.Secret]bool{n.current: true}
	for _, s := range n.superseded {
		if now.Before(s.until) {
			before[s.g] = true
		}
	}
	var kept []supersededSecret
	has := func(x keys.Secret) bool {
		return slices.ContainsFunc(kept, func(s supersededSecret) bool { return s.g == x })
	}
	for _, s := range n.superseded {
		if s.ranOn && now.Before(s.until) && s.g != g {
			kept = append(kept, s)
		}
	}
	if g != n.current && !has(n.current) {
		kept = append(kept, supersededSecret{g: n.current, until: now.Add(Grace), ranOn: true})
	}
	for _, c := range cands {
		if c.g != g && now.Before(c.until) && !has(c.g) {
			kept = append(kept, c)
		}
	}
	n.superseded, n.current = kept, g
	after := map[keys.Secret]bool{g: true}
	for _, s := range kept {
		after[s.g] = true
	}
	return !maps.Equal(before, after)
}

// InviteStore keeps the invites a node issued (Config.Invites). Save
// replaces what it holds for the invite (join.Issued.MarshalBinary encodes
// it); Delete forgets it. The node calls them holding its locks: they must
// not call back into it.
type InviteStore interface {
	Save(*join.Issued) error
	Delete(invite keys.PublicKey) error
}

// Join listens for cfg's group on the host under this and the next
// period's rendezvous keys, and for cfg.Issued's invites.
func (h *Host) Join(ctx context.Context, cfg Config) (*Node, error) {
	cfg = withDefaults(cfg)
	n := &Node{h: h, cfg: cfg, listening: map[listenKey]keys.Signer{}, invites: map[keys.PublicKey]*invite{},
		seen: map[keys.PublicKey]sighting{}, shards: cfg.Roster.Op(cfg.Roster.Group()).Shards, current: cfg.Group,
		contents: map[keys.PublicKey]*contentSlot{}, draining: map[keys.PublicKey]*contentSlot{}}
	n.restoring.Store(cfg.Restored) // before anything here signs: see Config.Restored
	// Queued once the node is listening (after its first tick), so a Join
	// that fails appends none of them to the caller's Logs.
	var held []*heldPost
	for _, p := range cfg.Held {
		if p.Kind != memberlog.App && p.Kind != memberlog.Blob {
			return nil, fmt.Errorf("%w %d", ErrNoSuchKind, p.Kind)
		}
		held = append(held, &heldPost{kind: p.Kind, body: append([]byte(nil), p.Body...)})
	}
	n.cfg.Held = nil // copied: the caller's buffers aren't kept
	n.synced = map[keys.PublicKey]bool{}
	life, end := context.WithCancelCause(h.ctx)
	n.life, n.endLife = life, func() { end(ErrLeft) } // what's cut short by it says ErrLeft (lived)
	if cfg.Store != nil {
		n.hub = transfer.New(transfer.Config{Store: cfg.Store, NoServe: cfg.NoServe, Rate: cfg.Rate, Served: n.used})
	}
	// Registered before the first refresh: a duplicate is refused before
	// it touches anything. Not ready until Join ends, so nothing is routed
	// to it.
	h.mu.Lock()
	for _, g := range h.groups {
		if g.cfg.Roster.Group() == cfg.Roster.Group() && g.cfg.Me.Public() == cfg.Me.Public() {
			h.mu.Unlock()
			n.endLife()
			return nil, ErrJoined
		}
	}
	h.groups = append(h.groups, n)
	h.mu.Unlock()
	n.mu.Lock()
	n.refresh()
	n.mu.Unlock()
	// A failed corrective rekey doesn't fail the join: the node stays
	// Paused, and the next Tick tries again.
	if _, err := n.tick(ctx); err != nil {
		n.leave()
		return nil, err
	}
	if len(held) > 0 {
		n.mu.Lock()
		n.queue = append(held, n.queue...) // first, in order: nothing posted through n yet
		n.refresh()                        // appends them, if it may
		n.mu.Unlock()
	}
	n.restoreInvites(ctx)
	n.ready.Store(true)
	if n.hub != nil {
		go n.mirror() // does nothing unless this member is a mirror
	}
	return n, nil
}

// leave takes n off the host and drops its listeners, invites' included.
func (n *Node) leave() {
	n.h.mu.Lock()
	for i, g := range n.h.groups {
		if g == n {
			n.h.groups = append(n.h.groups[:i], n.h.groups[i+1:]...)
			break
		}
	}
	n.h.mu.Unlock()
	if n.endLife != nil {
		n.endLife()
	}
	n.closeContent()
	n.lmu.Lock()
	defer n.lmu.Unlock()
	for q, s := range n.listening {
		_ = n.h.ep.RemoveListener(context.Background(), s.Public())
		delete(n.listening, q)
	}
	for k, iv := range n.invites {
		for _, s := range iv.listening {
			_ = n.h.ep.RemoveListener(context.Background(), s.Public())
		}
		delete(n.invites, k)
	}
}

// restoreInvites takes cfg.Issued's invites back once the group runs:
// killed if the roster no longer counts them, and listened for at best, as
// an issued invite is (a listener that fails, in a full table say, is
// retried at Tick), so restoring them can't fail the join. The rotation
// drops a killed one, and one past its deadline.
func (n *Node) restoreInvites(ctx context.Context) {
	if len(n.cfg.Issued) == 0 {
		return
	}
	// Not cancelled with ctx: an invite not taken back now never is.
	_ = n.Do(context.WithoutCancel(ctx), func(r *roster.Roster, _ *memberlog.Set) error {
		f, err := r.Fold()
		n.lmu.Lock()
		for _, is := range n.cfg.Issued {
			killed := inviteDead(f, err, is.Invite.Key)
			iv := &invite{issued: is, listening: map[uint64]keys.Signer{}, killed: killed}
			if iv.killed {
				n.inviteKilled.Store(true)
			}
			n.invites[is.Invite.Key] = iv
		}
		n.lmu.Unlock()
		_ = n.rotate(ctx) // the next Tick retries what fails
		return nil
	})
}

// inviteDead reports whether a fold (f, or its error) leaves invite unable
// to admit anyone: dead after a removal, not counted, or the roster
// unreadable (failing closed).
func inviteDead(f *roster.Result, err error, invite keys.PublicKey) bool {
	if err != nil {
		return true
	}
	s := f.Invites[invite]
	return s == nil || s.Dead
}

func (n *Node) now() time.Time {
	if n.cfg.Now != nil {
		return n.cfg.Now()
	}
	return time.Now()
}

type rolesView struct {
	roles map[keys.PublicKey]roster.Role
	err   error // the fold's, if it failed
}

// Tick brings the listeners up to the clock: this and the next period's
// rendezvous keys and invite keys, the older ones (and invites past their
// retry grace) dropped, and the admission set rebuilt.
// Run it every few minutes.
func (n *Node) Tick(ctx context.Context) error {
	cerr, err := n.tick(ctx)
	var eerr error
	if err == nil && cerr == nil {
		eerr = n.evict(ctx) // keep Store within Config.Budget
	}
	return errors.Join(cerr, err, eerr)
}

// SetServing turns serving pieces to other members on or off
// (transfer.Hub.SetServing); fetching goes on either way.
func (n *Node) SetServing(on bool) {
	if n.hub != nil {
		n.hub.SetServing(on)
	}
}

// SetRate caps what the node serves, in bytes a second across members;
// zero is no cap.
func (n *Node) SetRate(bytesPerSecond int64) {
	if n.hub != nil {
		n.hub.SetRate(bytesPerSecond)
	}
}

// tick is Tick, with the corrective rekey's error apart from the rest.
func (n *Node) tick(ctx context.Context) (cerr, err error) {
	if n.left.Load() {
		return nil, ErrLeft // the roster is the caller's again
	}
	// Before rotating, so the listeners follow a corrective rekey's secret
	// in this same Tick.
	cerr = n.correct(ctx)
	err = n.rotate(ctx)
	// After lmu is released, as the host's admission and routing take it.
	// A session holding mu refreshes when it ends, with the clock then.
	// Leave may have run meanwhile: checked again under mu, which Leave's
	// Do held, before reading the roster.
	if n.mu.TryLock() {
		if !n.left.Load() {
			n.refresh()
		}
		n.mu.Unlock()
	}
	return cerr, err
}

// rotate listens under this and the next period's rendezvous keys and
// drops the rest, keeping the previous period's for a call across the
// boundary.
func (n *Node) rotate(ctx context.Context) error {
	n.lmu.Lock()
	defer n.lmu.Unlock()
	if n.left.Load() { // Leave sets it before taking lmu to drop the listeners
		return ErrLeft
	}
	now := n.now()
	p := keys.PeriodOf(now) // under lmu, so an older Tick can't undo a newer
	live := map[keys.Secret]bool{}
	gs := n.secrets(now)
	for _, g := range gs {
		live[g] = true
	}
	// Drop first, so a full listener table doesn't keep the old keys: a
	// superseded secret past Grace, and periods out of range.
	for k, s := range n.listening {
		if !live[k.g] || k.q+1 < p || k.q > p+1 { // q > p+1: the clock went back
			if n.h.ep.RemoveListener(ctx, s.Public()) == nil { // else the next Tick retries
				delete(n.listening, k)
			}
		}
	}
	var errs []error
	for i, g := range gs {
		for _, q := range []uint64{p, p + 1} {
			k := listenKey{g, q}
			if _, ok := n.listening[k]; ok {
				continue
			}
			s := n.cfg.Me.Rendezvous(g, q)
			err := n.h.ep.AddListener(ctx, keys.CryptoSigner(s))
			// The current secret is the one every up-to-date member calls:
			// with the table full (and only then: not on a cancelled
			// context, say), it takes the listeners of the superseded
			// secret whose window ends soonest, gs being ordered so (the
			// secret stays in Grace for admission and calls).
			for j := len(gs) - 1; errors.Is(err, dht.ErrTooManyListeners) && i == 0 && j > 0; j-- {
				if n.dropListeners(ctx, gs[j]) {
					err = n.h.ep.AddListener(ctx, keys.CryptoSigner(s))
				}
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			n.listening[k] = s
		}
	}
	errs = append(errs, n.rotateInvites(ctx, p)...)
	return errors.Join(errs...)
}

// dropListeners removes the rendezvous listeners under g, reporting
// whether it removed any; lmu held.
func (n *Node) dropListeners(ctx context.Context, g keys.Secret) bool {
	dropped := false
	for k, s := range n.listening {
		if k.g == g && n.h.ep.RemoveListener(ctx, s.Public()) == nil {
			delete(n.listening, k)
			dropped = true
		}
	}
	return dropped
}

func (n *Node) listensUnder(key keys.PublicKey) bool {
	n.lmu.Lock()
	defer n.lmu.Unlock()
	for _, iv := range n.invites { // killed or not: what's still registered
		for _, s := range iv.listening {
			if s.Public() == key {
				return true
			}
		}
	}
	s, _ := n.signerFor(key)
	return s != nil
}

// signerFor is the rendezvous listener whose key is key, and its group
// secret, or nil; lmu held.
// isRendezvousKey reports whether key is one of the group's rendezvous
// keys it listens under.
func (n *Node) isRendezvousKey(key keys.PublicKey) bool {
	n.lmu.Lock()
	defer n.lmu.Unlock()
	s, _ := n.signerFor(key)
	return s != nil
}

func (n *Node) signerFor(key keys.PublicKey) (keys.Signer, keys.Secret) {
	for k, s := range n.listening {
		if s.Public() == key {
			return s, k.g
		}
	}
	return nil, keys.Secret{}
}

// refresh rebuilds the set of caller keys the listeners admit: members'
// rendezvous keys for the previous, current and next period, and the sync
// keys for calling each of ours. mu held, so a set built from an older
// roster can't replace a newer one.
func (n *Node) refresh() {
	// A roster that won't fold admits no member keys (a stale set may hold
	// a removed member), but still the sync keys, which need no roster.
	var roles map[keys.PublicKey]roster.Role
	f, err := n.cfg.Roster.Fold()
	if err == nil {
		roles = f.Roles
	}
	n.roles.Store(&rolesView{roles: roles, err: err})
	now := n.now()
	// Follow the roster's current secret once the keyring holds it (a
	// member added concurrently with a rekey may not, until a deliver), and
	// keep for Grace every secret superseded since the last refresh, an
	// intermediate one in a batch of rekeys included: a member admitted
	// while it was current may hold no other.
	if err == nil {
		k := n.cfg.Roster.Keyring(n.cfg.Me)
		first := n.seenKeys == nil
		if first {
			n.seenKeys = map[roster.ID]time.Time{}
		}
		for _, o := range f.Order {
			// Only a counting key-making operation (the kinds that commit a
			// secret): a keyring holds rejected ones' secrets too, and a
			// member could otherwise fill the listener table with secrets
			// of rekeys it had no authority to write.
			if o.CommitSecret == ([32]byte{}) || !f.Counts[o.ID()] {
				continue
			}
			if _, ok := n.seenKeys[o.ID()]; !ok {
				if first {
					n.seenKeys[o.ID()] = time.Time{} // history: its window is over
				} else {
					n.seenKeys[o.ID()] = now.Add(Grace)
				}
			}
		}
		var cands []supersededSecret
		for id, until := range n.seenKeys {
			// Still counting: an operation counted when first seen can stop
			// (a concurrent demotion of its author, say).
			if id == f.Current || !now.Before(until) || !f.Counts[id] {
				continue
			}
			if g, ok := k.Secrets[id]; ok {
				cands = append(cands, supersededSecret{g: g, until: until})
			}
		}
		// Kept even while the current secret isn't held yet (pending a
		// deliver).
		g, ok := k.Secrets[f.Current]
		if !ok {
			g = n.Group()
		}
		if n.follow(g, cands, now) {
			n.rekeyed.Store(true)
		}
	}
	// A roster that won't fold pauses publishing too: fail closed.
	n.paused.Store(err != nil || n.cfg.Roster.NeedsRekey(f))
	if !n.left.Load() {
		n.saved(n.cfg.Roster, n.cfg.Logs) // a failed Config.Wrote is retried, paused or not
	}
	if !n.paused.Load() && !n.left.Load() && !n.restoring.Load() {
		n.flush() // after Leave, held posts are the caller's (TakeHeld)
	}
	admit := map[keys.PublicKey]bool{}
	byRendezvous := map[keys.PublicKey]keys.PublicKey{}
	p := keys.PeriodOf(now)
	for _, g := range n.secrets(now) {
		for _, q := range []uint64{p - 1, p, p + 1} {
			for m := range roles {
				if m == n.cfg.Me.Public() {
					continue
				}
				if r, err := keys.Rendezvous(g, q, m); err == nil {
					admit[r] = true
					byRendezvous[r] = m
				}
			}
			ours := n.cfg.Me.Rendezvous(g, q).Public()
			admit[g.SyncKey(q, ours).Public()] = true
		}
	}
	n.admit.Store(&admit)
	n.byRendezvous.Store(&byRendezvous)
	n.dropContent(roles) // after roles is stored: see addContent
	if err == nil {
		n.lmu.Lock()
		for k, iv := range n.invites {
			// Dead after a removal, or no longer counting at all (a
			// concurrent demotion of its issuer dropped its record): it can
			// admit no one, so it's no longer listened for either.
			if s := f.Invites[k]; (s == nil || s.Dead) && !iv.killed {
				iv.killed = true
				n.inviteKilled.Store(true)
			}
		}
		n.lmu.Unlock()
	}
}

// memberBy is the member whose rendezvous key r is, if it's admitted.
func (n *Node) memberBy(r keys.PublicKey) (keys.PublicKey, bool) {
	m := n.byRendezvous.Load()
	if m == nil {
		return keys.PublicKey{}, false
	}
	member, ok := (*m)[r]
	return member, ok
}

// addContent makes slot member's content stream, unless member is no
// longer in the roster, the group has left the host, or the stream kept
// already outranks it. One it outranks is closed, and returned so the
// caller can wait for it to end. It checks the roster under cmu, which
// refresh takes (in dropContent) only after storing the roles it checks
// against: a stream either sees the new roles and is refused, or is kept
// in time to be closed.
//
// One stream per member, ordered by rank, which both ends agree on: two
// members opening streams to each other at once, or one opening two,
// otherwise could each keep a different one (transfer.Hub keeps the newest
// per peer, by its own clock) and each close the other's.
func (n *Node) addContent(member keys.PublicKey, slot *contentSlot) (prev *contentSlot, ok bool) {
	n.cmu.Lock()
	defer n.cmu.Unlock()
	if roles, err := n.view(); err != nil || roles[member] == roster.None || n.contentDone || n.left.Load() {
		return nil, false
	}
	if cur := n.contents[member]; cur != nil {
		if bytes.Compare(slot.rank, cur.rank) >= 0 {
			return nil, false
		}
		_ = cur.c.Close()
		prev = cur
	} else {
		prev = n.draining[member] // dropped, and maybe still in the hub
	}
	n.contents[member] = slot
	return prev, true
}

func (n *Node) removeContent(member keys.PublicKey, slot *contentSlot) {
	n.cmu.Lock()
	defer n.cmu.Unlock()
	if n.contents[member] == slot {
		delete(n.contents, member)
	}
	if n.draining[member] == slot {
		delete(n.draining, member)
	}
}

// closeContent closes every content stream, and records none after: the
// group has left the host.
func (n *Node) closeContent() {
	n.cmu.Lock()
	n.contentDone = true
	n.cmu.Unlock()
	n.dropContent(nil)
}

// dropContent closes the content streams of members not in roles (all of
// them, for nil).
func (n *Node) dropContent(roles map[keys.PublicKey]roster.Role) {
	n.cmu.Lock()
	defer n.cmu.Unlock()
	for m, slot := range n.contents {
		if roles[m] != roster.None {
			continue
		}
		_ = slot.c.Close()
		delete(n.contents, m)
		n.draining[m] = slot // until its content call returns
	}
}

// content runs the transfer protocol with member on stream, over a
// connection with secret rank, until either side ends it, member leaves
// the roster, or a stream that outranks it is kept instead. The hub
// serves one stream per member at a time: one this replaces is waited for.
func (n *Node) content(ctx context.Context, member keys.PublicKey, stream net.Conn, rank []byte) error {
	slot := &contentSlot{c: stream, rank: rank, done: make(chan struct{})}
	defer close(slot.done)
	prev, ok := n.addContent(member, slot)
	if !ok {
		return errContentRefused
	}
	defer n.removeContent(member, slot)
	if prev != nil {
		// Even if ctx ends: until the one this replaced is done, this slot
		// must stay, or a stream after it could reach the hub while that one
		// still might. Its stream is closed, so it's done soon.
		<-prev.done
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Still the one kept? It may have been replaced, dropped or closed by
	// Leave while it waited, and then mustn't reach the hub (or the store).
	n.cmu.Lock()
	kept := n.contents[member] == slot && !n.contentDone
	n.cmu.Unlock()
	if !kept {
		return errContentRefused
	}
	return n.hub.Serve(ctx, member, stream)
}

func (n *Node) admits(caller keys.PublicKey) bool {
	a := n.admit.Load()
	return a != nil && (*a)[caller]
}

// serve runs the session an admitted caller opens on c.
func (n *Node) serve(ctx context.Context, c *endpoint.Conn) {
	defer func() { _ = c.Close() }()
	n.lmu.Lock()
	signer, g := n.signerFor(c.LocalKey)
	issued, inviteSigner := n.inviteFor(c.LocalKey)
	n.lmu.Unlock()
	if issued != nil {
		n.serveJoin(ctx, c, issued, inviteSigner)
		return
	}
	if signer == nil {
		return
	}
	// cctx is the connection's, ended when serve returns (hysteria2 keeps
	// per-connection watchers until its context ends); ctx, bounded by
	// SessionTimeout, its session's and its tries'. Content streams run on
	// cctx: a transfer can outlast a session.
	cctx, ccancel := context.WithCancel(ctx)
	defer ccancel()
	ctx, cancel := context.WithTimeout(cctx, n.cfg.SessionTimeout)
	defer cancel()
	// The connection ends when its session does, or, with no session
	// begun, when the caller has used its tries, sends something else, or
	// goes idle: no stream for idleFor (its tries come at most CallTimeout
	// apart, and some never reach us, so a count alone can't tell). Any of
	// these waits for its content streams to end.
	done := make(chan struct{})
	var (
		streams  atomic.Int32 // tries the caller has made
		cmu      sync.Mutex   // started, finished and contents, so none undoes another
		started  bool         // a session has begun on c
		finished bool
		contents int         // content streams open
		ending   bool        // finish was called with contents open
		lastEnd  time.Time   // when a content stream last ended (or was refused)
		endBy    time.Time   // set at the first end asked for with no content: fixed then
		lingerT  *time.Timer // the one timer finishing at endBy
	)
	// Tearing the connection down loses what it hasn't sent, a stream's
	// close among them, so it waits lingerFor after a content stream ends:
	// whatever asks for the end.
	lingerFor := n.cfg.CallTimeout
	// The end is fixed when first asked for, so streams after it (each
	// refused) can't put it off.
	var finish func()
	finish = func() { // cmu held
		switch {
		case finished:
		case contents > 0:
			ending = true
		default:
			if endBy.IsZero() {
				endBy = lastEnd.Add(lingerFor)
			}
			if wait := time.Until(endBy); wait > 0 {
				if lingerT == nil {
					lingerT = time.AfterFunc(wait, func() {
						cmu.Lock()
						finish()
						cmu.Unlock()
					})
				}
				return
			}
			finished = true
			close(done)
		}
	}
	giveUp := func() { // cmu not held; a connection carrying content isn't given up
		cmu.Lock()
		defer cmu.Unlock()
		if !started && contents == 0 {
			finish()
		}
	}
	// The idle timer can fire just as a stream arrives and resets it, so
	// it checks when the last one came and re-arms if that was too recent.
	idleFor := 2 * n.cfg.CallTimeout
	var lastStream atomic.Int64 // UnixNano
	lastStream.Store(time.Now().UnixNano())
	// SessionTimeout still ends a connection with no content streams.
	stopEnd := context.AfterFunc(ctx, func() {
		cmu.Lock()
		finish()
		cmu.Unlock()
	})
	defer stopEnd()
	var idle *time.Timer
	idle = time.AfterFunc(idleFor, func() {
		if left := idleFor - time.Since(time.Unix(0, lastStream.Load())); left > 0 {
			idle.Reset(left)
			return
		}
		giveUp()
	})
	defer idle.Stop()
	// Handlers are joined before serve returns, so Host.Close waits for a
	// session to end and not just for serve.
	var (
		hmu      sync.Mutex
		returned bool
		handlers sync.WaitGroup
	)
	srv, err := hy2.Serve(cctx, c, keys.CryptoSigner(signer), serveOptions(c.Secret), func(stream net.Conn, dest string) {
		hmu.Lock()
		if returned {
			hmu.Unlock()
			_ = stream.Close()
			return
		}
		handlers.Add(1)
		hmu.Unlock()
		defer handlers.Done()
		defer stream.Close()
		lastStream.Store(time.Now().UnixNano())
		idle.Reset(idleFor)
		if dest == contentStreamName {
			// Not a try: it needs no session, only a member's key.
			member, ok := n.memberBy(c.PeerKey)
			if !ok || n.hub == nil {
				_ = stream.Close() // before the end, which waits for it to go
				cmu.Lock()
				lastEnd = time.Now()
				cmu.Unlock()
				giveUp()
				return
			}
			cmu.Lock()
			if finished || ending || !endBy.IsZero() { // ending: nothing new on it
				cmu.Unlock()
				return
			}
			contents++
			cmu.Unlock()
			idle.Stop()
			stop := context.AfterFunc(cctx, func() { _ = stream.Close() })
			err := n.content(cctx, member, stream, c.Secret)
			stop()
			_ = stream.Close()
			cmu.Lock()
			lastEnd = time.Now()
			if contents--; contents == 0 {
				if ending {
					finish() // after lingerFor
				} else {
					lastStream.Store(time.Now().UnixNano())
					idle.Reset(idleFor)
				}
			}
			cmu.Unlock()
			if errors.Is(err, errContentRefused) && streams.Load() == 0 {
				giveUp() // a refused stream earns a connection with no tries no more time
			}
			return
		}
		stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
		defer stop()
		// Each try is a stream; one session per connection.
		try := streams.Add(1)
		if dest != streamName || try > busyTries {
			giveUp() // keeps a connection whose session has started
			return
		}
		if ctx.Err() != nil { // past SessionTimeout, held open by content: no session can run
			return
		}
		var b [1]byte
		if _, err := io.ReadFull(stream, b[:]); err != nil || b[0] != preamble {
			giveUp() // not a caller of ours
			return
		}
		if !n.begin() {
			// In a session already. Hold the stream until the caller hangs
			// up, so the answer isn't lost with the teardown.
			if _, err := stream.Write([]byte{busy}); err == nil {
				_, _ = io.Copy(io.Discard, stream)
			}
			if try == busyTries { // the caller's last
				giveUp()
			}
			return
		}
		cmu.Lock()
		if started || finished {
			cmu.Unlock()
			n.end()
			return
		}
		started = true
		cmu.Unlock()
		idle.Stop()
		defer func() {
			cmu.Lock()
			finish()
			cmu.Unlock()
		}()
		if _, err := stream.Write([]byte{answerGo}); err != nil {
			n.end()
			return
		}
		if _, err := n.session(ctx, stream, c, false, g); err == nil {
			n.linger(ctx, stream)
		}
	})
	if err != nil {
		return
	}
	select {
	case <-done:
	case <-cctx.Done():
	}
	cmu.Lock()
	if lingerT != nil {
		lingerT.Stop()
	}
	cmu.Unlock()
	cancel()
	_ = srv.Close()
	hmu.Lock()
	returned = true
	hmu.Unlock()
	handlers.Wait()
}

// begin starts a session unless one is running; see active.
func (n *Node) begin() bool {
	if n.doWaiting.Load() > 0 || !n.active.CompareAndSwap(false, true) {
		return false // a session, or a Do running or waiting
	}
	if n.left.Load() {
		n.active.Store(false)
		return false
	}
	n.mu.Lock() // held otherwise only by a refresh, briefly
	if n.unsaved != nil {
		// What this member signed last isn't saved: no peer reads it until
		// it is, or a restart could forget an entry a peer holds. Not
		// retried here: a handler Host.Close waits for mustn't stall on
		// the disk. Refresh and the next signing retry it.
		n.end()
		return false
	}
	return true
}

func (n *Node) end() {
	n.mu.Unlock()
	n.active.Store(false)
}

// session runs one session on stream, begun, which it ends, and records
// the peer as reached when it ends well.
func (n *Node) session(ctx context.Context, stream net.Conn, c *endpoint.Conn, caller bool, g keys.Secret) (keys.PublicKey, error) {
	defer n.afterGroup()
	defer n.end()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	admission := time.AfterFunc(n.cfg.CallTimeout, cancel) // see CallTimeout
	defer admission.Stop()
	peer, err := session.Run(ctx, stream, session.Config{
		Me: n.cfg.Me, Group: g, Roster: n.cfg.Roster, Logs: n.cfg.Logs,
		Secret: c.Secret, Caller: caller, Local: c.LocalKey, Peer: c.PeerKey, Now: n.now(),
		Admitted: func() { admission.Stop() },
	})
	if err == nil {
		n.smu.Lock()
		n.seen[peer] = sighting{at: n.now(), g: g}
		if n.restoring.Load() {
			n.synced[peer] = true // for the app to judge the restore by (Synced)
		}
		n.smu.Unlock()
	}
	n.refresh() // even a failed session may have kept a newcomer's add chain
	return peer, err
}

// Do runs fn on the group's roster and logs, which a joined group shares
// with its sessions: change or read them only through Do. It waits for a
// running session or Do to end, or ctx; a ctx with no deadline also stops
// waiting when the node's life ends (ErrLeft once it leaves, ErrClosed
// once its host closes), so nothing holding the group holds it forever.
// It refreshes what the group admits afterwards.
func (n *Node) Do(ctx context.Context, fn func(*roster.Roster, *memberlog.Set) error) error {
	// Do claims the group as a session does, so a session finds it busy
	// rather than waiting on a callback nothing can cancel. While Do waits,
	// no new session begins, so callers can't starve it (it may be applying
	// a removal).
	// A caller with no deadline also stops waiting when the node's life
	// ends; one with a deadline (Leave, say) waits for the holder up to it.
	var ended <-chan struct{}
	if _, bounded := ctx.Deadline(); !bounded && n.life != nil {
		ended = n.life.Done()
	}
	n.doWaiting.Add(1)
	for !n.active.CompareAndSwap(false, true) {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			n.doWaiting.Add(-1)
			return ctx.Err()
		case <-ended:
			n.doWaiting.Add(-1)
			return context.Cause(n.life)
		}
	}
	n.doWaiting.Add(-1)
	if n.left.Load() {
		n.active.Store(false)
		return ErrLeft
	}
	defer n.afterGroup() // after end, so outside the group
	n.mu.Lock()
	defer n.end()
	if err := ctx.Err(); err != nil {
		return err // ended while Do waited for the group
	}
	err := fn(n.cfg.Roster, n.cfg.Logs)
	n.refresh()
	return err
}

// afterGroup, once a session or Do has ended (deferred before end, so it
// runs after it), moves the listeners onto a group secret refresh just
// moved to, and stops listening for an invite a removal just killed.
func (n *Node) afterGroup() {
	rekeyed, killed := n.rekeyed.Swap(false), n.inviteKilled.Swap(false)
	if (rekeyed || killed) && n.ready.Load() && !n.left.Load() { // Join rotates on its own
		ctx, cancel := context.WithTimeout(context.Background(), n.cfg.CallTimeout)
		defer cancel()
		_ = n.rotate(ctx) // the next Tick retries what fails
	}
}

// view is the roster's members as of the last refresh.
func (n *Node) view() (map[keys.PublicKey]roster.Role, error) {
	v := n.roles.Load()
	return v.roles, v.err
}

// linger, after a session that ended well, holds the stream until the
// peer has finished too, so this side's last frame isn't lost with the
// teardown (sync's Finished allows it to be still on its way). Each side
// writes done once its session has ended, which needs the other's last
// frame, so reading the peer's done means ours arrived. It waits no
// longer than a call.
func (n *Node) linger(ctx context.Context, stream net.Conn) {
	t := time.AfterFunc(n.cfg.CallTimeout, func() { _ = stream.Close() })
	defer t.Stop()
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	if _, err := stream.Write([]byte{doneMark}); err != nil {
		return
	}
	var b [1]byte
	_, _ = io.ReadFull(stream, b[:])
}

// Call reaches member and syncs with it: under this period's rendezvous
// key first, and if the member doesn't answer (it may not know us yet, and
// a listener stays silent to a caller it doesn't admit), under the sync
// key for calling it. A member that answers, or that isn't listening at
// all, isn't called again.
func (n *Node) Call(ctx context.Context, member keys.PublicKey) error {
	if n.left.Load() {
		return ErrLeft
	}
	ctx, finished, err := n.h.call(ctx)
	if err != nil {
		return err
	}
	defer finished()
	roles, err := n.view()
	if err != nil {
		return err
	}
	if roles[member] == roster.None {
		return ErrNotMember
	}
	now := n.now()
	p := keys.PeriodOf(now)
	var errs []error
	// The current secret first, then those superseded within Grace, for a
	// member that hasn't moved yet (it missed the change).
	for _, g := range n.secrets(now) {
		callee, err := keys.Rendezvous(g, p, member)
		if err != nil {
			return err
		}
		for _, as := range []keys.Signer{n.cfg.Me.Rendezvous(g, p), g.SyncKey(p, callee)} {
			connected, err := n.callAs(ctx, as, callee, g)
			if err == nil {
				return nil
			}
			errs = append(errs, err)
			if connected || ctx.Err() != nil {
				return errors.Join(errs...) // it answered, and the session failed
			}
			if !n.silent(ctx, err) {
				break // not listening under this secret: try the next
			}
			// Silent: it may not know us yet, so the sync key.
		}
	}
	return errors.Join(errs...)
}

// openContent opens a content stream to member and runs the transfer
// protocol on it (Node's hub: fetches ask it, and it serves what the store
// holds) until either side ends it, ctx ends, or member leaves the roster.
// It calls under this period's rendezvous key, as Call does, under the
// current secret and then those superseded within Grace; there's no sync
// key fallback, since a member that doesn't know us yet won't take the
// stream. The member keeps one stream with us, ranked by connection
// (Node.addContent): if it still holds one that died on our side unseen
// (we restarted, say), ours may be refused until QUIC's idle timeout ends
// that one. Each try is a new connection with a new rank, so a caller
// retries. A refusal looks to it like the stream's end (it returns nil or
// the stream's error): a caller still wanting the member dials again.
func (n *Node) openContent(ctx context.Context, member keys.PublicKey) error {
	if n.hub == nil {
		return ErrNoStore
	}
	if n.left.Load() {
		return ErrLeft
	}
	ctx, finished, err := n.h.call(ctx)
	if err != nil {
		return err
	}
	defer finished()
	if roles, err := n.view(); err != nil {
		return err
	} else if roles[member] == roster.None || member == n.cfg.Me.Public() {
		return ErrNotMember
	}
	n.cmu.Lock()
	open := n.contents[member] != nil
	n.cmu.Unlock()
	if open {
		return errContentOpen // a new connection would spend the member's budget for callers, to be outranked or to outrank this
	}
	now := n.now()
	p := keys.PeriodOf(now)
	var errs []error
	for _, g := range n.secrets(now) {
		callee, err := keys.Rendezvous(g, p, member)
		if err != nil {
			return err
		}
		stream, rank, closeAll, connected, err := n.dialContent(ctx, n.cfg.Me.Rendezvous(g, p), callee)
		if err == nil {
			defer closeAll()
			if err := n.content(ctx, member, stream, rank); !errors.Is(err, errContentRefused) {
				return err
			}
			return nil // refused here (a stream the member opened outranks it): as if it ended
		}
		errs = append(errs, err)
		if connected || ctx.Err() != nil {
			return errors.Join(errs...) // it answered, and the stream failed
		}
		// Not reached under this secret (it may not have moved to it yet,
		// or be silent to us under it): the next.
	}
	return errors.Join(errs...)
}

// dialContent connects to callee as as and opens a content stream, with
// its connection's secret (its rank, Node.content); release releases the
// stream and its connection. connected reports whether the callee
// answered, so an error is past the connection.
func (n *Node) dialContent(ctx context.Context, as keys.Signer, callee keys.PublicKey) (stream net.Conn, rank []byte, release func(), connected bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, n.cfg.CallTimeout)
	defer cancel()
	c, err := n.h.ep.Connect(cctx, keys.CryptoSigner(as), callee)
	if err != nil {
		return nil, nil, nil, false, err
	}
	// The client keeps its context for its life, so ctx, not the dial's.
	cl, err := hy2.Dial(ctx, c, c.Remote, c.PeerKey, hy2.FromSecret(c.Secret, hy2.ObfsUTP))
	if err != nil {
		_ = c.Close()
		return nil, nil, nil, true, err
	}
	// The handshake gets a call's time of its own, as a try's does: a slow
	// punch mustn't leave it none.
	dctx, dcancel := context.WithTimeout(ctx, n.cfg.CallTimeout)
	defer dcancel()
	stream, err = cl.DialConn(dctx, contentStreamName)
	if err != nil {
		_ = cl.Close()
		_ = c.Close()
		return nil, nil, nil, true, err
	}
	return stream, c.Secret, func() {
		_ = stream.Close()
		// The connection outlives the stream a call's time, so the stream's
		// close reaches the member: torn down at once, it's lost, and the
		// member keeps the stream (refusing our next) until QUIC's idle
		// timeout.
		var once sync.Once
		closeConn := func() {
			once.Do(func() {
				_ = cl.Close()
				_ = c.Close()
			})
		}
		stopHost := context.AfterFunc(n.h.ctx, closeConn) // the host closing: not left to the timer
		time.AfterFunc(n.cfg.CallTimeout, func() {
			closeConn()
			stopHost() // done: nothing left on the host
		})
	}, true, nil
}

// silent reports whether a failed Connect means the callee didn't answer
// (the one case a sync-key call can help): no holder delivered an answer,
// or the call ran out of time while ctx, the caller's, didn't.
func (n *Node) silent(ctx context.Context, err error) bool {
	return errors.Is(err, dht.ErrNoAnswer) || (errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil)
}

// callAs calls callee under as, reporting whether it connected: after
// that, the callee answered, and an error is the session's.
func (n *Node) callAs(ctx context.Context, as keys.Signer, callee keys.PublicKey, g keys.Secret) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, n.cfg.CallTimeout)
	defer cancel()
	c, err := n.h.ep.Connect(cctx, keys.CryptoSigner(as), callee)
	if err != nil {
		return false, err
	}
	defer func() { _ = c.Close() }()
	sctx, scancel := context.WithTimeout(ctx, n.cfg.SessionTimeout)
	defer scancel()
	cl, err := hy2.Dial(sctx, c, c.Remote, c.PeerKey, hy2.FromSecret(c.Secret, hy2.ObfsUTP))
	if err != nil {
		return true, err
	}
	defer func() { _ = cl.Close() }()
	// A busy group, ours or the callee's, is tried again on the same
	// connection after a random wait: two members calling each other at
	// once (or a ring of them) each find the other busy, and a new Connect
	// would spend the callee's per-caller budget.
	// The wait is random over a window that starts at four round trips
	// (at least busyWait), so two callers retrying at once rarely collide
	// again even on a slow path, and doubles each try, up to CallTimeout
	// (which also keeps our tries within the callee's idle bound).
	window := busyWait
	for try := 1; ; try++ {
		if try > 1 {
			select {
			case <-time.After(rand.N(window)):
			case <-sctx.Done():
				return true, sctx.Err()
			}
			window = min(2*window, n.cfg.CallTimeout)
		}
		rtt, err := n.try(sctx, cl, c, g)
		if !errors.Is(err, ErrBusy) || try == busyTries {
			return true, err
		}
		window = min(max(window, 4*rtt), n.cfg.CallTimeout)
	}
}

// try is one stream of callAs: open it (the first does the handshake, so
// before our session begins), begin our session, ask the callee, and run
// it if the callee answers go. It reports the answer's round trip, zero if
// none was asked.
func (n *Node) try(ctx context.Context, cl *hy2.Client, c *endpoint.Conn, g keys.Secret) (time.Duration, error) {
	dctx, cancel := context.WithTimeout(ctx, n.cfg.CallTimeout) // the first does the handshake
	stream, err := cl.DialConn(dctx, streamName)
	cancel()
	if err != nil {
		return 0, err
	}
	defer stream.Close() // unwritten, the callee never sees it
	if !n.begin() {
		if n.left.Load() {
			return 0, ErrLeft
		}
		return 0, ErrBusy // see active
	}
	start := time.Now()
	if err := n.answer(ctx, stream); err != nil {
		n.end()
		return time.Since(start), err
	}
	_, err = n.session(ctx, stream, c, true, g)
	rtt := time.Since(start)
	if err == nil {
		n.linger(ctx, stream)
	}
	return rtt, err
}

// answer writes the preamble and reads the callee's answer, waiting no
// longer than a call.
func (n *Node) answer(ctx context.Context, stream net.Conn) error {
	t := time.AfterFunc(n.cfg.CallTimeout, func() { _ = stream.Close() })
	defer t.Stop()
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	if _, err := stream.Write([]byte{preamble}); err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(stream, b[:]); err != nil {
		return err
	}
	switch b[0] {
	case answerGo:
		return nil
	case busy:
		return ErrBusy
	}
	return errors.New("node: bad answer")
}

// Seen is when each member was last reached in a session.
func (n *Node) Seen() map[keys.PublicKey]time.Time {
	n.smu.Lock()
	defer n.smu.Unlock()
	out := make(map[keys.PublicKey]time.Time, len(n.seen))
	for k, v := range n.seen {
		out[k] = v.at
	}
	return out
}

// SyncAll calls every other member, those reached most recently first,
// returning the errors of those it couldn't reach.
func (n *Node) SyncAll(ctx context.Context) error {
	roles, err := n.view()
	if err != nil {
		return err
	}
	seen := n.Seen()
	var members []keys.PublicKey
	for m := range roles {
		if m != n.cfg.Me.Public() {
			members = append(members, m)
		}
	}
	// Ties (members not yet reached) in a fresh random order each sweep, so
	// a few unreachable ones among them can't spend every sweep's deadline
	// ahead of the same others each time. Members reached before still come
	// first, by when.
	rand.Shuffle(len(members), func(i, j int) { members[i], members[j] = members[j], members[i] })
	slices.SortStableFunc(members, func(a, b keys.PublicKey) int { return seen[b].Compare(seen[a]) })
	var errs []error
	for _, m := range members {
		if err := n.Call(ctx, m); err != nil {
			errs = append(errs, err)
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// dir is the group's directory, on the host's DHT.
func (n *Node) dir() *directory.Directory {
	return &directory.Directory{Group: n.Group(), Shards: n.shards, Store: n.h.ep.DHT(), Now: n.now}
}

func (n *Node) members() ([]keys.PublicKey, error) {
	roles, err := n.view()
	if err != nil {
		return nil, err
	}
	var out []keys.PublicKey
	for m := range roles {
		out = append(out, m)
	}
	return out, nil
}

// Publish writes this member's liveness to the directory for the current
// period, and that of members it reached this period.
func (n *Node) Publish(ctx context.Context) error {
	members, err := n.members()
	if err != nil {
		return err
	}
	now := n.now()
	p := keys.PeriodOf(now)
	d := n.dir() // one snapshot of the secret, for the entries and the write
	g := d.Group
	entries := []directory.Entry{{Key: n.cfg.Me.Rendezvous(g, p).Public(), Seen: now}}
	n.smu.Lock()
	seen := maps.Clone(n.seen)
	n.smu.Unlock()
	for m, sg := range seen {
		// A member reached this period under this secret: one reached under
		// another may not be on this one, so it isn't published under it.
		t := sg.at
		if keys.PeriodOf(t) != p || sg.g != g {
			continue
		}
		if r, err := keys.Rendezvous(g, p, m); err == nil {
			entries = append(entries, directory.Entry{Key: r, Seen: t})
		}
	}
	return d.Write(ctx, p, members, entries)
}

// Directory reads when each member was last seen, as the directory says
// for the current period.
func (n *Node) Directory(ctx context.Context) (map[keys.PublicKey]time.Time, error) {
	members, err := n.members()
	if err != nil {
		return nil, err
	}
	return n.dir().Read(ctx, keys.PeriodOf(n.now()), members)
}
