package node

import (
	"context"
	crand "crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getlantern/warren/dht"
	"github.com/getlantern/warren/endpoint"
	"github.com/getlantern/warren/group/join"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/roster"
	"github.com/getlantern/warren/transport/hy2"
)

// memberlogSet is a log set brought up to r's fold.
func memberlogSet(t *testing.T, r *roster.Roster) *memberlog.Set {
	t.Helper()
	logs := memberlog.NewSet(r.Group())
	f, err := r.Fold()
	if err != nil {
		t.Fatal(err)
	}
	if err := logs.Update(f); err != nil {
		t.Fatal(err)
	}
	return logs
}

var joinCfg = Config{CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second}

// TestJoinByInvite: the owner issues an invite, a newcomer joins through
// it, and the newcomer then reaches the owner as a member, under its own
// rendezvous key.
func TestJoinByInvite(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	newcomer := me(40)
	iv, err := join.ParseLink(issued.Invite.Link())
	if err != nil {
		t.Fatal(err)
	}
	n, err := host(t, seed).JoinByInvite(ctx, iv, newcomer, "newcomer", joinCfg)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	roles, _ := n.view()
	if roles[newcomer.Public()] != roster.Member {
		t.Fatal("the newcomer's node doesn't hold it as a member")
	}
	eventually(t, "the newcomer's listener was never published", func() bool {
		var ok bool
		n.h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) {
			ok = len(d.HoldersFor(newcomer.Rendezvous(n.Group(), keys.PeriodOf(time.Now())).Public())) > 0
		})
		return ok
	})
	if err := n.Call(ctx, x.owner.Public()); err != nil {
		t.Fatalf("the newcomer couldn't reach the owner: %v", err)
	}
	if _, ok := owner.Seen()[newcomer.Public()]; !ok {
		eventually(t, "the owner didn't record the newcomer", func() bool {
			_, ok := owner.Seen()[newcomer.Public()]
			return ok
		})
	}
}

// TestRejoinByInvite: a member rejoins on a new host through an invite and
// gets a working node.
func TestRejoinByInvite(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := host(t, seed).Rejoin(ctx, issued.Invite, x.m1, joinCfg)
	if err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	roles, _ := n.view()
	if roles[x.m1.Public()] != roster.Member {
		t.Fatal("the rejoined node doesn't hold the member")
	}
}

// TestJoinRefusals: a wrong invite secret reaches no listener; an expired
// invite and a declined request are refused, writing nothing.
func TestJoinRefusals(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	var clock atomic.Int64 // UnixNano, read by the serving goroutine
	// Mid-period, so the step past expiry below lands in the next period
	// whenever the test runs, never two on: joiners use the real clock and
	// call this, the next and the previous period's keys.
	clock.Store(time.Now().Truncate(keys.Period).Add(keys.Period / 2).UnixNano())
	h := host(t, seed)
	c := copyRoster(t, x.r)
	var declined atomic.Bool
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	owner := x.join(t, h, x.owner, x.r)
	_ = owner.Leave(ctx) // rejoin it with a clock and Approve the test controls
	logs := owner.cfg.Logs
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: logs, Now: func() time.Time { return time.Unix(0, clock.Load()) },
		CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second,
		Approve: func(context.Context, join.Request) bool { return !declined.Load() }})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 5, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrong := issued.Invite
	wrong.Secret[0] ^= 1
	if _, err := host(t, seed).JoinByInvite(ctx, wrong, me(41), "w", joinCfg); !errors.Is(err, ErrNoListener) {
		t.Fatalf("a wrong secret: %v, want ErrNoListener", err)
	}
	declined.Store(true)
	if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, me(42), "d", joinCfg); !errors.Is(err, join.ErrNotApproved) {
		t.Fatalf("declined: %v, want ErrNotApproved", err)
	}
	declined.Store(false)
	clock.Add(int64(time.Hour + time.Minute)) // expired, within the retry grace: still listening
	if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, me(43), "e", joinCfg); !errors.Is(err, join.ErrInviteUnusable) {
		t.Fatalf("expired: %v, want ErrInviteUnusable", err)
	}
	var added int
	if err := o.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		f, _ := r.Fold()
		for _, k := range []*keys.Identity{me(41), me(42), me(43)} {
			if f.Roles[k.Public()] != roster.None {
				added++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if added != 0 {
		t.Fatal("a refused joiner was added")
	}
}

// TestInviteListenerRotates: an invite is listened for under this and the
// next period's blinded keys, rotates with the clock, and is dropped past
// its retry grace.
func TestInviteListenerRotates(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	now := time.Now()
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := n.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := keys.PeriodOf(now)
	key := func(q uint64) keys.PublicKey { k, _ := issued.Invite.Listener(q); return k }
	if !n.listensUnder(key(p)) || !n.listensUnder(key(p+1)) || !n.isInviteKey(key(p)) || n.isInviteKey(issued.Invite.Key) {
		t.Fatal("not listening under the invite's blinded keys")
	}
	if !h.authorize(key(p), me(99).Public()) {
		t.Fatal("an invite listener refused a fresh caller")
	}
	now = now.Add(time.Hour)
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if !n.listensUnder(key(p+2)) || !n.listensUnder(key(p)) {
		t.Fatal("the invite's listener didn't rotate, keeping the previous period's")
	}
	now = now.Add(time.Hour)
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if n.listensUnder(key(p)) {
		t.Fatal("an invite listener two periods back wasn't dropped")
	}
	now = time.Unix(issued.Invite.Expires, 0).Add(join.RetryGrace + time.Second)
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	q := keys.PeriodOf(now)
	if n.listensUnder(key(q)) || n.listensUnder(key(p+2)) {
		t.Fatal("an invite past its retry grace is still listened for")
	}
	n.lmu.Lock()
	left := len(n.invites)
	n.lmu.Unlock()
	if left != 0 {
		t.Fatal("an invite past its retry grace is still held")
	}
}

// TestLeave: a node that leaves is routed nothing and drops its listeners.
func TestLeave(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	h := host(t, seed)
	n := x.join(t, h, x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	issued, err := n.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := keys.PeriodOf(time.Now())
	ik, _ := issued.Invite.Listener(p)
	rk := x.owner.Rendezvous(x.g, p).Public()
	if err := n.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	if h.groupFor(rk) != nil || h.groupFor(ik) != nil {
		t.Fatal("a node that left is still routed to")
	}
	if n.listensUnder(rk) || n.listensUnder(ik) {
		t.Fatal("a node that left still listens")
	}
}

// TestJoinAcrossPeriodBoundary: a joiner whose clock is a period behind or
// ahead of the admin's still reaches the invite's listener, by trying the
// next and the previous period's keys.
func TestJoinAcrossPeriodBoundary(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	// One fixed instant, mid-period, for the admin and both joiners, so the
	// real hour turning mid-test can't move the admin's listeners.
	mid := time.Unix(int64(keys.PeriodOf(time.Now()))*int64(keys.Period/time.Second), 0).Add(keys.Period / 2)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	owner, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		Now: func() time.Time { return mid }, CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := owner.Invite(ctx, 2, 3*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, skew := range []time.Duration{-time.Hour, 2 * time.Hour} {
		cfg := joinCfg
		cfg.Now = func() time.Time { return mid.Add(skew) }
		if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, me(byte(50+i)), "s", cfg); err != nil {
			t.Fatalf("a joiner %v off the admin's clock: %v", skew, err)
		}
	}
}

// TestStalledInviteCaller: a caller on an invite listener that never
// finishes its request doesn't take the group: members still sync.
func TestStalledInviteCaller(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	m1 := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, _ := issued.Invite.Listener(keys.PeriodOf(time.Now()))
	// Invite returns once the listener is added, not once its record is
	// stored: a single Connect (unlike JoinByInvite, which tries three
	// periods' keys) must wait for it.
	eventually(t, "the invite's listener was never published", func() bool {
		var ok bool
		owner.h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) { ok = len(d.HoldersFor(listener)) > 0 })
		return ok
	})
	caller, _ := keys.NewIdentity(crand.Reader)
	c, err := m1.h.ep.Connect(ctx, keys.CryptoSigner(caller), listener)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cl, err := hy2.Dial(ctx, c, c.Remote, c.PeerKey, hy2.FromSecret(c.Secret, hy2.ObfsUTP))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	stream, err := cl.DialConn(ctx, joinStream)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte{0, 0}); err != nil { // part of a frame header
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if owner.active.Load() || owner.doWaiting.Load() != 0 {
		t.Fatal("an unverified caller took the group")
	}
	if err := m1.Call(ctx, x.owner.Public()); err != nil {
		t.Fatalf("a member couldn't sync while an invite caller stalled: %v", err)
	}
}

// TestSlowApproval: a join whose Approve takes longer than the idle bound
// (twice CallTimeout) but within SessionTimeout still completes.
func TestSlowApproval(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		CallTimeout: time.Second, SessionTimeout: 15 * time.Second,
		Approve: func(context.Context, join.Request) bool { time.Sleep(3 * time.Second); return true }})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, me(44), "slow", joinCfg); err != nil {
		t.Fatalf("a slowly approved join: %v", err)
	}
}

// TestNothingBeginsAfterLeave: once a node has left, a Do or session
// refuses, so the roster and logs stay the caller's.
func TestNothingBeginsAfterLeave(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	n := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := n.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	ran := false
	if err := n.Do(ctx, func(*roster.Roster, *memberlog.Set) error { ran = true; return nil }); !errors.Is(err, ErrLeft) || ran {
		t.Fatalf("a Do after Leave: %v, ran=%v", err, ran)
	}
	if n.begin() {
		t.Fatal("a session began after Leave")
	}
}

// TestJoinFromHints: a joiner whose host has never bootstrapped finds the
// admin through the invite's hints alone.
func TestJoinFromHints(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issued, err := owner.Invite(ctx, 1, time.Hour, []netip.AddrPort{seed})
	if err != nil {
		t.Fatal(err)
	}
	cold, err := NewHost(endpoint.Config{DHT: dhtConfig(true), DHTAddr: "127.0.0.1:0", DataIP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cold.Close() })
	if _, err := cold.JoinByInvite(ctx, issued.Invite, me(45), "cold", joinCfg); err != nil {
		t.Fatalf("joining from hints alone: %v", err)
	}
}

// TestNoListenersAfterLeave: Tick and Invite after Leave refuse, adding no
// listeners to a node the host no longer routes.
func TestNoListenersAfterLeave(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	n := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := n.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	if err := n.Tick(ctx); !errors.Is(err, ErrLeft) {
		t.Fatalf("Tick after Leave: %v", err)
	}
	if _, err := n.Invite(ctx, 1, time.Hour, nil); !errors.Is(err, ErrLeft) {
		t.Fatalf("Invite after Leave: %v", err)
	}
	if n.listensUnder(x.owner.Rendezvous(x.g, keys.PeriodOf(time.Now())).Public()) {
		t.Fatal("a node that left listens again")
	}
	// The roster is the caller's: Tick doesn't read it, so the node's view
	// doesn't follow a change made after Leave.
	newcomer := me(46)
	if _, err := (&roster.Writer{R: n.cfg.Roster, Me: x.owner}).Add(newcomer.Public(), "n", roster.Member, keys.PublicKey{}); err != nil {
		t.Fatal(err)
	}
	_ = n.Tick(ctx)
	if roles, _ := n.view(); roles[newcomer.Public()] != roster.None {
		t.Fatal("Tick read the roster after Leave")
	}
}

// TestRejoinKeepsLogs: a member that rejoins with its logs keeps its own
// entries, so its log carries on rather than restarting.
func TestRejoinKeepsLogs(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	h := host(t, seed)
	old := x.join(t, h, x.m1, x.r)
	post(t, old, x.m1, "written before rejoining")
	if err := old.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := joinCfg
	cfg.Logs = old.cfg.Logs
	n, err := h.Rejoin(ctx, issued.Invite, x.m1, cfg)
	if err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	var entries int
	_ = n.Do(ctx, func(_ *roster.Roster, logs *memberlog.Set) error {
		if l := logs.Log(x.m1.Public()); l != nil {
			entries = len(l.Entries())
		}
		return nil
	})
	if entries != 1 {
		t.Fatalf("the rejoined node holds %d of the member's entries, want 1", entries)
	}
}

// TestRejoinAfterRekey: a member rejoining after a rekey gets a node on the
// new group secret, and reaches a current member with it.
func TestRejoinAfterRekey(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	if _, err := (&roster.Writer{R: x.r, Me: x.owner}).Rekey(); err != nil {
		t.Fatal(err)
	}
	f, _ := x.r.Fold()
	oldG := x.g
	x.g = x.r.Keyring(x.owner).Secrets[f.Current]
	if x.g == oldG {
		t.Fatal("the rekey didn't change G")
	}
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := host(t, seed).Rejoin(ctx, issued.Invite, x.m1, joinCfg)
	if err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	if n.Group() != x.g {
		t.Fatal("the rejoined node isn't on the current group secret")
	}
	eventually(t, "the rejoined node's listener was never published", func() bool {
		var ok bool
		n.h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) {
			ok = len(d.HoldersFor(x.m1.Rendezvous(x.g, keys.PeriodOf(time.Now())).Public())) > 0
		})
		return ok
	})
	if err := n.Call(ctx, x.owner.Public()); err != nil {
		t.Fatalf("the rejoined member couldn't reach the owner: %v", err)
	}
}

// TestRejoinMergesSavedRoster: a rejoiner's saved roster holds a rekey the
// admin hasn't seen, and its saved logs an entry under that epoch; the
// rejoin merges the saved roster, so the entry survives.
func TestRejoinMergesSavedRoster(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// The member's saved state: the roster plus a rekey (on a branch the
	// admin's node never received), and an entry under its epoch.
	saved := copyRoster(t, x.r)
	rk, err := (&roster.Writer{R: saved, Me: x.owner}).Rekey()
	if err != nil {
		t.Fatal(err)
	}
	logs := memberlogSet(t, saved)
	e, err := memberlog.Write(x.m1, saved.Group(), nil, rk.ID(), saved.Keyring(x.m1).Epochs[rk.ID()], memberlog.App, []byte("under the newer epoch"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logs.Add(e); err != nil {
		t.Fatal(err)
	}
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := joinCfg
	cfg.Roster, cfg.Logs = saved, logs
	n, err := host(t, seed).Rejoin(ctx, issued.Invite, x.m1, cfg)
	if err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	var entries int
	_ = n.Do(ctx, func(r *roster.Roster, logs *memberlog.Set) error {
		if l := logs.Log(x.m1.Public()); l != nil {
			entries = len(l.Entries())
		}
		return nil
	})
	if entries != 1 {
		t.Fatalf("the rejoined node holds %d of the member's entries, want 1", entries)
	}
	// It follows the merged roster to the saved rekey's secret, keeping the
	// owner's (the answer's) for Grace, so it still reaches the owner, and
	// passes it the rekey.
	newG := saved.Keyring(x.m1).Secrets[rk.ID()]
	if n.Group() != newG {
		t.Fatal("the rejoined node didn't follow the merged roster's current secret")
	}
	eventually(t, "the rejoined node's listener was never published", func() bool {
		var ok bool
		n.h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) {
			ok = len(d.HoldersFor(x.m1.Rendezvous(x.g, keys.PeriodOf(time.Now())).Public())) > 0
		})
		return ok
	})
	if err := n.Call(ctx, x.owner.Public()); err != nil {
		t.Fatalf("the rejoined member couldn't reach the owner: %v", err)
	}
}

// TestRejoinRefusedBySavedRemoval: a saved roster holding the member's
// removal, unseen by the admin, refuses the rejoin rather than make a node
// off the roster.
func TestRejoinRefusedBySavedRemoval(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	saved := copyRoster(t, x.r)
	if _, err := (&roster.Writer{R: saved, Me: x.owner}).Remove(x.m1.Public(), 0, [32]byte{}); err != nil {
		t.Fatal(err)
	}
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := joinCfg
	cfg.Roster = saved
	h := host(t, seed)
	if _, err := h.Rejoin(ctx, issued.Invite, x.m1, cfg); !errors.Is(err, ErrNotMember) {
		t.Fatalf("a rejoin whose saved roster removes the member: %v", err)
	}
	h.mu.Lock()
	groups := len(h.groups)
	h.mu.Unlock()
	if groups != 0 {
		t.Fatal("a refused rejoin left a node on the host")
	}
}

// TestInvitePartlyListened: with room for only one of an invite's two
// listeners, Invite returns the invite with the error, holding it so Tick
// can retry.
func TestInvitePartlyListened(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	h := host(t, seed)
	n := x.join(t, h, x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for i := range dht.MaxListeners - 3 { // two rendezvous keys, one slot left
		if err := h.ep.AddListener(ctx, keys.CryptoSigner(me(byte(100+i)).Rendezvous(x.g, 0))); err != nil {
			t.Fatal(err)
		}
	}
	issued, err := n.Invite(ctx, 1, time.Hour, nil)
	if err == nil {
		t.Fatal("both listeners fit in one free slot")
	}
	if issued == nil {
		t.Fatal("a recorded invite's link was lost with the listener error")
	}
	n.lmu.Lock()
	held := n.invites[issued.Invite.Key] != nil
	n.lmu.Unlock()
	if !held {
		t.Fatal("the node doesn't hold the invite to retry its listener")
	}
}

// TestApprovalPastSessionTimeout: an approval that outlives the session
// commits nothing, even if it then says yes, and frees the group.
func TestApprovalPastSessionTimeout(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		CallTimeout: time.Second, SessionTimeout: 3 * time.Second,
		Approve: func(ctx context.Context, _ join.Request) bool { <-ctx.Done(); return true }})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	joiner := me(47)
	if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, joiner, "late", joinCfg); err == nil {
		t.Fatal("a join approved after the session ended went through")
	}
	eventually(t, "the group stayed held after the session ended", func() bool { return !o.active.Load() })
	var added bool
	_ = o.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		f, _ := r.Fold()
		added = f.Roles[joiner.Public()] != roster.None
		return nil
	})
	if added {
		t.Fatal("an approval past the session's end was committed")
	}
}

// TestJoinIgnoresSavedState: JoinByInvite fills the roster and logs from
// the answer, whatever cfg held (here, another group's).
func TestJoinIgnoresSavedState(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x, y := newGroup(t), newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := joinCfg
	cfg.Roster, cfg.Logs = y.r, memberlogSet(t, y.r)
	n, err := host(t, seed).JoinByInvite(ctx, issued.Invite, me(48), "n", cfg)
	if err != nil {
		t.Fatalf("a join given another group's state: %v", err)
	}
	if n.cfg.Roster.Group() != x.r.Group() {
		t.Fatal("the joined node runs on the wrong roster")
	}
}

// TestAdminFollowsRekey: an admin node follows a rekey written through it,
// so a joiner given the new secret reaches it (once, before nodes followed
// a rekey, such an admin had to refuse joins).
func TestAdminFollowsRekey(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := owner.Group()
	if err := owner.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Rekey()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if owner.Group() == old {
		t.Fatal("the admin didn't follow its own rekey")
	}
	joiner := me(49)
	n, err := host(t, seed).JoinByInvite(ctx, issued.Invite, joiner, "b", joinCfg)
	if err != nil {
		t.Fatalf("a join after the admin's rekey: %v", err)
	}
	if n.Group() != owner.Group() {
		t.Fatal("the joiner isn't on the admin's secret")
	}
	eventually(t, "the joiner's listener was never published", func() bool {
		var ok bool
		n.h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) {
			ok = len(d.HoldersFor(joiner.Rendezvous(n.Group(), keys.PeriodOf(time.Now())).Public())) > 0
		})
		return ok
	})
	if err := n.Call(ctx, x.owner.Public()); err != nil {
		t.Fatalf("the joiner couldn't reach the admin: %v", err)
	}
}

// TestApproveRunsWithGroupFree: while Approve decides, the group is free,
// so members still sync; the join completes once it says yes.
func TestApproveRunsWithGroupFree(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	deciding, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		CallTimeout: 3 * time.Second, SessionTimeout: 30 * time.Second,
		Approve: func(ctx context.Context, _ join.Request) bool {
			close(deciding)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return true
		}})
	if err != nil {
		t.Fatal(err)
	}
	m1 := x.join(t, host(t, seed), x.m1, x.r)
	issued, err := o.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := make(chan error, 1)
	go func() {
		_, err := host(t, seed).JoinByInvite(ctx, issued.Invite, me(52), "j", joinCfg)
		joined <- err
	}()
	select {
	case <-deciding:
	case err := <-joined:
		t.Fatalf("the join ended before Approve was asked: %v", err)
	case <-ctx.Done():
		t.Fatal("Approve was never asked")
	}
	if o.active.Load() {
		t.Fatal("the group is held while Approve decides")
	}
	if err := m1.Call(ctx, x.owner.Public()); err != nil {
		t.Fatalf("a member couldn't sync while Approve decided: %v", err)
	}
	close(release)
	if err := <-joined; err != nil {
		t.Fatalf("the join: %v", err)
	}
}

// TestDoAfterContextEnds: a Do whose context ended doesn't run its
// callback, and a left node's Call returns ErrLeft.
func TestDoAfterContextEnds(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	n := x.join(t, host(t, seed), x.owner, x.r)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	ran := false
	if err := n.Do(ended, func(*roster.Roster, *memberlog.Set) error { ran = true; return nil }); !errors.Is(err, context.Canceled) || ran {
		t.Fatalf("a Do with an ended context: %v, ran=%v", err, ran)
	}
	ctx, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	if err := n.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	if err := n.Call(ctx, x.m1.Public()); !errors.Is(err, ErrLeft) {
		t.Fatalf("a call from a left node: %v, want ErrLeft", err)
	}
}

// TestRetryNotPutToApprove: a joiner retrying after a lost answer gets the
// roster again without the app being asked to approve it a second time.
func TestRetryNotPutToApprove(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	var asked atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second,
		Approve: func(context.Context, join.Request) bool { asked.Add(1); return true }})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	joiner := me(53)
	if err := o.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error { // as if its answer was lost
		_, err := (&roster.Writer{R: r, Me: x.owner}).Add(joiner.Public(), "j", roster.Member, issued.Invite.Key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, joiner, "j", joinCfg); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if asked.Load() != 0 {
		t.Fatal("a retry was put to Approve")
	}
}

// TestApprovalFailsClosed: a request whose first check fails (so Approve
// isn't asked) but whose final check passes is refused, not admitted
// without approval.
func TestApprovalFailsClosed(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	base := time.Now()
	// Once the joiner calls, the first read bounds the session by the
	// invite's retry deadline; the first Do's are onCurrentSecret's, then
	// NeedsApproval's (Verify reads none): NeedsApproval's sees the
	// invite expired, so Approve isn't asked; every later read, the final
	// answer's included, sees it usable.
	var calls, target atomic.Int64
	target.Store(-1)
	clock := func() time.Time {
		if calls.Add(1) == target.Load() {
			return base.Add(2 * time.Hour)
		}
		return base
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c), Now: clock,
		CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second,
		Approve: func(context.Context, join.Request) bool { t.Error("Approve was asked"); return true }})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	joiner := me(54)
	jh := host(t, seed)
	target.Store(calls.Load() + 3)
	_, err = jh.JoinByInvite(ctx, issued.Invite, joiner, "j", joinCfg)
	var added bool
	if derr := o.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		f, _ := r.Fold()
		added = f.Roles[joiner.Public()] != roster.None
		return nil
	}); derr != nil {
		t.Fatal(derr)
	}
	if added || !errors.Is(err, join.ErrNotApproved) {
		t.Fatalf("a request never put to Approve: added=%v err=%v, want ErrNotApproved", added, err)
	}
}

// An invite caller is unverified until its join request, so its connection
// gets the transport limits a member's does: past maxStreams, a stream left
// waiting for its hysteria2 request (held below the stream handler, where no
// join check runs) isn't granted. (One QUIC connection is pinned by
// TestServeOptions: a second client on the same endpoint connection here
// would lose its packets to the first whatever the server does.)
func TestInviteCallerTransportLimits(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	owner := x.join(t, host(t, seed), x.owner, x.r)
	m1 := x.join(t, host(t, seed), x.m1, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	issued, err := owner.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, _ := issued.Invite.Listener(keys.PeriodOf(time.Now()))
	eventually(t, "the invite's listener was never published", func() bool {
		var ok bool
		owner.h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) { ok = len(d.HoldersFor(listener)) > 0 })
		return ok
	})
	caller, _ := keys.NewIdentity(crand.Reader)
	c, err := m1.h.ep.Connect(ctx, keys.CryptoSigner(caller), listener)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cl, err := hy2.Dial(ctx, c, c.Remote, c.PeerKey, hy2.FromSecret(c.Secret, hy2.ObfsUTP))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	// Streams opened and left unwritten stay open together: their request
	// never arrives, so the server never closes them.
	var opened int
	for range maxStreams + 4 {
		sctx, scancel := context.WithTimeout(ctx, 2*time.Second)
		stream, err := cl.DialConn(sctx, joinStream)
		scancel()
		if err != nil {
			break
		}
		defer stream.Close()
		opened++
	}
	// The limit is maxStreams less the one hysteria2 holds for itself; fewer
	// means the connection failed and the limit went untested.
	if opened < maxStreams-1 || opened > maxStreams {
		t.Fatalf("an unverified invite caller held %d streams open at once, want %d or %d (the limit)", opened, maxStreams-1, maxStreams)
	}
}

// Member and invite sessions serve with these options: one QUIC
// connection, maxStreams streams.
func TestServeOptions(t *testing.T) {
	t.Parallel()
	o := serveOptions([]byte("secret-secret-secret"))
	if o.MaxStreams != maxStreams || !o.SingleConn {
		t.Fatalf("serveOptions: MaxStreams %d, SingleConn %v; want %d, true", o.MaxStreams, o.SingleConn, maxStreams)
	}
}

// A removal kills the invites issued before it, and the issuer stops
// listening for them at once, rather than at their expiry plus RetryGrace:
// a removed member holding an old link can't locate the issuer through it.
// An invite issued after the removal is listened for as usual.
func TestRemovalStopsInviteListener(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c)})
	if err != nil {
		t.Fatal(err)
	}
	before, err := n.Invite(ctx, 1, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := keys.PeriodOf(time.Now())
	key := func(iv *join.Issued, q uint64) keys.PublicKey { k, _ := iv.Invite.Listener(q); return k }
	if !n.listensUnder(key(before, p)) {
		t.Fatal("not listening for a fresh invite")
	}
	if err := n.Do(ctx, func(r *roster.Roster, _ *memberlog.Set) error {
		_, err := (&roster.Writer{R: r, Me: x.owner}).Remove(x.m1.Public(), 0, [32]byte{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n.listensUnder(key(before, p)) || n.listensUnder(key(before, p+1)) || n.isInviteKey(key(before, p)) {
		t.Fatal("still listening for an invite a removal killed")
	}
	after, err := n.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !n.listensUnder(key(after, p)) {
		t.Fatal("not listening for an invite issued after the removal")
	}
}

// A removal that reaches the node without a secret it can move to yet (one
// written concurrently with its own admission, say) still drops the
// invites it killed when the session or Do ends, not at the next rekey.
func TestKilledInviteDroppedWithoutRekey(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c)})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := n.Invite(ctx, 1, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := issued.Invite.Listener(keys.PeriodOf(time.Now()))
	if _, err := (&roster.Writer{R: n.cfg.Roster, Me: x.owner}).Remove(x.m1.Public(), 0, [32]byte{}); err != nil {
		t.Fatal(err)
	}
	n.refresh()
	n.rekeyed.Store(false) // as if the removal's secret hadn't reached this node
	n.afterGroup()
	if n.listensUnder(k) {
		t.Fatal("a killed invite was still listened for after the session ended")
	}
}

// An invite whose record no longer counts (a concurrent demotion of its
// issuer drops it from the fold) admits no one, and isn't listened for.
func TestUncountedInviteDropped(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c)})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := n.Invite(ctx, 1, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := issued.Invite.Listener(keys.PeriodOf(time.Now()))
	// Swap in a roster without the invite's record: as the fold reads once
	// a demotion drops its issuer's operation.
	n.cfg.Roster = copyRoster(t, x.r)
	n.refresh()
	n.afterGroup()
	if n.listensUnder(k) {
		t.Fatal("an invite whose record no longer counts was still listened for")
	}
}

// A killed invite is refused at once, even while its listener lingers
// because removing it failed: no caller is authorized or served under it.
func TestKilledInviteRefusedBeforeCleanup(t *testing.T) {
	t.Parallel()
	seed := network(t, 6)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c)})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := n.Invite(ctx, 1, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := issued.Invite.Listener(keys.PeriodOf(time.Now()))
	if !h.authorize(k, me(98).Public()) {
		t.Fatal("a live invite's listener refused a caller")
	}
	n.lmu.Lock()
	for _, iv := range n.invites {
		iv.killed = true // as refresh marks it; the listener stays, as when its removal fails
	}
	n.lmu.Unlock()
	if !n.listensUnder(k) {
		t.Fatal("the test's premise: the listener should still be registered")
	}
	if h.authorize(k, me(99).Public()) || n.isInviteKey(k) {
		t.Fatal("a killed invite still admitted a caller while its listener lingered")
	}
	// Nor a caller the group admits as a member (a sync key, say): the
	// listener is no rendezvous key.
	var member keys.PublicKey
	for m := range *n.admit.Load() {
		member = m
		break
	}
	if member == (keys.PublicKey{}) {
		t.Fatal("the test's premise: the group should admit some caller")
	}
	if h.authorize(k, member) {
		t.Fatal("a killed invite's lingering listener admitted a member's caller key")
	}
}

// TestJoinSessionEndsAtDeadline: a join session ends at its invite's retry
// deadline, though CallTimeout and SessionTimeout would hold it longer.
func TestJoinSessionEndsAtDeadline(t *testing.T) { // not parallel: it bounds a wall-clock time tightly
	seed := network(t, 10)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	var off atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(off.Load())) }
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c), Now: clock,
		CallTimeout: 20 * time.Second, SessionTimeout: 40 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	caller, jh := me(55), host(t, seed)
	// Near the deadline, with this and the next period listened for, and
	// the deadline's period's listener published (a single Connect must
	// wait for it, as in TestStalledInviteCaller).
	deadline := issued.Invite.Deadline()
	off.Store(int64(time.Until(deadline.Add(-30 * time.Second))))
	if err := o.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	listener, err := issued.Invite.Listener(keys.PeriodOf(deadline.Add(-3 * time.Second)))
	if err != nil || !o.isInviteKey(listener) {
		t.Fatalf("not listening for the invite near its deadline: %v", err)
	}
	eventually(t, "the invite's listener was never published", func() bool {
		var ok bool
		h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) { ok = len(d.HoldersFor(listener)) > 0 })
		return ok
	})
	// The session's bound is set when the call arrives: three seconds.
	off.Store(int64(time.Until(deadline.Add(-3 * time.Second))))
	start := time.Now()
	conn, err := jh.ep.Connect(ctx, keys.CryptoSigner(caller), listener)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cl, err := hy2.Dial(ctx, conn, conn.Remote, conn.PeerKey, hy2.FromSecret(conn.Secret, hy2.ObfsUTP))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	// No join stream: only the deadline ends the session before 40s.
	eventually(t, "the join session outlived the invite's deadline", func() bool {
		dctx, dcancel := context.WithTimeout(ctx, time.Second)
		defer dcancel()
		s, err := cl.DialConn(dctx, "probe")
		if err == nil {
			_ = s.Close()
		}
		return err != nil
	})
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("the join session ended %v after its call, past the deadline", d)
	}
}

// stallReads passes writes through and blocks reads until done closes: a
// joiner that sends its request and never reads the answer.
type stallReads struct {
	net.Conn
	done <-chan struct{}
}

func (s stallReads) Read([]byte) (int, error) {
	<-s.done
	return 0, io.EOF
}

// TestSlowJoinerDoesntHoldGroup: a joiner that stops reading an answer too
// large for the stream's flow-control window stalls its own session, not
// the group: the add is committed, Do runs and another joiner is answered
// meanwhile, and another session for its key is refused until it ends.
func TestSlowJoinerDoesntHoldGroup(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	c := copyRoster(t, x.r)
	w := &roster.Writer{R: c, Me: x.owner}
	for i := range 2500 { // about 1.4 MB of operations, past the 1 MiB window
		if _, err := w.Add(keys.IdentityFromSeed([32]byte{0xee, byte(i), byte(i >> 8)}).Public(), "filler", roster.Member, keys.PublicKey{}); err != nil {
			t.Fatal(err)
		}
	}
	// Folding and sending 1.4 MB of operations is CPU-bound: its limits
	// scale under the race detector.
	ctx, cancel := context.WithTimeout(context.Background(), raceScale(90*time.Second))
	defer cancel()
	h := host(t, seed)
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		CallTimeout: raceScale(5 * time.Second), SessionTimeout: raceScale(60 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 2, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := issued.Invite.Listener(keys.PeriodOf(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	// A single Connect waits for the listener's record, as in
	// TestStalledInviteCaller.
	eventuallyFor(t, raceScale(10*time.Second), "the invite's listener was never published", func() bool {
		var ok bool
		h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) { ok = len(d.HoldersFor(listener)) > 0 })
		return ok
	})
	jh := host(t, seed)
	conn, err := connectFound(ctx, jh, me(56), listener)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cl, err := hy2.Dial(ctx, conn, conn.Remote, conn.PeerKey, hy2.FromSecret(conn.Secret, hy2.ObfsUTP))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	stream, err := cl.DialConn(ctx, joinStream)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stalled := make(chan struct{})
	defer close(stalled)
	joiner := me(57)
	go func() {
		_, _ = join.Join(ctx, stallReads{stream, stalled}, join.JoinConfig{Invite: issued.Invite, Me: joiner, Name: "slow", Secret: conn.Secret})
	}()
	eventuallyFor(t, raceScale(10*time.Second), "the group stayed held while a joiner didn't read its answer", func() bool {
		dctx, dcancel := context.WithTimeout(ctx, raceScale(time.Second))
		defer dcancel()
		added := false
		err := o.Do(dctx, func(r *roster.Roster, _ *memberlog.Set) error {
			f, _ := r.Fold()
			added = f.Roles[joiner.Public()] != roster.None
			return nil
		})
		return err == nil && added
	})
	slowCfg := Config{CallTimeout: raceScale(joinCfg.CallTimeout), SessionTimeout: raceScale(joinCfg.SessionTimeout)}
	// A second session for the same key is refused while the first is
	// under way, so stalled sessions are bounded by the keys that can pass
	// the proofs. (Three calls: the endpoint takes three a minute from one
	// address, and every host here is on 127.0.0.1.)
	if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, joiner, "slow", slowCfg); err == nil {
		t.Fatal("a second session for a key with one under way was answered")
	}
	// Another joiner isn't held up by it.
	other, err := host(t, seed).JoinByInvite(ctx, issued.Invite, me(58), "other", slowCfg)
	if err != nil {
		t.Fatalf("another joiner while one stalled: %v", err)
	}
	_ = other.Leave(ctx)
}

// TestStartJoin: one join session per member key at a time, claimable
// again once it ends.
func TestStartJoin(t *testing.T) {
	t.Parallel()
	var n Node
	a, b := me(60).Public(), me(61).Public()
	if !n.startJoin(a) || n.startJoin(a) || !n.startJoin(b) {
		t.Fatal("claims aren't one per key")
	}
	n.endJoin(a)
	if !n.startJoin(a) {
		t.Fatal("a key's claim wasn't released")
	}
}

// TestKeyClaimHeldWithStream: a joiner that read its whole answer and keeps
// the stream open still holds its key's claim, so a second session for the
// key is refused until the stream is let go.
func TestKeyClaimHeldWithStream(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	h := host(t, seed)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	o, err := h.Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		CallTimeout: 10 * time.Second, SessionTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 2, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := issued.Invite.Listener(keys.PeriodOf(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the invite's listener was never published", func() bool {
		var ok bool
		h.Endpoint().DHT().Inspect(ctx, func(d *dht.Node) { ok = len(d.HoldersFor(listener)) > 0 })
		return ok
	})
	jh := host(t, seed)
	conn, err := connectFound(ctx, jh, me(62), listener)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cl, err := hy2.Dial(ctx, conn, conn.Remote, conn.PeerKey, hy2.FromSecret(conn.Secret, hy2.ObfsUTP))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	stream, err := cl.DialConn(ctx, joinStream)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	joiner := me(63)
	if _, err := join.Join(ctx, stream, join.JoinConfig{Invite: issued.Invite, Me: joiner, Name: "j", Secret: conn.Secret}); err != nil {
		t.Fatalf("join: %v", err)
	}
	// The stream stays open: the admin holds it for the joiner to hang up.
	if _, err := host(t, seed).JoinByInvite(ctx, issued.Invite, joiner, "j", joinCfg); err == nil {
		t.Fatal("a second session for a key whose stream is still held was answered")
	}
}

// memInvites is an InviteStore in memory, holding each invite encoded;
// failSave and failDelete make the next calls fail.
type memInvites struct {
	mu                   sync.Mutex
	m                    map[keys.PublicKey][]byte
	failSave, failDelete int
}

var errStore = errors.New("store unavailable")

func (s *memInvites) Save(is *join.Issued) error {
	s.mu.Lock()
	if s.failSave > 0 {
		s.failSave--
		s.mu.Unlock()
		return errStore
	}
	s.mu.Unlock()
	b, err := is.MarshalBinary()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[is.Invite.Key] = b
	return nil
}

func (s *memInvites) Delete(k keys.PublicKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failDelete > 0 {
		s.failDelete--
		return errStore
	}
	delete(s.m, k)
	return nil
}

// load decodes what s holds for k, or fails the test.
func (s *memInvites) load(t *testing.T, k keys.PublicKey) *join.Issued {
	t.Helper()
	s.mu.Lock()
	b, ok := s.m[k]
	s.mu.Unlock()
	var is join.Issued
	if !ok || is.UnmarshalBinary(b) != nil {
		t.Fatal("the invite isn't saved")
	}
	return &is
}

// TestReceiptSurvivesRestart: an invite saved through Config.Invites is
// served again after a restart (Config.Issued), and the receipt of a rejoin
// answered with the roster alone, saved before the answer went out, lets
// that rejoiner's retry through once the invite has expired; restored from
// before the receipt, the retry is refused. The invite is deleted from the
// store once past its deadline.
func TestReceiptSurvivesRestart(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	var clock atomic.Int64 // mid-period, as in TestJoinRefusals
	clock.Store(time.Now().Truncate(keys.Period).Add(keys.Period / 2).UnixNano())
	h := host(t, seed)
	c := copyRoster(t, x.r)
	store := &memInvites{m: map[keys.PublicKey][]byte{}}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cfg := Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		Now:         func() time.Time { return time.Unix(0, clock.Load()) },
		CallTimeout: 3 * time.Second, SessionTimeout: 15 * time.Second, Invites: store}
	o, err := h.Join(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := o.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := store.load(t, issued.Invite.Key)
	// m1 holds every key: answered with the roster alone, spending nothing.
	if _, err := host(t, seed).Rejoin(ctx, issued.Invite, x.m1, joinCfg); err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	after := store.load(t, issued.Invite.Key)
	clock.Add(int64(time.Hour + time.Minute)) // expired, within the retry grace

	restart := func(is *join.Issued) *Node {
		t.Helper()
		if err := o.Leave(ctx); err != nil {
			t.Fatal(err)
		}
		c := cfg
		c.Issued = []*join.Issued{is}
		if o, err = h.Join(ctx, c); err != nil {
			t.Fatal(err)
		}
		return o
	}
	restart(before)
	if _, err := host(t, seed).Rejoin(ctx, issued.Invite, x.m1, joinCfg); !errors.Is(err, join.ErrInviteUnusable) {
		t.Fatalf("a retry restored without its receipt: %v, want ErrInviteUnusable", err)
	}
	restart(after)
	if _, err := host(t, seed).Rejoin(ctx, issued.Invite, x.m1, joinCfg); err != nil {
		t.Fatalf("a retry restored with its receipt: %v", err)
	}

	clock.Add(int64(time.Hour)) // past the deadline
	if err := o.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	_, held := store.m[issued.Invite.Key]
	store.mu.Unlock()
	if held {
		t.Fatal("an invite past its deadline is still saved")
	}
}

func (s *memInvites) holds(k keys.PublicKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[k]
	return ok
}

// TestInviteStoreFailures: an invite that can't be saved isn't handed out
// or listened for; one whose deletion fails past its deadline is kept, and
// deleted at a later Tick.
func TestInviteStoreFailures(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	var clock atomic.Int64
	clock.Store(time.Now().Truncate(keys.Period).Add(keys.Period / 2).UnixNano())
	c := copyRoster(t, x.r)
	store := &memInvites{m: map[keys.PublicKey][]byte{}, failSave: 1}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	o, err := host(t, seed).Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c),
		Now: func() time.Time { return time.Unix(0, clock.Load()) }, Invites: store})
	if err != nil {
		t.Fatal(err)
	}
	if issued, err := o.Invite(ctx, 1, time.Hour, nil); issued != nil || !errors.Is(err, errStore) {
		t.Fatalf("an invite that couldn't be saved: %v, %v", issued, err)
	}
	o.lmu.Lock()
	held := len(o.invites)
	o.lmu.Unlock()
	if held != 0 {
		t.Fatal("an invite that couldn't be saved is listened for")
	}
	issued, err := o.Invite(ctx, 1, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock.Add(int64(2*time.Hour + time.Minute)) // past the deadline
	store.mu.Lock()
	store.failDelete = 1
	store.mu.Unlock()
	_ = o.Tick(ctx)
	o.lmu.Lock()
	_, tracked := o.invites[issued.Invite.Key]
	o.lmu.Unlock()
	if !tracked || !store.holds(issued.Invite.Key) {
		t.Fatal("an invite whose deletion failed was let go")
	}
	_ = o.Tick(ctx)
	o.lmu.Lock()
	_, tracked = o.invites[issued.Invite.Key]
	o.lmu.Unlock()
	if tracked || store.holds(issued.Invite.Key) {
		t.Fatal("a failed deletion wasn't retried at Tick")
	}
	// A receipt for an invite dropped since isn't saved again.
	if err := o.saveInvite(issued); !errors.Is(err, errInviteDropped) || store.holds(issued.Invite.Key) {
		t.Fatalf("a dropped invite's receipt: %v", err)
	}
}

// TestRestoreOverfull: restoring more invites than the listener table
// holds doesn't fail the join; those that fit are listened for.
func TestRestoreOverfull(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	c := copyRoster(t, x.r)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var issued []*join.Issued
	for range dht.MaxListeners/2 + 2 { // two listeners each, past the table
		is, _, err := join.Issue(&roster.Writer{R: c, Me: x.owner}, 1, time.Hour, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		issued = append(issued, is)
	}
	o, err := host(t, seed).Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c), Issued: issued})
	if err != nil {
		t.Fatalf("a join restoring more invites than fit: %v", err)
	}
	// Every one is held, those whose listeners didn't fit for Tick to
	// retry.
	o.lmu.Lock()
	defer o.lmu.Unlock()
	listened := 0
	for _, iv := range o.invites {
		if len(iv.listening) > 0 {
			listened++
		}
	}
	if listened == 0 || len(o.invites) != len(issued) {
		t.Fatalf("restored %d invites, %d listened for, of %d", len(o.invites), listened, len(issued))
	}
}

// TestRestoreCancelled: restoring takes the invites back even when the
// join's context has ended, so Tick can listen for them.
func TestRestoreCancelled(t *testing.T) {
	t.Parallel()
	seed := network(t, 10)
	x := newGroup(t)
	c := copyRoster(t, x.r)
	is, _, err := join.Issue(&roster.Writer{R: c, Me: x.owner}, 1, time.Hour, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	o, err := host(t, seed).Join(ctx, Config{Me: x.owner, Group: x.g, Roster: c, Logs: memberlogSet(t, c)})
	if err != nil {
		t.Fatal(err)
	}
	o.cfg.Issued = []*join.Issued{is}
	ended, end := context.WithCancel(ctx)
	end()
	o.restoreInvites(ended)
	o.lmu.Lock()
	_, held := o.invites[is.Invite.Key]
	o.lmu.Unlock()
	if !held {
		t.Fatal("an invite restored under an ended context wasn't taken back")
	}
}

// connectFound connects to listener, trying again while a lookup misses
// its record (one stored at a few nodes can be missed under load). A miss
// reaches no one, so it costs none of the listener's inbound budget.
func connectFound(ctx context.Context, h *Host, caller *keys.Identity, listener keys.PublicKey) (*endpoint.Conn, error) {
	tries := 5
	if raceEnabled {
		tries = 25 // lookups are slower under the race detector: misses aren't proof of absence
	}
	for i := 0; ; i++ {
		c, err := h.ep.Connect(ctx, keys.CryptoSigner(caller), listener)
		if !errors.Is(err, dht.ErrNoRecord) || i == tries-1 {
			return c, err
		}
		select {
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
			return nil, err
		}
	}
}

// TestInviteDead: a restored invite is dead when the fold fails (with no
// result to read), its record is missing, or a removal killed it.
func TestInviteDead(t *testing.T) {
	t.Parallel()
	x := newGroup(t)
	c := copyRoster(t, x.r)
	is, _, err := join.Issue(&roster.Writer{R: c, Me: x.owner}, 1, time.Hour, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.Fold()
	if err != nil {
		t.Fatal(err)
	}
	if inviteDead(f, nil, is.Invite.Key) {
		t.Fatal("a counted invite is dead")
	}
	if !inviteDead(nil, roster.ErrNoFixpoint, is.Invite.Key) {
		t.Fatal("an invite restored on a failed fold isn't dead")
	}
	if !inviteDead(f, nil, me(64).Public()) {
		t.Fatal("an invite the roster doesn't record isn't dead")
	}
	if _, err := (&roster.Writer{R: c, Me: x.owner}).Remove(x.m1.Public(), 0, [32]byte{}); err != nil {
		t.Fatal(err)
	}
	if f, err = c.Fold(); err != nil || !inviteDead(f, nil, is.Invite.Key) {
		t.Fatalf("an invite issued before a removal isn't dead: %v", err)
	}
}
