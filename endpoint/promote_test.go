package endpoint

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/getlantern/warren/driver"
)

// promoting is a read-only endpoint that promotes itself on short timings.
func promoting(t *testing.T, seed netip.AddrPort, trial time.Duration) *Endpoint {
	t.Helper()
	e, err := New(Config{
		DHT: member(true), DHTAddr: "127.0.0.1:0", DataIP: net.IPv4(127, 0, 0, 1),
		Promote: true, PromoteAfter: time.Millisecond, PromoteTrial: trial, PromoteCheck: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := e.DHT().Bootstrap(ctx, []netip.AddrPort{seed}); err != nil {
		t.Fatal(err)
	}
	return e
}

func waitRole(t *testing.T, e *Endpoint, want Role, within time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(within); e.Role() != want; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("role %v after %v, want %v", e.Role(), within, want)
		}
	}
}

// A read-only endpoint whose address a quorum agree on tries routing, and
// keeps routing once a peer it never contacted queries it.
func TestPromoteKept(t *testing.T) {
	seed := network(t, 8)
	e := promoting(t, seed, 30*time.Second)
	waitRole(t, e, RoleTrying, 10*time.Second)

	// Two strangers it never contacted (told apart by address, everyone
	// sharing 127.0.0.1 here: member is Unrestricted): one source alone
	// isn't enough.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range 2 {
		stranger, err := driver.Listen("127.0.0.1:0", member(true))
		if err != nil {
			t.Fatal(err)
		}
		defer stranger.Close()
		res, err := stranger.Bootstrap(ctx, []netip.AddrPort{e.DHT().Addr()})
		if err != nil || len(res.Closest) == 0 {
			t.Fatalf("a stranger couldn't bootstrap from the promoted endpoint: %v (%d closest)", err, len(res.Closest))
		}
		if i == 0 {
			time.Sleep(200 * time.Millisecond)
			if got := e.Role(); got != RoleTrying {
				t.Fatalf("after one stranger: %v, want still trying", got)
			}
		}
	}
	waitRole(t, e, RoleRouter, 10*time.Second)
}

// One no new peer queries goes back to read-only when its trial ends, and
// doesn't try again at once.
func TestPromoteLapses(t *testing.T) {
	seed := network(t, 4)
	e := promoting(t, seed, 500*time.Millisecond)
	waitRole(t, e, RoleTrying, 10*time.Second)
	waitRole(t, e, RoleReadOnly, 10*time.Second)
	time.Sleep(200 * time.Millisecond) // a few checks: the backoff holds the next try
	if got := e.Role(); got != RoleReadOnly {
		t.Fatalf("role %v right after a lapsed trial, want read-only (backing off)", got)
	}
}

// Promote refuses RelayOnly, whose addresses a router would reveal, and a
// promoting endpoint doesn't relay unless PromoteRelay asks it to.
func TestPromoteConfig(t *testing.T) {
	if _, err := New(Config{DHT: member(true), DHTAddr: "127.0.0.1:0", Promote: true, RelayOnly: true}); err == nil {
		t.Fatal("Promote with RelayOnly was accepted")
	}
	for _, relay := range []bool{false, true} {
		e, err := New(Config{DHT: member(true), DHTAddr: "127.0.0.1:0", Promote: true, PromoteRelay: relay})
		if err != nil {
			t.Fatal(err)
		}
		if got := e.cfg.DHT.DisableRelay; got == relay {
			t.Errorf("PromoteRelay %v: DisableRelay %v", relay, got)
		}
		e.Close()
	}
}

// Negative durations are refused, not handed to a ticker to panic on.
func TestPromoteNegative(t *testing.T) {
	if _, err := New(Config{DHT: member(true), DHTAddr: "127.0.0.1:0", Promote: true, PromoteCheck: -time.Second}); err == nil {
		t.Fatal("a negative PromoteCheck was accepted")
	}
}
