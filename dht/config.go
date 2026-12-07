// Package dht is a sans-IO Mainline DHT node. It consumes datagrams and
// caller-supplied time and produces datagrams to send, events, and the time it
// next needs to be woken. It opens no sockets, starts no goroutines, and reads
// no clock, so the same code runs over UDP and in the deterministic simulator.
//
// A node with a community key runs a community overlay (see package overlay)
// alongside a Mainline personality: queriers whose IDs carry the community tag
// are answered from the community routing table, everyone else from the
// Mainline table, so outsiders see an ordinary BitTorrent node.
package dht

import (
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/getlantern/warren/krpc"
	"github.com/getlantern/warren/overlay"
)

// DefaultVersion is the KRPC "v" string: libtorrent's "LT", then major and
// minor<<4|patch. libtorrent sends it in every message, so omitting it is a
// fingerprint. 2.1.1 is the version whose wire behavior cmd/ltfingerprint
// verifies we match.
var DefaultVersion = []byte("LT\x02\x11")

// Config configures a Node. Only ID is needed; a zero value elsewhere means
// the default.
type Config struct {
	// ID is the node's ID. A node that answers queries needs one valid
	// under BEP 42 for its external IP (krpc.SecureID), and a community
	// member one carrying the community's tag (overlay.Key.NewID does
	// both).
	ID krpc.NodeID
	// Community, when set, makes this node a member of that overlay. Its ID
	// must carry the community tag.
	Community *overlay.Key
	// ReadOnly nodes (BEP 43) query but never answer and never enter
	// routing tables. Phones behind CGNAT run this way.
	ReadOnly bool
	// Domestic reports whether an address is inside the community's home
	// country. With DomesticCopies, every put also goes to the K closest
	// domestic nodes, so records survive when the border closes.
	Domestic func(netip.Addr) bool
	// DomesticCopies also sends every put to the K closest domestic nodes.
	// Requires Domestic.
	DomesticCopies bool
	// PartitionDetection reacts to a sudden rise in failures from routing
	// contacts by evicting faster, refreshing buckets, and republishing.
	PartitionDetection bool
	// IsolationMode detects when the border has closed (domestic contacts
	// answer, foreign ones don't). While isolated, lookups skip foreign
	// candidates and holders re-put the community records they store, so
	// records whose publisher is abroad or offline survive a shutdown.
	// Requires Domestic.
	IsolationMode bool
	// Unrestricted disables the per-IP and per-prefix routing limits. Only
	// for tests and private networks, such as many nodes on one loopback IP.
	Unrestricted bool
	// Version is the KRPC "v" string sent in every message; nil means
	// DefaultVersion.
	Version []byte
	// Rand is the node's randomness; nil means a generator seeded from the
	// system's. The simulator sets it for reproducible runs.
	Rand *rand.Rand

	// K is the bucket size and the number of nodes a put goes to; zero
	// means 8, as in Mainline.
	K int
	// Alpha is how many queries a lookup keeps active (not yet past the
	// adaptive short timeout), in every lookup, internal ones included.
	// Zero means 8: in live traces against libtorrent (DESIGN.md, *Lookup
	// parallelism*), a hit took about 1.5 times libtorrent's median at 8,
	// against 1.7 at 5 and 1.1 to 1.2 at 12, for 28 queries against 20
	// and 37. A read-only node's idle traffic, one 40-minute run at each,
	// didn't move with it.
	Alpha int
	// MaxInflight bounds the queries one lookup has unanswered at once,
	// those past the short timeout included; zero means 16.
	MaxInflight int
	// QueryTimeout is how long a query waits for its response before it
	// counts as failed; zero means DefaultQueryTimeout.
	QueryTimeout time.Duration
	// ShortTimeout is the most a lookup query may go unanswered before the
	// lookup stops counting it as active and widens: the node adapts it to
	// measured round trips, down to 250 ms.
	ShortTimeout time.Duration
	// LookupTimeout bounds a whole lookup; zero means 30 seconds.
	LookupTimeout time.Duration
	// MaxLookups bounds concurrent lookups, internal ones included; past
	// it an operation fails with ErrBusy. Zero means 16.
	MaxLookups int
	// MaxCandidates bounds a lookup's candidate list. A full list takes a
	// newcomer only in place of a failed one or an unqueried farthest, so
	// it must not fill with nodes answered or in flight: zero means 512,
	// room for a wide lookup's referrals (41 queries at Alpha 12's p90, up
	// to 8 each). At 128 such a lookup filled up, refused every nearer
	// referral, and settled short of the nodes holding the value
	// (DESIGN.md, *Lookup parallelism*).
	MaxCandidates int
	// MaxTransactions bounds the queries the node has unanswered at once;
	// zero means room for every lookup's (MaxLookups times MaxInflight,
	// and some over), at least 512. Set or not, it is at most 32768,
	// which a large MaxLookups can exceed.
	MaxTransactions int
	// MaxItems bounds the items the node stores for others; zero means
	// 4096.
	MaxItems int
	// ItemLifetime is how long a stored item is kept after its last put;
	// zero means 2 hours, as in BEP 44.
	ItemLifetime time.Duration
	// RepublishInterval is how often the node puts again what it
	// publishes; zero means 30 minutes.
	RepublishInterval time.Duration
	// RefreshInterval is how often maintenance looks up toward our own ID
	// while the table is shallow, as libtorrent does every 10 minutes, and
	// gives each far bucket with fewer than K nodes, up to the first sparse
	// one past libtorrent's depth, a fill lookup (every one in that range
	// while isolated). Between them it queries one node a
	// MaintenanceInterval.
	RefreshInterval time.Duration
	// QuestionableAfter is how long a routing contact may stay silent
	// before maintenance pings it; zero means 15 minutes.
	QuestionableAfter time.Duration
	// MaintenanceInterval is how often maintenance runs; zero means 5
	// seconds.
	MaintenanceInterval time.Duration
	// TokenRotation is how often the secret behind write tokens changes;
	// zero means 5 minutes.
	TokenRotation time.Duration
	// EvictAfterFailures is how many queries in a row a routing contact
	// may fail before it is evicted; zero means 2.
	EvictAfterFailures int
	// KeepaliveInterval is how often a listening provider polls its record
	// holders, holding its NAT mappings to them open. It must beat the NAT's
	// UDP mapping timeout; longer looks more like ordinary DHT traffic.
	KeepaliveInterval time.Duration
	// Routers relay for peer pairs that cannot punch a direct path, unless
	// DisableRelay is set. RelayRate caps each pair's bytes per second and
	// MaxRelayPairs the pairs relayed at once, bounding a volunteer's cost.
	DisableRelay bool
	// RelayRate is in bytes per second for each pair; zero means 512 KiB.
	RelayRate int
	// MaxRelayPairs is zero for 16.
	MaxRelayPairs int
}

// DefaultShortTimeout and DefaultQueryTimeout are ShortTimeout and
// QueryTimeout when they're zero.
const (
	DefaultShortTimeout = time.Second
	DefaultQueryTimeout = 3 * time.Second
)

func (c *Config) setDefaults() {
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	dur := func(v *time.Duration, d time.Duration) {
		if *v == 0 {
			*v = d
		}
	}
	def(&c.K, 8)
	def(&c.Alpha, 8)
	def(&c.MaxInflight, 16)
	def(&c.MaxLookups, 16)
	def(&c.MaxCandidates, 512)
	// Room for every lookup's queries in flight, plus puts, keepalives and
	// offers.
	// Transaction IDs are 16 bits; stay well inside them.
	def(&c.MaxTransactions, max(512, c.MaxLookups*c.MaxInflight+128))
	c.MaxTransactions = min(c.MaxTransactions, 1<<15) // set or not
	def(&c.MaxItems, 4096)
	def(&c.EvictAfterFailures, 2)
	dur(&c.QueryTimeout, DefaultQueryTimeout)
	dur(&c.ShortTimeout, DefaultShortTimeout)
	dur(&c.LookupTimeout, 30*time.Second)
	dur(&c.ItemLifetime, 2*time.Hour)
	dur(&c.RepublishInterval, 30*time.Minute)
	dur(&c.RefreshInterval, 10*time.Minute)
	dur(&c.QuestionableAfter, 15*time.Minute)
	dur(&c.MaintenanceInterval, 5*time.Second)
	dur(&c.TokenRotation, 5*time.Minute)
	dur(&c.KeepaliveInterval, 25*time.Second)
	def(&c.RelayRate, 512<<10)
	def(&c.MaxRelayPairs, 16)
	if c.Version == nil {
		c.Version = DefaultVersion
	}
	if c.Rand == nil {
		c.Rand = rand.New(rand.NewChaCha8(cryptoSeed()))
	}
}
