// Package join is how a device joins a group, or rejoins one after being
// away past the grace window, by invite (docs/groups-design.md, *Invites*).
//
// An admin issues an Invite: an invite key whose private half it keeps, a
// random invite secret I, an expiry, the group's name, and bootstrap hints,
// handed to the joiner out of band as a link. It carries neither G nor any
// member key. The admin listens under the invite key blinded per period
// with I, which the joiner computes from the link; over that connection the
// two run a join session (Serve and Join), which carries only the request
// and its answer and serves no member data.
package join

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/getlantern/warren/bencode"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/roster"
)

// MaxHints bounds an invite's bootstrap hints.
const MaxHints = 16

const linkPrefix = "warren-invite:1:"

// maxLinkBytes bounds a link's decoded payload.
const maxLinkBytes = 4096

// ErrBadLink means a link that doesn't parse as an invite.
var ErrBadLink = errors.New("join: bad invite link")

// Invite is what a joiner is handed.
type Invite struct {
	Key     keys.PublicKey // the invite key's public half
	Secret  [32]byte       // the invite secret I
	Expires int64          // Unix seconds
	Name    string         // the group's display name
	// Hints are DHT nodes the joiner can bootstrap from, at most MaxHints.
	Hints []netip.AddrPort
}

// Listener is the key the admin listens under for this invite in period p:
// the invite key blinded with I, so it can't be linked to the invite key
// without the link.
func (iv Invite) Listener(p uint64) (keys.PublicKey, error) {
	return iv.Key.Blind(keys.InviteBlind(iv.Secret, p))
}

// Link encodes the invite as a string for a link or a QR code.
func (iv Invite) Link() string {
	hints := bencode.Value{Kind: bencode.List}
	for _, h := range iv.Hints {
		b, _ := h.MarshalBinary()
		hints.List = append(hints.List, bencode.Value{Kind: bencode.String, Str: b})
	}
	str := func(b []byte) bencode.Value { return bencode.Value{Kind: bencode.String, Str: b} }
	d := bencode.Value{Kind: bencode.Dict, Dict: []bencode.Pair{
		{Key: []byte("e"), Value: bencode.Value{Kind: bencode.Int, Int: iv.Expires}},
		{Key: []byte("h"), Value: hints},
		{Key: []byte("i"), Value: str(iv.Key[:])},
		{Key: []byte("n"), Value: str([]byte(iv.Name))},
		{Key: []byte("s"), Value: str(iv.Secret[:])},
	}}
	return linkPrefix + base64.RawURLEncoding.EncodeToString(bencode.Append(nil, d))
}

// ParseLink decodes a link made by Link.
func ParseLink(s string) (Invite, error) {
	var iv Invite
	rest, ok := strings.CutPrefix(s, linkPrefix)
	if !ok || len(rest) > base64.RawURLEncoding.EncodedLen(maxLinkBytes) { // before decoding it
		return iv, ErrBadLink
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(raw) > maxLinkBytes {
		return iv, ErrBadLink
	}
	v, err := bencode.DecodeLimit(raw, 64)
	if err != nil || v.Kind != bencode.Dict {
		return iv, ErrBadLink
	}
	get := func(k string, kind bencode.Kind) (bencode.Value, bool) {
		x, ok := v.Get(k)
		return x, ok && x.Kind == kind
	}
	e, okE := get("e", bencode.Int)
	h, okH := get("h", bencode.List)
	i, okI := get("i", bencode.String)
	n, okN := get("n", bencode.String)
	sec, okS := get("s", bencode.String)
	if !okE || !okH || !okI || !okN || !okS || len(v.Dict) != 5 ||
		e.Int <= 0 || len(i.Str) != 32 || len(sec.Str) != 32 || len(n.Str) > roster.MaxName || len(h.List) > MaxHints {
		return iv, ErrBadLink
	}
	iv.Expires, iv.Name = e.Int, string(n.Str)
	copy(iv.Key[:], i.Str)
	copy(iv.Secret[:], sec.Str)
	if iv.Key.Valid() != nil {
		return iv, ErrBadLink
	}
	for _, x := range h.List {
		var a netip.AddrPort
		if x.Kind != bencode.String || a.UnmarshalBinary(x.Str) != nil || !a.IsValid() {
			return iv, ErrBadLink
		}
		iv.Hints = append(iv.Hints, a)
	}
	return iv, nil
}

// RetryGrace is how long past an invite's expiry its admin keeps the
// invite key and keeps listening, so a joiner whose answer was lost near
// the expiry can still ask again, unless a removal kills the invite first.
// It is a deadline: past it, admission refuses a retry, and a session
// still open is ended.
const RetryGrace = time.Hour

// Deadline is when an invite's retry grace ends: RetryGrace past its
// expiry. From then on, no request under the invite is admitted, and a
// session's answer is cut off there, or never sent.
func (iv Invite) Deadline() time.Time {
	return time.Unix(iv.Expires, 0).Add(RetryGrace)
}

// Issued is an invite with the admin's private half: the invite key it
// listens under. The admin keeps it, and keeps listening, until RetryGrace
// past the invite's expiry, even once it is spent, so a joiner whose answer
// was lost can ask again (Serve answers it whatever the invite's state,
// until its Deadline);
// group/node stops listening at once when a removal kills the invite, or
// its record no longer counts, so a joiner then needs a fresh invite.
type Issued struct {
	// Invite is what the joiner is handed, and Key the invite key's
	// private half.
	Invite Invite
	Key    *keys.Identity
	// Answered is the rejoiners this invite answered with the roster alone;
	// pass it as AdminConfig.Answered. It is lost on a restart unless the
	// Issued is kept (MarshalBinary), saved through AdminConfig.Persist
	// before each such answer goes out.
	Answered Answered
}

// MarshalBinary encodes the issued invite, its private key and the
// rejoiners it answered with the roster alone, for the admin to keep across
// a restart. It holds the invite key's private half: keep it as secret as
// a member key.
func (is *Issued) MarshalBinary() ([]byte, error) {
	str := func(b []byte) bencode.Value { return bencode.Value{Kind: bencode.String, Str: b} }
	answered := bencode.Value{Kind: bencode.List}
	for _, k := range is.Answered.list() {
		answered.List = append(answered.List, str(k[:]))
	}
	seed := is.Key.Seed()
	return bencode.Append(nil, bencode.Value{Kind: bencode.Dict, Dict: []bencode.Pair{
		{Key: []byte("a"), Value: answered},
		{Key: []byte("k"), Value: str(seed[:])},
		{Key: []byte("l"), Value: str([]byte(is.Invite.Link()))},
	}}), nil
}

// UnmarshalBinary decodes what MarshalBinary made, refusing an encoding
// whose key isn't the invite's.
func (is *Issued) UnmarshalBinary(b []byte) error {
	v, err := bencode.DecodeLimit(b, maxAnsweredKeys+8)
	if err != nil || v.Kind != bencode.Dict || len(v.Dict) != 3 {
		return ErrBadIssued
	}
	a, okA := v.Get("a")
	k, okK := v.Get("k")
	l, okL := v.Get("l")
	if !okA || !okK || !okL || a.Kind != bencode.List || len(a.List) > maxAnsweredKeys ||
		k.Kind != bencode.String || len(k.Str) != 32 || l.Kind != bencode.String {
		return ErrBadIssued
	}
	iv, err := ParseLink(string(l.Str))
	if err != nil {
		return ErrBadIssued
	}
	key := keys.IdentityFromSeed([32]byte(k.Str))
	if key.Public() != iv.Key {
		return ErrBadIssued
	}
	var answered Answered
	for _, x := range a.List {
		var m keys.PublicKey
		if x.Kind != bencode.String || len(x.Str) != len(m) {
			return ErrBadIssued
		}
		copy(m[:], x.Str)
		if m.Valid() != nil {
			return ErrBadIssued
		}
		answered.add(m)
	}
	is.Invite, is.Key = iv, key
	is.Answered.replace(&answered)
	return nil
}

// ErrBadIssued means an encoding that isn't an issued invite's.
var ErrBadIssued = errors.New("join: bad issued invite")

// maxAnsweredKeys bounds the rejoiners an encoded issued invite holds.
const maxAnsweredKeys = 1 << 16

// Listener is the signer the admin listens under in period p (see
// Invite.Listener).
func (is *Issued) Listener(p uint64) keys.Signer {
	return is.Key.Blind(keys.InviteBlind(is.Invite.Secret, p))
}

// Issue makes an invite admitting up to uses joiners and rejoiners for ttl
// (its expiry rounded up to the whole second),
// and records it in w's roster with an invite operation, which it returns
// for the caller to share with members. w.Me must be an owner or admin.
// random defaults to crypto/rand.
func Issue(w *roster.Writer, uses uint32, ttl time.Duration, hints []netip.AddrPort, random io.Reader) (*Issued, *roster.Op, error) {
	if random == nil {
		random = rand.Reader
	}
	if len(hints) > MaxHints || ttl <= 0 {
		return nil, nil, roster.ErrNotAllowed
	}
	for _, h := range hints {
		if !h.IsValid() { // ParseLink would refuse the link
			return nil, nil, roster.ErrNotAllowed
		}
	}
	key, err := keys.NewIdentity(random)
	if err != nil {
		return nil, nil, err
	}
	var secret [32]byte
	if _, err := io.ReadFull(random, secret[:]); err != nil {
		return nil, nil, err
	}
	now := time.Now()
	if w.Now != nil {
		now = w.Now()
	}
	// Rounded up to the whole second, so a short ttl doesn't record an
	// invite already expired at the current second.
	end := now.Add(ttl)
	expires := end.Unix()
	if end.Nanosecond() > 0 {
		expires++
	}
	if expires <= now.Unix() {
		return nil, nil, roster.ErrNotAllowed
	}
	iv := Invite{Key: key.Public(), Secret: secret, Expires: expires, Name: w.R.Op(w.R.Group()).Name, Hints: hints}
	if _, err := ParseLink(iv.Link()); err != nil { // a hint's IPv6 zone can make it too long
		return nil, nil, roster.ErrNotAllowed
	}
	op, err := w.Invite(key.Public(), uses, expires)
	if err != nil {
		return nil, nil, err
	}
	return &Issued{Invite: iv, Key: key}, op, nil
}
