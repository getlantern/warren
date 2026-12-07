package app

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/getlantern/warren/group/content"
	"github.com/getlantern/warren/group/join"
	"github.com/getlantern/warren/group/keys"
	"github.com/getlantern/warren/group/memberlog"
	"github.com/getlantern/warren/group/node"
	"github.com/getlantern/warren/group/roster"
)

// A group's directory (named by this device's member key for it):
const (
	groupsDir    = "groups"
	identityFile = "identity" // the member key's seed: as secret as the key
	stateFile    = "state"    // the roster, logs, fork proofs and held posts, written whole
	joinFile     = "join"     // the invite key a join used, so a retry joins as the same member
	invitesDir   = "invites"  // invites this device issued (inviteStore)
	storeDir     = "store"    // content (content.DirStore)
)

// Record kinds in the state file: each a kind byte, then a length-prefixed
// body.
const (
	recOp    = 'r' // a roster operation, in the roster's total order
	recEntry = 'e' // a log entry, shown or held past what shows
	recFork  = 'f' // one entry of a fork proof (two follow each other)
	recHeld  = 'h' // a held post: its kind byte, then its body
	recPeak  = 'p' // an author's high-water mark (memberlog.Log.Peak): its key, then the seq
	// recRestoring marks a group restoring (node.Config.Restored) until
	// the app ends it, so a restart before then restores too.
	recRestoring = 'R'
)

// maxRecord bounds one record read back: an operation or an entry.
const maxRecord = 1 << 20

// openGroupDir makes dir, saves the identity, and opens its content store.
func openGroupDir(dir string, me *keys.Identity) (*content.DirStore, error) {
	if err := mkdirDurable(filepath.Join(dir, invitesDir)); err != nil {
		return nil, err
	}
	seed := me.Seed()
	if err := writeAtomic(filepath.Join(dir, identityFile), seed[:]); err != nil {
		return nil, err
	}
	return content.NewDirStore(filepath.Join(dir, storeDir))
}

// newLogs is an empty log set given r's fold.
func newLogs(r *roster.Roster) (*memberlog.Set, error) {
	f, err := r.Fold()
	if err != nil {
		return nil, err
	}
	logs := memberlog.NewSet(r.Group())
	if err := logs.Update(f); err != nil {
		return nil, err
	}
	return logs, nil
}

// snapshot is a group's state encoded for its file: taken under the
// node's Do (or after Leave, when the roster and logs are the caller's),
// written outside it.
type snapshot []byte

// takeSnapshot encodes r, logs and the held posts.
func takeSnapshot(r *roster.Roster, logs *memberlog.Set, held []node.Held, restoring bool) (snapshot, error) {
	f, err := r.Fold()
	if err != nil {
		return nil, err
	}
	var s []byte
	for _, o := range f.Order {
		s = appendRecord(s, recOp, o.Encode())
	}
	for _, a := range logs.Authors() {
		l := logs.Log(a)
		for _, e := range l.Held() { // own entries past what shows too: forgetting them could fork the log
			s = appendRecord(s, recEntry, e.Encode())
		}
		if p := l.Fork(); p != nil {
			s = appendRecord(s, recFork, p.A.Encode())
			s = appendRecord(s, recFork, p.B.Encode())
		}
		if pk := l.Peak(); pk > 0 { // entries held once, dropped since or not: never signed again
			s = appendRecord(s, recPeak, binary.BigEndian.AppendUint64(append([]byte(nil), a[:]...), pk))
		}
	}
	for _, h := range held {
		s = appendRecord(s, recHeld, append([]byte{byte(h.Kind)}, h.Body...))
	}
	if restoring {
		s = appendRecord(s, recRestoring, nil)
	}
	return s, nil
}

// write saves s in dir, replacing the state file whole.
func (s snapshot) write(dir string) error {
	if err := writeAtomic(filepath.Join(dir, stateFile), s); err != nil {
		return fmt.Errorf("app: saving the group: %w", err)
	}
	return nil
}

// loadState reads a group's identity, roster, logs and held posts back
// from dir.
func loadState(dir string) (me *keys.Identity, r *roster.Roster, logs *memberlog.Set, held []node.Held, ownDropped bool, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil || len(raw) != 32 {
		return nil, nil, nil, nil, false, fmt.Errorf("app: reading the identity: %w", errors.Join(err, errBadState))
	}
	me = keys.IdentityFromSeed([32]byte(raw))
	recs, err := readRecords(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, nil, nil, nil, false, fmt.Errorf("app: reading the state: %w", err)
	}
	var ops, entries, forks, peaks [][]byte
	for _, rec := range recs {
		switch rec.kind {
		case recOp:
			ops = append(ops, rec.body)
		case recEntry:
			entries = append(entries, rec.body)
		case recFork:
			forks = append(forks, rec.body)
		case recPeak:
			if len(rec.body) != len(keys.PublicKey{})+8 {
				return nil, nil, nil, nil, false, errBadState
			}
			peaks = append(peaks, rec.body)
		case recHeld:
			if len(rec.body) < 1 {
				return nil, nil, nil, nil, false, errBadState
			}
			if k := memberlog.Kind(rec.body[0]); k == memberlog.App || k == memberlog.Blob { // others can't be posted: left out
				held = append(held, node.Held{Kind: k, Body: rec.body[1:]})
			}
		case recRestoring:
			ownDropped = true // restoring when saved: still, until the app ends it
		}
	}
	if len(ops) == 0 {
		return nil, nil, nil, nil, false, fmt.Errorf("app: reading the roster: %w", errBadState)
	}
	genesis, err := roster.Decode(ops[0])
	if err != nil {
		return nil, nil, nil, nil, false, fmt.Errorf("app: reading the roster: %w", err)
	}
	r, err = roster.New(genesis)
	if err != nil {
		return nil, nil, nil, nil, false, err
	}
	for _, b := range ops[1:] {
		o, err := roster.Decode(b)
		if err != nil {
			return nil, nil, nil, nil, false, fmt.Errorf("app: reading the roster: %w", err)
		}
		if _, err := r.Add(o); err != nil {
			return nil, nil, nil, nil, false, fmt.Errorf("app: reading the roster: %w", err)
		}
	}
	logs, err = newLogs(r)
	if err != nil {
		return nil, nil, nil, nil, false, err
	}
	// Author by author, bottom up, as the logs held them (memberlog
	// Restore: a removed author's entries held before its removal stay).
	for _, b := range entries {
		e, err := memberlog.Decode(b)
		if err != nil {
			return nil, nil, nil, nil, false, fmt.Errorf("app: reading the logs: %w", err)
		}
		_, err = logs.Restore(e)
		switch {
		case errors.Is(err, memberlog.ErrNotWriter), errors.Is(err, memberlog.ErrUnknownEpoch),
			errors.Is(err, memberlog.ErrTooFar), errors.Is(err, memberlog.ErrPastCutoff):
			// Held once but not taken now (its author since made a mirror,
			// say): left out, as a peer's sync would leave it. One of this
			// device's own is reported, so it starts restoring.
			if e.Author == me.Public() {
				ownDropped = true
			}
		case err != nil:
			return nil, nil, nil, nil, false, fmt.Errorf("app: reading the logs: %w", err)
		}
	}
	for _, b := range peaks {
		logs.RestorePeak(keys.PublicKey(b[:len(keys.PublicKey{})]), binary.BigEndian.Uint64(b[len(keys.PublicKey{}):]))
	}
	if len(forks)%2 != 0 {
		return nil, nil, nil, nil, false, fmt.Errorf("app: reading the fork proofs: %w", errBadState)
	}
	for i := 0; i < len(forks); i += 2 {
		a, aerr := memberlog.Decode(forks[i])
		b, berr := memberlog.Decode(forks[i+1])
		if aerr != nil || berr != nil {
			return nil, nil, nil, nil, false, fmt.Errorf("app: reading the fork proofs: %w", errors.Join(aerr, berr))
		}
		if _, err := logs.RestoreFork(&memberlog.ForkProof{A: a, B: b}); err != nil {
			return nil, nil, nil, nil, false, fmt.Errorf("app: reading the fork proofs: %w", err)
		}
	}
	return me, r, logs, held, ownDropped, nil
}

var errBadState = errors.New("app: group state missing or damaged")

func appendRecord(b []byte, kind byte, rec []byte) []byte {
	b = append(b, kind)
	b = binary.BigEndian.AppendUint32(b, uint32(len(rec)))
	return append(b, rec...)
}

type record struct {
	kind byte
	body []byte
}

// readRecords reads the records in path.
func readRecords(path string) ([]record, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []record
	for len(raw) > 0 {
		if len(raw) < 5 {
			return nil, io.ErrUnexpectedEOF
		}
		n := binary.BigEndian.Uint32(raw[1:])
		if n > maxRecord || int(n) > len(raw)-5 {
			return nil, io.ErrUnexpectedEOF
		}
		out = append(out, record{raw[0], raw[5 : 5+n]})
		raw = raw[5+n:]
	}
	return out, nil
}

// mkdirDurable makes path and any missing parents, syncing the directory
// each new one was made in, so a power cut can't undo the links (and lose
// a group's identity with its directory).
func mkdirDurable(path string) error {
	path = filepath.Clean(path)
	if fi, err := os.Stat(path); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("app: %s isn't a directory", path)
		}
		// Synced again: an earlier attempt may have made it and failed
		// to sync its link.
		return syncDir(filepath.Dir(path))
	}
	parent := filepath.Dir(path)
	if parent != path {
		if err := mkdirDurable(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDir(parent)
}

// writeAtomic writes data to path through a temporary file and a rename.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	if err := rename(f.Name(), path); err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	return syncDir(filepath.Dir(path)) // the rename too, or a power cut can undo it
}

// inviteStore keeps the invites a node issues as files in dir, one an
// invite (node.InviteStore).
type inviteStore struct {
	dir   string
	fence *fence // the group's, if set: nothing written once it closes
}

func (s *inviteStore) path(k keys.PublicKey) string {
	return filepath.Join(s.dir, hex.EncodeToString(k[:]))
}

func (s *inviteStore) Save(is *join.Issued) error {
	b, err := is.MarshalBinary()
	if err != nil {
		return err
	}
	return s.fenced(func() error { return writeAtomic(s.path(is.Invite.Key), b) })
}

func (s *inviteStore) Delete(k keys.PublicKey) error {
	return s.fenced(func() error {
		if err := os.Remove(s.path(k)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// fenced runs op through the group's fence, if the store has one.
func (s *inviteStore) fenced(op func() error) error {
	if s.fence == nil {
		return op()
	}
	return s.fence.write(op)
}

// load reads every saved invite back.
func (s *inviteStore) load() ([]*join.Issued, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []*join.Issued
	for _, e := range entries {
		if e.IsDir() || len(e.Name()) != 64 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var is join.Issued
		if err := is.UnmarshalBinary(raw); err != nil {
			return nil, fmt.Errorf("app: invite %s: %w", e.Name(), err)
		}
		out = append(out, &is)
	}
	return out, nil
}
