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
	"github.com/getlantern/warren/group/roster"
)

// A group's directory (named by this device's member key for it):
const (
	groupsDir    = "groups"
	identityFile = "identity" // the member key's seed: as secret as the key
	rosterFile   = "roster"   // the roster's operations, in its total order
	logsFile     = "logs"     // every visible log entry, author by author
	forksFile    = "forks"    // fork proofs, two entries each
	invitesDir   = "invites"  // invites this device issued (inviteStore)
	storeDir     = "store"    // content (content.DirStore)
)

// maxRecord bounds one record read back: an operation or an entry.
const maxRecord = 1 << 20

// openGroupDir makes dir, saves the identity, and opens its content store.
func openGroupDir(dir string, me *keys.Identity) (*content.DirStore, error) {
	if err := os.MkdirAll(filepath.Join(dir, invitesDir), 0o700); err != nil {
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

// snapshot is a group's state encoded for its files: taken under the
// node's Do, written outside it.
type snapshot struct {
	roster, logs, forks []byte
}

// takeSnapshot encodes r and logs. Do held.
func takeSnapshot(r *roster.Roster, logs *memberlog.Set) (snapshot, error) {
	f, err := r.Fold()
	if err != nil {
		return snapshot{}, err
	}
	var s snapshot
	for _, o := range f.Order {
		s.roster = appendRecord(s.roster, o.Encode())
	}
	for _, a := range logs.Authors() {
		l := logs.Log(a)
		for _, e := range l.Entries() {
			s.logs = appendRecord(s.logs, e.Encode())
		}
		if p := l.Fork(); p != nil {
			s.forks = appendRecord(s.forks, p.A.Encode())
			s.forks = appendRecord(s.forks, p.B.Encode())
		}
	}
	return s, nil
}

// write saves s in dir, each file replaced whole.
func (s snapshot) write(dir string) error {
	for name, data := range map[string][]byte{rosterFile: s.roster, logsFile: s.logs, forksFile: s.forks} {
		if err := writeAtomic(filepath.Join(dir, name), data); err != nil {
			return fmt.Errorf("app: saving %s: %w", name, err)
		}
	}
	return nil
}

// loadState reads a group's identity, roster and logs back from dir.
func loadState(dir string) (*keys.Identity, *roster.Roster, *memberlog.Set, error) {
	raw, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil || len(raw) != 32 {
		return nil, nil, nil, fmt.Errorf("app: reading the identity: %w", errors.Join(err, errBadState))
	}
	me := keys.IdentityFromSeed([32]byte(raw))
	ops, err := readRecords(filepath.Join(dir, rosterFile))
	if err != nil || len(ops) == 0 {
		return nil, nil, nil, fmt.Errorf("app: reading the roster: %w", errors.Join(err, errBadState))
	}
	genesis, err := roster.Decode(ops[0])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("app: reading the roster: %w", err)
	}
	r, err := roster.New(genesis)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, b := range ops[1:] {
		o, err := roster.Decode(b)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("app: reading the roster: %w", err)
		}
		if _, err := r.Add(o); err != nil {
			return nil, nil, nil, fmt.Errorf("app: reading the roster: %w", err)
		}
	}
	logs, err := newLogs(r)
	if err != nil {
		return nil, nil, nil, err
	}
	entries, err := readRecords(filepath.Join(dir, logsFile))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("app: reading the logs: %w", err)
	}
	// Author by author, bottom up; a removed author's log is taken from
	// its recorded head down (memberlog.ErrOffChain), so what that refuses
	// is added again top down.
	var offChain []*memberlog.Entry
	for _, b := range entries {
		e, err := memberlog.Decode(b)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("app: reading the logs: %w", err)
		}
		if _, err := logs.Add(e); errors.Is(err, memberlog.ErrOffChain) {
			offChain = append(offChain, e)
		} else if err != nil {
			return nil, nil, nil, fmt.Errorf("app: reading the logs: %w", err)
		}
	}
	for i := len(offChain) - 1; i >= 0; i-- {
		if _, err := logs.Add(offChain[i]); err != nil {
			return nil, nil, nil, fmt.Errorf("app: reading the logs: %w", err)
		}
	}
	forks, err := readRecords(filepath.Join(dir, forksFile))
	if err != nil || len(forks)%2 != 0 {
		return nil, nil, nil, fmt.Errorf("app: reading the fork proofs: %w", errors.Join(err, errBadState))
	}
	for i := 0; i < len(forks); i += 2 {
		a, aerr := memberlog.Decode(forks[i])
		b, berr := memberlog.Decode(forks[i+1])
		if aerr != nil || berr != nil {
			return nil, nil, nil, fmt.Errorf("app: reading the fork proofs: %w", errors.Join(aerr, berr))
		}
		if _, err := logs.AddFork(&memberlog.ForkProof{A: a, B: b}); err != nil {
			return nil, nil, nil, fmt.Errorf("app: reading the fork proofs: %w", err)
		}
	}
	return me, r, logs, nil
}

var errBadState = errors.New("app: group state missing or damaged")

func appendRecord(b, rec []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(rec)))
	return append(b, rec...)
}

// readRecords reads the records in path; a missing file has none.
func readRecords(path string) ([][]byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for len(raw) > 0 {
		if len(raw) < 4 {
			return nil, io.ErrUnexpectedEOF
		}
		n := binary.BigEndian.Uint32(raw)
		if n > maxRecord || int(n) > len(raw)-4 {
			return nil, io.ErrUnexpectedEOF
		}
		out = append(out, raw[4:4+n])
		raw = raw[4+n:]
	}
	return out, nil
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
	if err := os.Rename(f.Name(), path); err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	return nil
}

// inviteStore keeps the invites a node issues as files in dir, one an
// invite (node.InviteStore).
type inviteStore struct{ dir string }

func (s *inviteStore) path(k keys.PublicKey) string {
	return filepath.Join(s.dir, hex.EncodeToString(k[:]))
}

func (s *inviteStore) Save(is *join.Issued) error {
	b, err := is.MarshalBinary()
	if err != nil {
		return err
	}
	return writeAtomic(s.path(is.Invite.Key), b)
}

func (s *inviteStore) Delete(k keys.PublicKey) error {
	if err := os.Remove(s.path(k)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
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
