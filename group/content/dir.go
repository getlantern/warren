package content

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// DirStore is a Store in a directory of its own (a subdirectory of an
// app's data directory, say: opening it clears what it doesn't recognise
// as finished), so what a member holds outlasts the process. Each blob is a directory named by
// its ID in hex, holding its description and one file per piece held: the
// piece's proof, if it came with one, then its ciphertext. A piece is held
// exactly when its file exists and reads whole, so what's held, a piece's
// bytes and its proof can't disagree, and a piece file is written whole
// (to a temporary file, synced, then renamed) before it's reported stored.
// A blob sealed here is assembled in a temporary directory and moved into
// place on Commit.
//
// Content is addressed by its ID, so a Commit over a held blob replaces
// its pieces with the ones just sealed (which need no proof), repairing
// any damage. Put replaces a held piece (a repair), so its caller verifies
// what it puts. A blob whose description is damaged (only outside damage
// can do that: it's written whole) is as good as gone, its pieces being of
// no use without it: it's dropped like an unfinished one, and stored again
// as it's fetched or sealed.
//
// Whether a piece is held is asked of its file every time (its header and
// size, not its bytes), so nothing cached can go stale. A rename is
// reported done once it lands; the directory sync that makes it survive a
// power loss is best effort.
//
// One DirStore must own its directory. Opening it removes what an
// interrupted write or outside damage left: its temporary files, and blob
// directories with no description, a damaged one, or no piece file at
// all. One whose description can't be read for now is left alone.
type DirStore struct {
	root string

	mu    sync.Mutex  // orders writes; reads take it only to find a description
	infos map[ID]Blob // descriptions, which never change once written
}

const (
	dirTmp      = "tmp"
	dirInfoFile = "info"
	// A piece file is a header byte, the proof's hashes, and the
	// ciphertext; named by the piece's index in decimal. The header counts
	// the hashes, or is noProof for a piece stored without one (sealed
	// here): an empty proof (a one-piece blob's) isn't none.
	noProof        = 0xFF
	maxProofHashes = noProof - 1
)

// NewDirStore opens (creating, if need be) a DirStore in dir.
func NewDirStore(dir string) (*DirStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("content: opening the store: %w", err)
	}
	tmp := filepath.Join(dir, dirTmp)
	if err := removeAll(tmp); err != nil {
		return nil, fmt.Errorf("content: clearing the store's temporary files: %w", err)
	}
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return nil, fmt.Errorf("content: opening the store: %w", err)
	}
	s := &DirStore{root: dir, infos: map[ID]Blob{}}
	ids, err := s.blobIDs()
	if err != nil {
		return nil, fmt.Errorf("content: opening the store: %w", err)
	}
	for _, id := range ids {
		// No description is a create that didn't finish, a damaged one is
		// as good as none, and a description with no piece file at all is
		// one whose first piece wasn't stored. One whose description can't
		// be read for now is left alone: its pieces may be intact.
		st := s.description(id)
		if st == descMissing || st == descDamaged || (st == descGood && s.noPieceFiles(id)) {
			if err := removeAll(s.blobDir(id)); err != nil {
				return nil, fmt.Errorf("content: clearing an unfinished blob: %w", err)
			}
		}
	}
	return s, nil
}

// blobIDs lists the blob directories present.
func (s *DirStore) blobIDs() ([]ID, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, err
	}
	var out []ID
	for _, e := range entries {
		var id ID
		if !e.IsDir() || len(e.Name()) != 2*len(id) {
			continue
		}
		if _, err := hex.Decode(id[:], []byte(e.Name())); err == nil {
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *DirStore) blobDir(id ID) string { return filepath.Join(s.root, hex.EncodeToString(id[:])) }

func (s *DirStore) pieceFile(id ID, i uint32) string {
	return filepath.Join(s.blobDir(id), strconv.FormatUint(uint64(i), 10))
}

// The states a blob directory's description can be in.
const (
	descMissing    = iota // none: a create that didn't finish
	descGood              // reads, and describes a valid blob
	descDamaged           // reads, but isn't a valid description
	descUnreadable        // can't be read for now
)

// description is the state of blob id's description.
func (s *DirStore) description(id ID) int {
	raw, err := readHead(filepath.Join(s.blobDir(id), dirInfoFile), infoLen+1)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return descMissing
	case err != nil:
		return descUnreadable
	case len(raw) != infoLen:
		return descDamaged
	}
	if _, err := Pieces(binary.BigEndian.Uint64(raw), binary.BigEndian.Uint32(raw[8:])); err != nil {
		return descDamaged
	}
	return descGood
}

// noPieceFiles reports whether blob id's directory lists no piece file,
// whole or not; false if it can't be listed.
func (s *DirStore) noPieceFiles(id ID) bool {
	entries, err := os.ReadDir(s.blobDir(id))
	if err != nil {
		return false
	}
	for _, e := range entries {
		if _, err := strconv.ParseUint(e.Name(), 10, 32); err == nil && !e.IsDir() {
			return false
		}
	}
	return true
}

// info is blob id's description, if its directory has a readable one. mu
// held.
func (s *DirStore) info(id ID) (Blob, bool) {
	if b, ok := s.infos[id]; ok {
		return b, true
	}
	raw, err := readHead(filepath.Join(s.blobDir(id), dirInfoFile), infoLen+1)
	if err != nil || len(raw) != infoLen {
		return Blob{}, false
	}
	b := Blob{ID: id, Size: binary.BigEndian.Uint64(raw), PieceSize: binary.BigEndian.Uint32(raw[8:])}
	if _, err := Pieces(b.Size, b.PieceSize); err != nil {
		return Blob{}, false
	}
	s.infos[id] = b
	return b, true
}

// described is blob id's description, taking mu.
func (s *DirStore) described(id ID) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info(id)
}

// proofHashes is how many proof hashes a piece file's header says follow.
func proofHashes(hdr byte) int {
	if hdr == noProof {
		return 0
	}
	return int(hdr)
}

// pieceWhole reports whether piece i's file has the exact shape readPiece
// takes (its header, and the size that header calls for), reading only the
// header.
func (s *DirStore) pieceWhole(b Blob, i uint32) bool {
	n, _ := Pieces(b.Size, b.PieceSize)
	if i >= n {
		return false
	}
	f, err := openShared(s.pieceFile(b.ID, i))
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [1]byte
	if _, err := f.Read(hdr[:]); err != nil {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Size() == int64(1+proofHashes(hdr[0])*len(Hash{})+PieceLen(b.Size, b.PieceSize, i))
}

// infoLen is a description's length: the blob's size and its piece size.
const infoLen = 12

// readHead reads at most max bytes of the file at path, opened to share
// deletion (openShared).
func readHead(path string, max int64) ([]byte, error) {
	f, err := openShared(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

func encodeInfo(b Blob) []byte {
	var raw [infoLen]byte
	binary.BigEndian.PutUint64(raw[:], b.Size)
	binary.BigEndian.PutUint32(raw[8:], b.PieceSize)
	return raw[:]
}

// encodePiece is a piece file's content: proof nil for none.
func encodePiece(piece []byte, proof []Hash) []byte {
	out := make([]byte, 0, 1+len(proof)*len(Hash{})+len(piece))
	if proof == nil {
		out = append(out, noProof)
	} else {
		out = append(out, byte(len(proof)))
	}
	for _, h := range proof {
		out = append(out, h[:]...)
	}
	return append(out, piece...)
}

// readPiece reads piece i of b: its ciphertext and proof (nil for none).
// A file that's missing, unreadable, or not a whole piece of b reads as
// not held.
func (s *DirStore) readPiece(b Blob, i uint32) ([]byte, []Hash, bool) {
	if n, _ := Pieces(b.Size, b.PieceSize); i >= n {
		return nil, nil, false // no such piece: a file left from a longer blob isn't one
	}
	// Read no more than the largest proof and the piece allow, and a byte
	// past: a longer file is damaged, and isn't read whole to find out.
	raw, err := readHead(s.pieceFile(b.ID, i), int64(1+0xFF*len(Hash{})+PieceLen(b.Size, b.PieceSize, i)+1))
	if err != nil || len(raw) < 1 {
		return nil, nil, false
	}
	hashes := proofHashes(raw[0])
	body := raw[1:]
	if len(body) < hashes*len(Hash{}) {
		return nil, nil, false
	}
	var proof []Hash
	if raw[0] != noProof {
		proof = make([]Hash, hashes) // empty, not nil, for an empty proof
		for k := range proof {
			copy(proof[k][:], body[k*len(Hash{}):])
		}
	}
	piece := body[hashes*len(Hash{}):]
	if len(piece) != PieceLen(b.Size, b.PieceSize, i) {
		return nil, nil, false
	}
	return piece, proof, true
}

// Create starts writing a blob.
func (s *DirStore) Create() (BlobWriter, error) {
	stage, err := os.MkdirTemp(filepath.Join(s.root, dirTmp), "blob-*")
	if err != nil {
		return nil, fmt.Errorf("content: starting a blob: %w", err)
	}
	return &dirWriter{s: s, stage: stage}, nil
}

// Put stores piece i of blob b with its proof, replacing any held.
func (s *DirStore) Put(b Blob, i uint32, piece []byte, proof []Hash) error {
	n, err := Pieces(b.Size, b.PieceSize)
	if err != nil {
		return err
	}
	switch {
	case i >= n:
		return fmt.Errorf("content: piece %d is past blob %x's %d", i, b.ID[:4], n)
	case len(piece) != PieceLen(b.Size, b.PieceSize, i):
		return fmt.Errorf("content: piece %d of blob %x is %d bytes, not %d", i, b.ID[:4], len(piece), PieceLen(b.Size, b.PieceSize, i))
	case len(proof) > maxProofHashes:
		return fmt.Errorf("content: piece %d's proof has %d hashes, more than %d", i, len(proof), maxProofHashes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Read afresh before every write, not from the cache: a description
	// changed or damaged since must be caught here (a mismatch is refused
	// below, a damaged one dropped by create), not stored into.
	delete(s.infos, b.ID)
	held, ok := s.info(b.ID)
	created := false
	switch {
	case !ok:
		if created, err = s.create(b); err != nil {
			return fmt.Errorf("content: storing piece %d: %w", i, err)
		}
	case held != b:
		// One ID, two descriptions: what's held stays (transfer refuses a
		// conflicting fetch the same way).
		return fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
	}
	if err := s.writeAtomic(s.pieceFile(b.ID, i), encodePiece(piece, proof)); err != nil {
		if created { // no piece: not left behind, unlisted, forever
			delete(s.infos, b.ID)
			_ = removeAll(s.blobDir(b.ID))
		}
		return fmt.Errorf("content: storing piece %d: %w", i, err)
	}
	return nil
}

// create makes blob b's directory and description, reporting whether it
// made them (false: b was held after all). mu held.
func (s *DirStore) create(b Blob) (bool, error) {
	dir := s.blobDir(b.ID)
	if held, err := s.clearUnfinished(b); err != nil || held {
		return false, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return false, err
	}
	if err := s.writeAtomic(filepath.Join(dir, dirInfoFile), encodeInfo(b)); err != nil {
		_ = removeAll(dir)
		return false, err
	}
	_ = syncDir(s.root) // the new directory's entry: best effort, as every sync
	s.infos[b.ID] = b
	return true, nil
}

// clearUnfinished readies blob b's directory: none there, it reports
// false; one with no description (a create that didn't finish) or a
// damaged one (its pieces of no use without it) is removed; one whose
// description is b's is held, reporting true (a read that failed a moment
// ago); one with another description, or one it can't read for now, is
// refused, left alone. mu held.
func (s *DirStore) clearUnfinished(b Blob) (bool, error) {
	dir := s.blobDir(b.ID)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	switch s.description(b.ID) {
	case descMissing, descDamaged:
		return false, removeAll(dir)
	case descUnreadable:
		return false, fmt.Errorf("content: blob %x is held but can't be read now", b.ID[:4])
	}
	raw, err := readHead(filepath.Join(dir, dirInfoFile), infoLen+1)
	if err != nil {
		return false, fmt.Errorf("content: blob %x is held but can't be read now: %w", b.ID[:4], err)
	}
	held := Blob{ID: b.ID, Size: binary.BigEndian.Uint64(raw), PieceSize: binary.BigEndian.Uint32(raw[8:])}
	if held != b {
		return false, fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
	}
	s.infos[b.ID] = b
	return true, nil
}

// Get returns piece i of blob id.
func (s *DirStore) Get(id ID, i uint32) ([]byte, error) {
	b, ok := s.described(id)
	if !ok {
		return nil, ErrNotStored
	}
	piece, _, ok := s.readPiece(b, i)
	if !ok {
		return nil, ErrNotStored
	}
	return piece, nil
}

// Has reports whether piece i of blob id is stored: its file has a whole
// piece's shape.
func (s *DirStore) Has(id ID, i uint32) bool {
	b, ok := s.described(id)
	return ok && s.pieceWhole(b, i)
}

// Proof returns piece i's stored proof, reading only its header and
// hashes (the file's size checks the piece's shape).
func (s *DirStore) Proof(id ID, i uint32) ([]Hash, bool) {
	b, ok := s.described(id)
	if !ok {
		return nil, false
	}
	n, _ := Pieces(b.Size, b.PieceSize)
	if i >= n {
		return nil, false
	}
	f, err := openShared(s.pieceFile(id, i))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var hdr [1]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil || hdr[0] == noProof {
		return nil, false // unreadable, or stored without one
	}
	fi, err := f.Stat()
	if err != nil || fi.Size() != int64(1+int(hdr[0])*len(Hash{})+PieceLen(b.Size, b.PieceSize, i)) {
		return nil, false
	}
	raw := make([]byte, int(hdr[0])*len(Hash{}))
	if _, err := io.ReadFull(f, raw); err != nil {
		return nil, false
	}
	proof := make([]Hash, hdr[0]) // empty, not nil, for an empty proof
	for k := range proof {
		copy(proof[k][:], raw[k*len(Hash{}):])
	}
	return proof, true
}

// Blobs lists the blobs held, in part or whole.
func (s *DirStore) Blobs() []Blob {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids, err := s.blobIDs()
	if err != nil {
		return nil
	}
	var out []Blob
	for _, id := range ids {
		if b, ok := s.info(id); ok && s.anyPiece(b) {
			out = append(out, b)
		}
	}
	return out
}

// Info describes blob id, if at least a piece of it is stored.
func (s *DirStore) Info(id ID) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.info(id); ok && s.anyPiece(b) {
		return b, true
	}
	return Blob{}, false
}

// anyPiece reports whether b holds a whole piece, stopping at the first.
func (s *DirStore) anyPiece(b Blob) bool {
	d, err := os.Open(s.blobDir(b.ID))
	if err != nil {
		return false
	}
	defer d.Close()
	for {
		entries, err := d.ReadDir(32)
		for _, e := range entries {
			if i, err := strconv.ParseUint(e.Name(), 10, 32); err == nil && !e.IsDir() && s.pieceWhole(b, uint32(i)) {
				return true
			}
		}
		if err != nil {
			return false
		}
	}
}

// Pieces lists the pieces of blob id stored: as costly as what's held,
// not the blob's size.
func (s *DirStore) Pieces(id ID) []uint32 {
	b, ok := s.described(id)
	if !ok {
		return nil
	}
	entries, err := os.ReadDir(s.blobDir(id))
	if err != nil {
		return nil
	}
	var out []uint32
	for _, e := range entries {
		if i, err := strconv.ParseUint(e.Name(), 10, 32); err == nil && !e.IsDir() && s.pieceWhole(b, uint32(i)) {
			out = append(out, uint32(i))
		}
	}
	return out
}

// Delete drops blob id.
func (s *DirStore) Delete(id ID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.infos, id)
	if err := removeAll(s.blobDir(id)); err != nil {
		return fmt.Errorf("content: deleting blob %x: %w", id[:4], err)
	}
	_ = syncDir(s.root) // best effort: the directory is gone
	return nil
}

// dirWriter assembles a sealed blob's piece files in a temporary
// directory.
type dirWriter struct {
	s     *DirStore
	stage string
	n     uint32 // pieces written
	done  bool
}

func (w *dirWriter) Put(i uint32, piece []byte) error {
	if w.done || i != w.n {
		return errors.New("content: piece out of order")
	}
	if err := writeSynced(filepath.Join(w.stage, strconv.FormatUint(uint64(i), 10)), encodePiece(piece, nil)); err != nil {
		return fmt.Errorf("content: writing piece %d: %w", i, err)
	}
	w.n++
	return nil
}

func (w *dirWriter) Commit(b Blob) error {
	if w.done {
		return errors.New("content: blob writer done")
	}
	w.done = true
	n, err := Pieces(b.Size, b.PieceSize)
	if err == nil && w.n != n {
		err = fmt.Errorf("content: sealed %d pieces, blob has %d", w.n, n)
	}
	for i := uint32(0); err == nil && i < n; i++ {
		fi, serr := os.Stat(filepath.Join(w.stage, strconv.FormatUint(uint64(i), 10)))
		if serr != nil || fi.Size() != int64(1+PieceLen(b.Size, b.PieceSize, i)) {
			err = fmt.Errorf("content: sealed piece %d doesn't fit blob %x", i, b.ID[:4])
		}
	}
	if err != nil {
		_ = removeAll(w.stage)
		return err
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	delete(w.s.infos, b.ID) // read afresh, as Put does
	held, ok := w.s.info(b.ID)
	if !ok {
		// None there, an unfinished create cleared, or held after all.
		wasHeld, err := w.s.clearUnfinished(b)
		if err != nil {
			_ = removeAll(w.stage)
			return err
		}
		held, ok = b, wasHeld
	}
	if ok {
		// Held in part already (fetched, say): every piece is replaced by
		// the one just sealed, each whole, so a damaged one is repaired
		// whatever the damage.
		defer func() { _ = removeAll(w.stage) }()
		if held != b {
			return fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
		}
		for i := range n {
			if err := rename(filepath.Join(w.stage, strconv.FormatUint(uint64(i), 10)), w.s.pieceFile(b.ID, i)); err != nil {
				return fmt.Errorf("content: committing blob %x: %w", b.ID[:4], err)
			}
		}
		_ = syncDir(w.s.blobDir(b.ID)) // best effort: the pieces are in place
		return nil
	}
	// New: its description joins the pieces, and the directory moves into
	// place in one rename, so a crash leaves it in tmp, cleared on the next
	// open, or in place and complete.
	err = writeSynced(filepath.Join(w.stage, dirInfoFile), encodeInfo(b))
	if err == nil {
		err = syncDir(w.stage)
	}
	if err == nil {
		err = rename(w.stage, w.s.blobDir(b.ID))
	}
	if err != nil {
		_ = removeAll(w.stage)
		return fmt.Errorf("content: committing blob %x: %w", b.ID[:4], err)
	}
	w.s.infos[b.ID] = b
	// In place: committed. Syncing the store's directory makes the entry
	// durable; a failure there doesn't undo the commit, so it isn't
	// reported as one.
	_ = syncDir(w.s.root)
	return nil
}

func (w *dirWriter) Abort() error {
	w.done = true
	if err := removeAll(w.stage); err != nil {
		return fmt.Errorf("content: removing an aborted blob: %w", err)
	}
	return nil
}

// writeAtomic writes data to path through a synced temporary file in tmp
// and a rename, so a crash leaves the old content or the new, never a mix,
// and the temporary file where the next open clears it.
func (s *DirStore) writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Join(s.root, dirTmp), "write-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	// In place: done. Syncing the directory makes the entry durable; a
	// failure there doesn't undo the write, so it isn't reported as one.
	_ = syncDir(filepath.Dir(path))
	return nil
}

// writeSynced writes a new file and syncs it, removing it if it fails.
func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
