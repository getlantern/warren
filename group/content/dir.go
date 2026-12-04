package content

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// DirStore is a Store in a directory, so what a member holds outlasts the
// process (an app's data directory, say). Each blob is a directory named by
// its ID in hex, holding its description and one file per piece held: the
// piece's proof, if it came with one, then its ciphertext. A piece is held
// exactly when its file exists and reads whole, so what's held, a piece's
// bytes and its proof can't disagree, and a piece file is written whole
// (to a temporary file, synced, then renamed) before it's reported stored.
// A blob sealed here is assembled in a temporary directory and moved into
// place on Commit.
//
// Content is addressed by its ID, so a Commit over a held blob only adds
// the pieces missing. Put replaces a held piece (a repair), so its caller
// verifies what it puts.
//
// One DirStore must own its directory. Opening it removes what an
// interrupted write left: its temporary files, and blob directories with
// no description (made, nothing stored yet).
type DirStore struct {
	root string

	mu    sync.Mutex
	infos map[ID]Blob // blob descriptions read so far
}

const (
	dirTmp      = "tmp"
	dirInfoFile = "info"
	// A piece file is a byte counting the proof's hashes, the hashes, and
	// the ciphertext; named by the piece's index in decimal.
	maxProofHashes = 255
)

// NewDirStore opens (creating, if need be) a DirStore in dir.
func NewDirStore(dir string) (*DirStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("content: opening the store: %w", err)
	}
	tmp := filepath.Join(dir, dirTmp)
	if err := os.RemoveAll(tmp); err != nil {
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
		// No description is a create that didn't finish, so nothing in it
		// was reported stored. One that can't be read is left alone: its
		// pieces may be intact.
		if _, err := os.Stat(filepath.Join(s.blobDir(id), dirInfoFile)); errors.Is(err, os.ErrNotExist) {
			if err := os.RemoveAll(s.blobDir(id)); err != nil {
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

// info is blob id's description, if its directory has a readable one. mu
// held.
func (s *DirStore) info(id ID) (Blob, bool) {
	if b, ok := s.infos[id]; ok {
		return b, true
	}
	raw, err := os.ReadFile(filepath.Join(s.blobDir(id), dirInfoFile))
	if err != nil || len(raw) != 12 {
		return Blob{}, false
	}
	b := Blob{ID: id, Size: binary.BigEndian.Uint64(raw), PieceSize: binary.BigEndian.Uint32(raw[8:])}
	if _, err := Pieces(b.Size, b.PieceSize); err != nil {
		return Blob{}, false
	}
	s.infos[id] = b
	return b, true
}

func encodeInfo(b Blob) []byte {
	var raw [12]byte
	binary.BigEndian.PutUint64(raw[:], b.Size)
	binary.BigEndian.PutUint32(raw[8:], b.PieceSize)
	return raw[:]
}

// encodePiece is a piece file's content.
func encodePiece(piece []byte, proof []Hash) []byte {
	out := make([]byte, 0, 1+len(proof)*len(Hash{})+len(piece))
	out = append(out, byte(len(proof)))
	for _, h := range proof {
		out = append(out, h[:]...)
	}
	return append(out, piece...)
}

// readPiece reads piece i of b: its ciphertext and proof (nil for none).
// A file that's missing, unreadable, or not a whole piece of b reads as
// not held.
func (s *DirStore) readPiece(b Blob, i uint32) ([]byte, []Hash, bool) {
	raw, err := os.ReadFile(s.pieceFile(b.ID, i))
	if err != nil || len(raw) < 1 {
		return nil, nil, false
	}
	hashes := int(raw[0])
	body := raw[1:]
	if len(body) < hashes*len(Hash{}) {
		return nil, nil, false
	}
	var proof []Hash
	if hashes > 0 {
		proof = make([]Hash, hashes)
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
	if i >= n || len(piece) != PieceLen(b.Size, b.PieceSize, i) || len(proof) > maxProofHashes {
		return fmt.Errorf("content: piece %d of %d doesn't fit blob %x", i, len(piece), b.ID[:4])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.info(b.ID); ok {
		if held != b {
			// One ID, two descriptions: what's held stays (transfer refuses
			// a conflicting fetch the same way).
			return fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
		}
	} else if err := s.create(b); err != nil {
		return fmt.Errorf("content: storing piece %d: %w", i, err)
	}
	if err := s.writeAtomic(s.pieceFile(b.ID, i), encodePiece(piece, proof)); err != nil {
		return fmt.Errorf("content: storing piece %d: %w", i, err)
	}
	return nil
}

// create makes blob b's directory and description. mu held.
func (s *DirStore) create(b Blob) error {
	dir := s.blobDir(b.ID)
	if err := s.clearUnfinished(b.ID); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if err := s.writeAtomic(filepath.Join(dir, dirInfoFile), encodeInfo(b)); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	if err := syncDir(s.root); err != nil { // the new directory's entry
		return err
	}
	s.infos[b.ID] = b
	return nil
}

// clearUnfinished removes blob id's directory if it has no description (a
// create that didn't finish, so nothing in it was reported stored), and
// refuses if it has one it can't read: its pieces may be intact. mu held.
func (s *DirStore) clearUnfinished(id ID) error {
	dir := s.blobDir(id)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, dirInfoFile)); errors.Is(err, os.ErrNotExist) {
		return os.RemoveAll(dir)
	}
	return fmt.Errorf("content: blob %x is held but can't be read", id[:4])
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

// described is blob id's description, taking mu.
func (s *DirStore) described(id ID) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info(id)
}

// Has reports whether piece i of blob id is stored.
func (s *DirStore) Has(id ID, i uint32) bool {
	b, ok := s.described(id)
	if !ok {
		return false
	}
	_, _, ok = s.readPiece(b, i)
	return ok
}

// Proof returns piece i's stored proof.
func (s *DirStore) Proof(id ID, i uint32) ([]Hash, bool) {
	b, ok := s.described(id)
	if !ok {
		return nil, false
	}
	_, proof, ok := s.readPiece(b, i)
	if !ok || proof == nil {
		return nil, false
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
		if b, ok := s.info(id); ok && len(s.pieces(b)) > 0 {
			out = append(out, b)
		}
	}
	return out
}

// Info describes blob id, if at least a piece of it is stored.
func (s *DirStore) Info(id ID) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.info(id); ok && len(s.pieces(b)) > 0 {
		return b, true
	}
	return Blob{}, false
}

// Pieces lists the pieces of blob id stored.
func (s *DirStore) Pieces(id ID) []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.info(id)
	if !ok {
		return nil
	}
	return s.pieces(b)
}

// pieces lists b's piece files of a whole piece's size: as costly as
// what's stored, not b's size. mu held.
func (s *DirStore) pieces(b Blob) []uint32 {
	entries, err := os.ReadDir(s.blobDir(b.ID))
	if err != nil {
		return nil
	}
	n, _ := Pieces(b.Size, b.PieceSize)
	var out []uint32
	for _, e := range entries {
		i, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil || e.IsDir() || uint32(i) >= n {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Size() >= int64(1+PieceLen(b.Size, b.PieceSize, uint32(i))) {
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
	if err := os.RemoveAll(s.blobDir(id)); err != nil {
		return fmt.Errorf("content: deleting blob %x: %w", id[:4], err)
	}
	return syncDir(s.root)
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
		_ = os.RemoveAll(w.stage)
		return err
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	if held, ok := w.s.info(b.ID); ok {
		// Held in part already (fetched, say): same ID, same pieces, so
		// only the missing ones move in, each whole.
		defer func() { _ = os.RemoveAll(w.stage) }()
		if held != b {
			return fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
		}
		for i := range n {
			if _, _, ok := w.s.readPiece(b, i); ok {
				continue
			}
			if err := os.Rename(filepath.Join(w.stage, strconv.FormatUint(uint64(i), 10)), w.s.pieceFile(b.ID, i)); err != nil {
				return fmt.Errorf("content: committing blob %x: %w", b.ID[:4], err)
			}
		}
		return syncDir(w.s.blobDir(b.ID))
	}
	if err := w.s.clearUnfinished(b.ID); err != nil {
		_ = os.RemoveAll(w.stage)
		return err
	}
	// New: its description joins the pieces, and the directory moves into
	// place in one rename, so a crash leaves it in tmp, cleared on the next
	// open, or in place and complete.
	err = writeSynced(filepath.Join(w.stage, dirInfoFile), encodeInfo(b))
	if err == nil {
		err = syncDir(w.stage)
	}
	if err == nil {
		err = os.Rename(w.stage, w.s.blobDir(b.ID))
	}
	if err != nil {
		_ = os.RemoveAll(w.stage)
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
	if err := os.RemoveAll(w.stage); err != nil {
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
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	return syncDir(filepath.Dir(path))
}

// writeSynced writes a new file and syncs it.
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
	return err
}
