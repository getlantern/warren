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
// Content is addressed by its ID, so a Commit over a held blob only adds
// the pieces missing. Put replaces a held piece (a repair), so its caller
// verifies what it puts.
//
// One DirStore must own its directory. Opening it removes what an
// interrupted write left: its temporary files, and blob directories with
// no description or no whole piece.
type DirStore struct {
	root string

	mu    sync.Mutex
	blobs map[ID]*dirBlob // read on first use
}

// dirBlob is what's known of a blob directory: its description, and the
// pieces whose files read whole, found by one scan and then kept as each
// piece file is written or found damaged, so asking costs no file reads.
type dirBlob struct {
	info Blob
	held map[uint32]bool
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
	s := &DirStore{root: dir, blobs: map[ID]*dirBlob{}}
	ids, err := s.blobIDs()
	if err != nil {
		return nil, fmt.Errorf("content: opening the store: %w", err)
	}
	for _, id := range ids {
		// No description is a create that didn't finish, and no whole piece
		// one whose first piece wasn't stored: nothing in either was
		// reported stored. One whose description can't be read is left
		// alone: its pieces may be intact.
		_, err := os.Stat(filepath.Join(s.blobDir(id), dirInfoFile))
		db := s.blob(id)
		if errors.Is(err, os.ErrNotExist) || (db != nil && len(db.held) == 0) {
			delete(s.blobs, id)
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

// blob is blob id's state, if its directory has a readable description,
// scanning its piece files the first time. mu held.
func (s *DirStore) blob(id ID) *dirBlob {
	if db, ok := s.blobs[id]; ok {
		return db
	}
	raw, err := os.ReadFile(filepath.Join(s.blobDir(id), dirInfoFile))
	if err != nil || len(raw) != 12 {
		return nil
	}
	b := Blob{ID: id, Size: binary.BigEndian.Uint64(raw), PieceSize: binary.BigEndian.Uint32(raw[8:])}
	n, err := Pieces(b.Size, b.PieceSize)
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(s.blobDir(id))
	if err != nil {
		return nil // can't tell what's held: not cached, asked again
	}
	db := &dirBlob{info: b, held: map[uint32]bool{}}
	for _, e := range entries {
		i, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil || e.IsDir() || uint32(i) >= n {
			continue
		}
		if s.pieceWhole(b, uint32(i)) {
			db.held[uint32(i)] = true
		}
	}
	s.blobs[id] = db
	return db
}

// pieceWhole reports whether piece i's file has the exact shape readPiece
// takes (its header, and the size that header calls for), reading only the
// header.
func (s *DirStore) pieceWhole(b Blob, i uint32) bool {
	f, err := os.Open(s.pieceFile(b.ID, i))
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [1]byte
	if _, err := f.Read(hdr[:]); err != nil {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Size() == int64(1+int(hdr[0])*len(Hash{})+PieceLen(b.Size, b.PieceSize, i))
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
	raw, err := readFile(s.pieceFile(b.ID, i))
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
	db := s.blob(b.ID)
	created := false
	switch {
	case db == nil:
		if db, err = s.create(b); err != nil {
			return fmt.Errorf("content: storing piece %d: %w", i, err)
		}
		created = true
	case db.info != b:
		// One ID, two descriptions: what's held stays (transfer refuses a
		// conflicting fetch the same way).
		return fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
	}
	if err := s.writeAtomic(s.pieceFile(b.ID, i), encodePiece(piece, proof)); err != nil {
		if created { // no piece: not left behind, unlisted, forever
			delete(s.blobs, b.ID)
			_ = removeAll(s.blobDir(b.ID))
		}
		return fmt.Errorf("content: storing piece %d: %w", i, err)
	}
	db.held[i] = true
	return nil
}

// create makes blob b's directory and description. mu held.
func (s *DirStore) create(b Blob) (*dirBlob, error) {
	dir := s.blobDir(b.ID)
	if err := s.clearUnfinished(b.ID); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	if err := s.writeAtomic(filepath.Join(dir, dirInfoFile), encodeInfo(b)); err != nil {
		_ = removeAll(dir)
		return nil, err
	}
	_ = syncDir(s.root) // the new directory's entry: best effort, the description is in place
	db := &dirBlob{info: b, held: map[uint32]bool{}}
	s.blobs[b.ID] = db
	return db, nil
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
		return removeAll(dir)
	}
	return fmt.Errorf("content: blob %x is held but can't be read", id[:4])
}

// Get returns piece i of blob id.
func (s *DirStore) Get(id ID, i uint32) ([]byte, error) {
	b, ok := s.held(id, i)
	if !ok {
		return nil, ErrNotStored
	}
	piece, _, ok := s.readPiece(b, i)
	if !ok {
		s.damaged(id, i)
		return nil, ErrNotStored
	}
	return piece, nil
}

// held is blob id's description if piece i is held, taking mu.
func (s *DirStore) held(id ID, i uint32) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.blob(id)
	if db == nil || !db.held[i] {
		return Blob{}, false
	}
	return db.info, true
}

// damaged forgets piece i of blob id, whose file no longer reads whole: it
// reads as not held, to be fetched again.
func (s *DirStore) damaged(id ID, i uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if db := s.blobs[id]; db != nil {
		delete(db.held, i)
	}
}

// Has reports whether piece i of blob id is stored.
func (s *DirStore) Has(id ID, i uint32) bool {
	_, ok := s.held(id, i)
	return ok
}

// Proof returns piece i's stored proof.
func (s *DirStore) Proof(id ID, i uint32) ([]Hash, bool) {
	b, ok := s.held(id, i)
	if !ok {
		return nil, false
	}
	_, proof, ok := s.readPiece(b, i)
	if !ok {
		s.damaged(id, i)
		return nil, false
	}
	if proof == nil {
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
		if db := s.blob(id); db != nil && len(db.held) > 0 {
			out = append(out, db.info)
		}
	}
	return out
}

// Info describes blob id, if at least a piece of it is stored.
func (s *DirStore) Info(id ID) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if db := s.blob(id); db != nil && len(db.held) > 0 {
		return db.info, true
	}
	return Blob{}, false
}

// Pieces lists the pieces of blob id stored.
func (s *DirStore) Pieces(id ID) []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.blob(id)
	if db == nil {
		return nil
	}
	out := make([]uint32, 0, len(db.held))
	for i := range db.held {
		out = append(out, i)
	}
	return out
}

// Delete drops blob id.
func (s *DirStore) Delete(id ID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blobs, id)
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
	if db := w.s.blob(b.ID); db != nil {
		// Held in part already (fetched, say): same ID, same pieces, so
		// only the missing ones move in, each whole.
		defer func() { _ = removeAll(w.stage) }()
		if db.info != b {
			return fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
		}
		for i := range n {
			if db.held[i] {
				continue
			}
			if err := rename(filepath.Join(w.stage, strconv.FormatUint(uint64(i), 10)), w.s.pieceFile(b.ID, i)); err != nil {
				return fmt.Errorf("content: committing blob %x: %w", b.ID[:4], err)
			}
			db.held[i] = true
		}
		_ = syncDir(w.s.blobDir(b.ID)) // best effort: the pieces are in place
		return nil
	}
	if err := w.s.clearUnfinished(b.ID); err != nil {
		_ = removeAll(w.stage)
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
		err = rename(w.stage, w.s.blobDir(b.ID))
	}
	if err != nil {
		_ = removeAll(w.stage)
		return fmt.Errorf("content: committing blob %x: %w", b.ID[:4], err)
	}
	db := &dirBlob{info: b, held: map[uint32]bool{}}
	for i := range n {
		db.held[i] = true
	}
	w.s.blobs[b.ID] = db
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
