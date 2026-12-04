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

	"golang.org/x/crypto/chacha20poly1305"
)

// DirStore is a Store in a directory, so what a member holds outlasts the
// process (an app's data directory, say). Each blob is a directory named by
// its ID in hex, holding its description, its pieces at fixed offsets in
// one sparse file, which pieces are held, and the proofs fetched pieces
// came with. A blob sealed here is written to a temporary file and moved
// into place on Commit, so a crash leaves no half-sealed blob behind.
//
// One DirStore must own its directory: two in one process, or two
// processes, would each cache what's held and disagree. Opening it removes
// what an interrupted write left: its temporary files, and any blob
// directory with no holdings file (made, nothing recorded yet). A blob
// directory it can't read is left alone, unlisted. Content is addressed by
// its ID, so a blob is never replaced: a seal or a fetch only fills in
// pieces not yet held, which can only be the same ones.
type DirStore struct {
	root string

	mu    sync.Mutex
	blobs map[ID]*dirBlob // loaded on first use
}

type dirBlob struct {
	info Blob
	n    uint32
	have []byte              // a bit a piece, as saved
	held map[uint32]struct{} // the same, to list without scanning every index
}

const (
	dirTmp       = "tmp"
	dirInfoFile  = "info"
	dirDataFile  = "data"
	dirHaveFile  = "have"
	dirProofsDir = "proofs"
)

// NewDirStore opens (creating, if need be) a DirStore in dir, dropping
// whatever an interrupted seal left behind.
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
	// A blob directory with no holdings file is what a crash left between
	// making it and recording its first piece: nothing lists it, so
	// nothing would ever delete it. One whose files can't be read is left
	// alone (and not listed): its pieces may be intact.
	for _, id := range s.blobIDs() {
		if _, err := os.Stat(filepath.Join(s.blobDir(id), dirHaveFile)); errors.Is(err, os.ErrNotExist) {
			if err := os.RemoveAll(s.blobDir(id)); err != nil {
				return nil, fmt.Errorf("content: clearing an unfinished blob: %w", err)
			}
		}
	}
	return s, nil
}

// blobIDs lists the blob directories present.
func (s *DirStore) blobIDs() []ID {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil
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
	return out
}

func (s *DirStore) blobDir(id ID) string { return filepath.Join(s.root, hex.EncodeToString(id[:])) }

// stride is the bytes a full piece's ciphertext takes in the data file.
func stride(b Blob) int64 { return int64(b.PieceSize) + chacha20poly1305.Overhead }

// load returns blob id's state, reading it from disk the first time; nil
// if it isn't held. mu held.
func (s *DirStore) load(id ID) *dirBlob {
	if db, ok := s.blobs[id]; ok {
		return db
	}
	dir := s.blobDir(id)
	raw, err := os.ReadFile(filepath.Join(dir, dirInfoFile))
	if err != nil || len(raw) != 12 {
		return nil
	}
	b := Blob{ID: id, Size: binary.BigEndian.Uint64(raw), PieceSize: binary.BigEndian.Uint32(raw[8:])}
	n, err := Pieces(b.Size, b.PieceSize)
	if err != nil {
		return nil
	}
	have, err := os.ReadFile(filepath.Join(dir, dirHaveFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		have = make([]byte, (n+7)/8) // made, nothing recorded yet
	case err != nil || len(have) != int(n+7)/8:
		return nil // unreadable: not listed, and not overwritten (Put)
	}
	db := &dirBlob{info: b, n: n, have: have, held: map[uint32]struct{}{}}
	for k, byt := range have { // once, at load: not on every call
		for bit := range 8 {
			if i := uint32(k*8 + bit); byt&(1<<bit) != 0 && i < n {
				db.held[i] = struct{}{}
			}
		}
	}
	s.blobs[id] = db
	return db
}

// clearUnfinished removes blob id's directory if what's there is an
// unfinished create (no description written, so no piece recorded), and
// refuses if there's one it can't read: its pieces may be intact. mu held.
func (s *DirStore) clearUnfinished(id ID) error {
	dir := s.blobDir(id)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_, ierr := os.Stat(filepath.Join(dir, dirInfoFile))
	_, herr := os.Stat(filepath.Join(dir, dirHaveFile))
	if errors.Is(ierr, os.ErrNotExist) && errors.Is(herr, os.ErrNotExist) {
		return os.RemoveAll(dir)
	}
	return fmt.Errorf("blob %x is held but can't be read", id[:4])
}

// create makes blob b's directory and state. mu held.
func (s *DirStore) create(b Blob) (*dirBlob, error) {
	n, err := Pieces(b.Size, b.PieceSize)
	if err != nil {
		return nil, err
	}
	dir := s.blobDir(b.ID)
	if err := os.MkdirAll(filepath.Join(dir, dirProofsDir), 0o700); err != nil {
		return nil, err
	}
	var info [12]byte
	binary.BigEndian.PutUint64(info[:], b.Size)
	binary.BigEndian.PutUint32(info[8:], b.PieceSize)
	if err := os.WriteFile(filepath.Join(dir, dirInfoFile), info[:], 0o600); err != nil {
		return nil, err
	}
	db := &dirBlob{info: b, n: n, have: make([]byte, (n+7)/8), held: map[uint32]struct{}{}}
	s.blobs[b.ID] = db
	return db, nil
}

func (db *dirBlob) has(i uint32) bool {
	_, ok := db.held[i]
	return ok
}

// hold records piece i held: saved first, so the cache never claims a
// piece the file doesn't, even when the save fails. mu held.
func (s *DirStore) hold(db *dirBlob, i uint32) error {
	have := append([]byte(nil), db.have...)
	have[i/8] |= 1 << (i % 8)
	if err := s.writeAtomic(filepath.Join(s.blobDir(db.info.ID), dirHaveFile), have); err != nil {
		return fmt.Errorf("content: recording piece %d: %w", i, err)
	}
	db.have = have
	db.held[i] = struct{}{}
	return nil
}

// Create starts writing a blob.
func (s *DirStore) Create() (BlobWriter, error) {
	f, err := os.CreateTemp(filepath.Join(s.root, dirTmp), "seal-*")
	if err != nil {
		return nil, fmt.Errorf("content: starting a blob: %w", err)
	}
	return &dirWriter{s: s, f: f}, nil
}

// Put stores piece i of blob b with its proof.
func (s *DirStore) Put(b Blob, i uint32, piece []byte, proof []Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := Pieces(b.Size, b.PieceSize)
	if err != nil {
		return err
	}
	if i >= n || len(piece) != PieceLen(b.Size, b.PieceSize, i) {
		return fmt.Errorf("content: piece %d of %d doesn't fit blob %x", i, len(piece), b.ID[:4])
	}
	db := s.load(b.ID)
	switch {
	case db == nil:
		if err := s.clearUnfinished(b.ID); err != nil {
			return fmt.Errorf("content: storing piece %d: %w", i, err)
		}
		if db, err = s.create(b); err != nil {
			return fmt.Errorf("content: storing piece %d: %w", i, err)
		}
	case db.info != b:
		// One ID, two descriptions: what's held stays (transfer refuses a
		// conflicting fetch the same way).
		return fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
	}
	dir := s.blobDir(b.ID)
	f, err := os.OpenFile(filepath.Join(dir, dirDataFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteAt(piece, int64(i)*stride(b))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("content: storing piece %d: %w", i, werr)
	}
	pf := filepath.Join(dir, dirProofsDir, strconv.FormatUint(uint64(i), 10))
	if proof != nil {
		buf := make([]byte, 0, len(proof)*len(Hash{}))
		for _, h := range proof {
			buf = append(buf, h[:]...)
		}
		if err := s.writeAtomic(pf, buf); err != nil {
			return err
		}
	} else if err := os.Remove(pf); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err // a proof stays with the piece it proves
	}
	if !db.has(i) {
		return s.hold(db, i) // last: a piece is held only once it's written
	}
	return nil
}

// Get returns piece i of blob id.
func (s *DirStore) Get(id ID, i uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.load(id)
	if db == nil || !db.has(i) {
		return nil, ErrNotStored
	}
	f, err := os.Open(filepath.Join(s.blobDir(id), dirDataFile))
	if err != nil {
		return nil, fmt.Errorf("content: reading piece %d: %w", i, err)
	}
	defer f.Close()
	buf := make([]byte, PieceLen(db.info.Size, db.info.PieceSize, i))
	// A short read is an error, end of file included: a truncated file's
	// zeros aren't the piece.
	if n, err := f.ReadAt(buf, int64(i)*stride(db.info)); n < len(buf) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("content: reading piece %d: %w", i, err)
	}
	return buf, nil
}

// Has reports whether piece i of blob id is stored.
func (s *DirStore) Has(id ID, i uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.load(id)
	return db != nil && db.has(i)
}

// Proof returns piece i's stored proof.
func (s *DirStore) Proof(id ID, i uint32) ([]Hash, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.load(id)
	if db == nil || !db.has(i) {
		return nil, false
	}
	raw, err := os.ReadFile(filepath.Join(s.blobDir(id), dirProofsDir, strconv.FormatUint(uint64(i), 10)))
	if err != nil || len(raw)%len(Hash{}) != 0 {
		return nil, false
	}
	out := make([]Hash, len(raw)/len(Hash{}))
	for k := range out {
		copy(out[k][:], raw[k*len(Hash{}):])
	}
	return out, true
}

// Blobs lists the blobs held, in part or whole.
func (s *DirStore) Blobs() []Blob {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Blob
	for _, id := range s.blobIDs() {
		if db := s.load(id); db != nil && len(db.held) > 0 {
			out = append(out, db.info)
		}
	}
	return out
}

// Info describes blob id, if at least a piece of it is stored.
func (s *DirStore) Info(id ID) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if db := s.load(id); db != nil && len(db.held) > 0 {
		return db.info, true
	}
	return Blob{}, false
}

// Pieces lists the pieces of blob id stored.
func (s *DirStore) Pieces(id ID) []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.load(id)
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
	if err := os.RemoveAll(s.blobDir(id)); err != nil {
		return fmt.Errorf("content: deleting blob %x: %w", id[:4], err)
	}
	return nil
}

type dirWriter struct {
	s    *DirStore
	f    *os.File
	n    uint32 // pieces written
	full int    // the first piece's length: every one but the last is that long
	done bool
}

func (w *dirWriter) Put(i uint32, piece []byte) error {
	if w.done || i != w.n {
		return errors.New("content: piece out of order")
	}
	if i == 0 {
		w.full = len(piece)
	}
	// At the full stride, so the file has the layout Get reads; the last
	// piece may be shorter.
	if _, err := w.f.WriteAt(piece, int64(i)*int64(w.full)); err != nil {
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
	if err != nil {
		w.cleanup()
		return err
	}
	if w.n != n || (n > 1 && int64(w.full) != stride(b)) {
		w.cleanup()
		return fmt.Errorf("content: sealed %d pieces, blob has %d", w.n, n)
	}
	if err := w.f.Sync(); err != nil {
		w.cleanup()
		return err
	}
	if err := w.f.Close(); err != nil {
		w.cleanup()
		return err
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	if db := w.s.load(b.ID); db != nil {
		// Held in part already (fetched, say): same ID, same pieces, so
		// only the missing ones are copied in.
		defer w.cleanup()
		if db.info != b {
			return fmt.Errorf("content: blob %x is held with another description", b.ID[:4])
		}
		return w.fill(db)
	}
	if err := w.s.clearUnfinished(b.ID); err != nil {
		w.cleanup()
		return err
	}
	// New: the whole blob directory is made in tmp and moved into place in
	// one rename, so a crash leaves it in tmp, cleared on the next open, or
	// in place and complete: never data without its holdings.
	stage, err := os.MkdirTemp(filepath.Join(w.s.root, dirTmp), "blob-*")
	if err != nil {
		w.cleanup()
		return err
	}
	have := make([]byte, (n+7)/8)
	for i := range n {
		have[i/8] |= 1 << (i % 8)
	}
	var info [12]byte
	binary.BigEndian.PutUint64(info[:], b.Size)
	binary.BigEndian.PutUint32(info[8:], b.PieceSize)
	err = errors.Join(
		os.Rename(w.f.Name(), filepath.Join(stage, dirDataFile)),
		os.WriteFile(filepath.Join(stage, dirInfoFile), info[:], 0o600),
		os.WriteFile(filepath.Join(stage, dirHaveFile), have, 0o600),
		os.Mkdir(filepath.Join(stage, dirProofsDir), 0o700))
	if err == nil {
		err = os.Rename(stage, w.s.blobDir(b.ID))
	}
	if err != nil {
		_ = os.RemoveAll(stage)
		_ = os.Remove(w.f.Name())
		return fmt.Errorf("content: committing blob %x: %w", b.ID[:4], err)
	}
	return nil
}

// fill copies the sealed pieces db lacks into it, recording them in one
// holdings write once all are in. mu held.
func (w *dirWriter) fill(db *dirBlob) error {
	src, err := os.Open(w.f.Name())
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(w.s.blobDir(db.info.ID), dirDataFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer dst.Close()
	have := append([]byte(nil), db.have...)
	var added []uint32
	for i := range db.n {
		if db.has(i) {
			continue
		}
		buf := make([]byte, PieceLen(db.info.Size, db.info.PieceSize, i))
		off := int64(i) * stride(db.info)
		if n, err := src.ReadAt(buf, off); n < len(buf) {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return fmt.Errorf("content: filling piece %d: %w", i, err)
		}
		if _, err := dst.WriteAt(buf, off); err != nil {
			return fmt.Errorf("content: filling piece %d: %w", i, err)
		}
		have[i/8] |= 1 << (i % 8)
		added = append(added, i)
	}
	if len(added) == 0 {
		return nil
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	if err := w.s.writeAtomic(filepath.Join(w.s.blobDir(db.info.ID), dirHaveFile), have); err != nil {
		return fmt.Errorf("content: recording blob %x: %w", db.info.ID[:4], err)
	}
	db.have = have
	for _, i := range added {
		db.held[i] = struct{}{}
	}
	return nil
}

func (w *dirWriter) Abort() error {
	if w.done {
		return nil
	}
	w.done = true
	w.cleanup()
	return nil
}

func (w *dirWriter) cleanup() {
	_ = w.f.Close()
	_ = os.Remove(w.f.Name())
}

// writeAtomic writes data to path through a temporary file in tmp and a
// rename, so a crash leaves the old content or the new, not a mix, and the
// temporary file where the next open clears it.
func (s *DirStore) writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Join(s.root, dirTmp), "write-*")
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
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
