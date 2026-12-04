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
// processes, would each cache what's held and disagree.
type DirStore struct {
	root string

	mu    sync.Mutex
	blobs map[ID]*dirBlob // loaded on first use
}

type dirBlob struct {
	info Blob
	n    uint32
	have []byte // a bit a piece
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
	return &DirStore{root: dir, blobs: map[ID]*dirBlob{}}, nil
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
	if err != nil || len(have) != int(n+7)/8 {
		have = make([]byte, (n+7)/8)
	}
	db := &dirBlob{info: b, n: n, have: have}
	s.blobs[id] = db
	return db
}

// create makes blob b's directory and state, replacing any held. mu held.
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
	db := &dirBlob{info: b, n: n, have: make([]byte, (n+7)/8)}
	s.blobs[b.ID] = db
	return db, nil
}

func (db *dirBlob) held(i uint32) bool { return i < db.n && db.have[i/8]&(1<<(i%8)) != 0 }

func (db *dirBlob) count() int {
	c := 0
	for i := range db.n {
		if db.held(i) {
			c++
		}
	}
	return c
}

// saveHave writes which pieces are held. mu held.
func (s *DirStore) saveHave(db *dirBlob) error {
	return writeFileAtomic(filepath.Join(s.blobDir(db.info.ID), dirHaveFile), db.have)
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
	db := s.load(b.ID)
	if db == nil || db.info != b {
		var err error
		if db, err = s.create(b); err != nil {
			return fmt.Errorf("content: storing piece %d: %w", i, err)
		}
	}
	if i >= db.n || len(piece) != PieceLen(b.Size, b.PieceSize, i) {
		return fmt.Errorf("content: piece %d of %d doesn't fit blob %x", i, len(piece), b.ID[:4])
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
		if err := writeFileAtomic(pf, buf); err != nil {
			return err
		}
	} else if err := os.Remove(pf); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err // a proof stays with the piece it proves
	}
	if !db.held(i) {
		db.have[i/8] |= 1 << (i % 8)
		return s.saveHave(db) // last: a piece is held only once it's written
	}
	return nil
}

// Get returns piece i of blob id.
func (s *DirStore) Get(id ID, i uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.load(id)
	if db == nil || !db.held(i) {
		return nil, ErrNotStored
	}
	f, err := os.Open(filepath.Join(s.blobDir(id), dirDataFile))
	if err != nil {
		return nil, ErrNotStored
	}
	defer f.Close()
	buf := make([]byte, PieceLen(db.info.Size, db.info.PieceSize, i))
	if _, err := f.ReadAt(buf, int64(i)*stride(db.info)); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("content: reading piece %d: %w", i, err)
	}
	return buf, nil
}

// Has reports whether piece i of blob id is stored.
func (s *DirStore) Has(id ID, i uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.load(id)
	return db != nil && db.held(i)
}

// Proof returns piece i's stored proof.
func (s *DirStore) Proof(id ID, i uint32) ([]Hash, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.load(id)
	if db == nil || !db.held(i) {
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
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil
	}
	var out []Blob
	for _, e := range entries {
		var id ID
		if !e.IsDir() || len(e.Name()) != 2*len(id) {
			continue
		}
		if _, err := hex.Decode(id[:], []byte(e.Name())); err != nil {
			continue
		}
		if db := s.load(id); db != nil && db.count() > 0 {
			out = append(out, db.info)
		}
	}
	return out
}

// Info describes blob id, if at least a piece of it is stored.
func (s *DirStore) Info(id ID) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if db := s.load(id); db != nil && db.count() > 0 {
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
	var out []uint32
	for i := range db.n {
		if db.held(i) {
			out = append(out, i)
		}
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
	delete(w.s.blobs, b.ID)
	if err := os.RemoveAll(w.s.blobDir(b.ID)); err != nil { // replaces a partial copy
		_ = os.Remove(w.f.Name())
		return err
	}
	db, err := w.s.create(b)
	if err != nil {
		_ = os.Remove(w.f.Name())
		return err
	}
	if err := os.Rename(w.f.Name(), filepath.Join(w.s.blobDir(b.ID), dirDataFile)); err != nil {
		delete(w.s.blobs, b.ID)
		_ = os.RemoveAll(w.s.blobDir(b.ID))
		return err
	}
	for i := range n {
		db.have[i/8] |= 1 << (i % 8)
	}
	return w.s.saveHave(db) // last: held only once the data is in place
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

// writeFileAtomic writes data to path through a temporary file and a
// rename, so a crash leaves the old content or the new, not a mix.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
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
