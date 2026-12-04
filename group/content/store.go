package content

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

// ErrNotStored means a store doesn't hold a blob, or a piece of it.
var ErrNotStored = errors.New("content: not stored")

// Blob describes a blob: what an inventory lists and a fetch needs.
type Blob struct {
	ID        ID
	Size      uint64
	PieceSize uint32
}

// Store holds blobs' ciphertext pieces. A blob sealed here is written
// through a BlobWriter, since its ID is known only once it's sealed; a
// fetched one piece by piece with Put, in any order, with each piece's
// proof, so a store holding part of a blob can still serve what it holds.
type Store interface {
	// Create starts writing a blob.
	Create() (BlobWriter, error)
	// Put stores piece i of blob b, with its proof (Tree.Proof).
	Put(b Blob, i uint32, piece []byte, proof []Hash) error
	// Get returns piece i of blob id (ErrNotStored).
	Get(id ID, i uint32) ([]byte, error)
	// Has reports whether piece i of blob id is stored.
	Has(id ID, i uint32) bool
	// Proof returns piece i's proof as Put stored it, if it was.
	Proof(id ID, i uint32) ([]Hash, bool)
	// Blobs lists the blobs of which at least a piece is stored.
	Blobs() []Blob
	// Info describes blob id, if at least a piece of it is stored.
	Info(id ID) (Blob, bool)
	// Pieces lists the pieces of blob id stored, in no order: as costly
	// as what's stored, not the blob's size.
	Pieces(id ID) []uint32
	// Delete drops blob id, if held.
	Delete(id ID) error
}

// BlobWriter writes one blob into a Store: its pieces in order (Seal's
// put), then Commit with its description or Abort.
type BlobWriter interface {
	Put(i uint32, piece []byte) error
	Commit(b Blob) error
	Abort() error
}

// MemStore is a Store in memory.
type MemStore struct {
	mu    sync.Mutex
	blobs map[ID]*memBlob
}

type memBlob struct {
	info   Blob
	pieces map[uint32][]byte
	proofs map[uint32][]Hash
}

// NewMemStore returns an empty MemStore.
func NewMemStore() *MemStore { return &MemStore{blobs: map[ID]*memBlob{}} }

// Create starts writing a blob.
func (s *MemStore) Create() (BlobWriter, error) { return &memWriter{s: s}, nil }

// Put stores piece i of blob b with its proof.
func (s *MemStore) Put(b Blob, i uint32, piece []byte, proof []Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	mb := s.blobs[b.ID]
	if mb == nil {
		mb = &memBlob{info: b, pieces: map[uint32][]byte{}, proofs: map[uint32][]Hash{}}
		s.blobs[b.ID] = mb
	}
	mb.pieces[i] = append([]byte(nil), piece...)
	if len(proof) > 0 { // an empty proof is none, as DirStore keeps it
		mb.proofs[i] = append([]Hash(nil), proof...)
	} else {
		delete(mb.proofs, i) // a proof stays with the piece it proves
	}
	return nil
}

// Get returns piece i of blob id.
func (s *MemStore) Get(id ID, i uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mb := s.blobs[id]; mb != nil {
		if p, ok := mb.pieces[i]; ok {
			return append([]byte(nil), p...), nil
		}
	}
	return nil, ErrNotStored
}

// Has reports whether piece i of blob id is stored.
func (s *MemStore) Has(id ID, i uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	mb := s.blobs[id]
	if mb == nil {
		return false
	}
	_, ok := mb.pieces[i]
	return ok
}

// Proof returns piece i's stored proof.
func (s *MemStore) Proof(id ID, i uint32) ([]Hash, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mb := s.blobs[id]; mb != nil {
		if p, ok := mb.proofs[i]; ok {
			return append([]Hash(nil), p...), true
		}
	}
	return nil, false
}

// Blobs lists the blobs held, in part or whole.
func (s *MemStore) Blobs() []Blob {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Blob, 0, len(s.blobs))
	for _, mb := range s.blobs {
		if len(mb.pieces) > 0 { // a commit with no pieces holds nothing
			out = append(out, mb.info)
		}
	}
	return out
}

// Info describes blob id, if at least a piece of it is stored.
func (s *MemStore) Info(id ID) (Blob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mb := s.blobs[id]; mb != nil && len(mb.pieces) > 0 {
		return mb.info, true
	}
	return Blob{}, false
}

// Pieces lists the pieces of blob id stored.
func (s *MemStore) Pieces(id ID) []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	mb := s.blobs[id]
	if mb == nil {
		return nil
	}
	out := make([]uint32, 0, len(mb.pieces))
	for i := range mb.pieces {
		out = append(out, i)
	}
	return out
}

// Delete drops blob id.
func (s *MemStore) Delete(id ID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blobs, id)
	return nil
}

type memWriter struct {
	s      *MemStore
	pieces [][]byte
	done   bool
}

func (w *memWriter) Put(i uint32, piece []byte) error {
	if w.done || int(i) != len(w.pieces) {
		return errors.New("content: piece out of order")
	}
	w.pieces = append(w.pieces, piece)
	return nil
}

func (w *memWriter) Commit(b Blob) error {
	if w.done {
		return errors.New("content: blob writer done")
	}
	w.done = true
	mb := &memBlob{info: b, pieces: map[uint32][]byte{}, proofs: map[uint32][]Hash{}}
	for i, p := range w.pieces {
		mb.pieces[uint32(i)] = p
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	w.s.blobs[b.ID] = mb
	return nil
}

func (w *memWriter) Abort() error {
	w.done, w.pieces = true, nil
	return nil
}

// SealTo seals a blob from r into store (Seal with pieceSize), committing
// it under its ID, or aborting it on any failure; an error aborting is
// joined to the one returned.
func SealTo(store Store, r io.Reader, pieceSize uint32) (*Sealed, error) {
	w, err := store.Create()
	if err != nil {
		return nil, err
	}
	s, err := Seal(r, pieceSize, w.Put)
	if err == nil {
		err = w.Commit(Blob{ID: s.ID, Size: s.Size, PieceSize: s.PieceSize})
	}
	if err != nil {
		if aerr := w.Abort(); aerr != nil {
			err = errors.Join(err, fmt.Errorf("content: aborting the blob: %w", aerr))
		}
		return nil, err
	}
	return s, nil
}

// Read writes the blob a announces, from store's pieces, to w. It checks
// the whole blob against a's ID before writing any plaintext: every
// piece's length, and the tree they make. Then it opens the pieces in
// order, getting them again, each checked against the leaf verified for
// it: a piece changed in the store since fails rather than writing
// something else, even one valid under the blob's key. Its memory grows
// with the pieces the store has, not the size a claims.
func Read(store Store, a *Announcement, w io.Writer) error {
	n, err := Pieces(a.Size, a.PieceSize)
	if err != nil {
		return err
	}
	var leaves []Hash
	for i := range n {
		p, err := store.Get(a.ID, i)
		if err != nil {
			return err
		}
		if len(p) != PieceLen(a.Size, a.PieceSize, i) {
			return ErrPiece
		}
		leaves = append(leaves, LeafHash(p))
	}
	if BlobID(NewTree(leaves).Root(), a.Size, a.PieceSize) != a.ID {
		return ErrPiece
	}
	for i := range n {
		p, err := store.Get(a.ID, i)
		if err != nil {
			return err
		}
		if LeafHash(p) != leaves[i] {
			return ErrPiece
		}
		pt, err := Open(a.Key, i, p)
		if err != nil {
			return err
		}
		if _, err := w.Write(pt); err != nil {
			return err
		}
	}
	return nil
}
