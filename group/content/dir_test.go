package content

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// stores are the Stores the contract tests run against.
func stores(t *testing.T) map[string]Store {
	t.Helper()
	d, err := NewDirStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]Store{"mem": NewMemStore(), "dir": d}
}

// piece is a ciphertext-sized piece i of b filled with fill.
func piece(b Blob, i uint32, fill byte) []byte {
	return bytes.Repeat([]byte{fill}, PieceLen(b.Size, b.PieceSize, i))
}

// TestStoreContract: what every Store must do, run against MemStore and
// DirStore: pieces put in any order with their proofs, a replaced piece
// losing its proof, listing only blobs with a piece held, a sealed blob
// reading back, and deletion.
func TestStoreContract(t *testing.T) {
	for name, store := range stores(t) {
		t.Run(name, func(t *testing.T) {
			b := Blob{ID: ID{7}, Size: 3*MinPieceSize + 5, PieceSize: MinPieceSize}
			if err := store.Put(b, 3, piece(b, 3, 3), []Hash{{1}, {2}}); err != nil { // the short last piece first
				t.Fatal(err)
			}
			if err := store.Put(b, 1, piece(b, 1, 1), nil); err != nil {
				t.Fatal(err)
			}
			if !store.Has(b.ID, 3) || !store.Has(b.ID, 1) || store.Has(b.ID, 0) {
				t.Fatal("holdings")
			}
			if got, err := store.Get(b.ID, 3); err != nil || !bytes.Equal(got, piece(b, 3, 3)) {
				t.Fatalf("get the last piece: %v", err)
			}
			if got, err := store.Get(b.ID, 1); err != nil || !bytes.Equal(got, piece(b, 1, 1)) {
				t.Fatalf("get piece 1: %v", err)
			}
			if _, err := store.Get(b.ID, 0); err == nil {
				t.Fatal("got a piece not stored")
			}
			if p, ok := store.Proof(b.ID, 3); !ok || len(p) != 2 || p[1] != (Hash{2}) {
				t.Fatalf("proof %v %v", p, ok)
			}
			if _, ok := store.Proof(b.ID, 1); ok {
				t.Fatal("a proof for a piece stored without one")
			}
			if err := store.Put(b, 3, piece(b, 3, 9), nil); err != nil {
				t.Fatal(err)
			}
			if _, ok := store.Proof(b.ID, 3); ok {
				t.Fatal("a replaced piece kept its old proof")
			}
			got := store.Pieces(b.ID)
			slices.Sort(got)
			if !slices.Equal(got, []uint32{1, 3}) {
				t.Fatalf("pieces %v", got)
			}
			if info, ok := store.Info(b.ID); !ok || info != b {
				t.Fatalf("info %v %v", info, ok)
			}

			data := random(t, 2*MinPieceSize+7)
			s, err := SealTo(store, bytes.NewReader(data), MinPieceSize)
			if err != nil {
				t.Fatal(err)
			}
			var back bytes.Buffer
			if err := Read(store, s.Announce(nil), &back); err != nil || !bytes.Equal(back.Bytes(), data) {
				t.Fatalf("a sealed blob read back: %v", err)
			}
			w, err := store.Create()
			if err != nil {
				t.Fatal(err)
			}
			_ = w.Abort()
			if len(store.Blobs()) != 2 {
				t.Fatalf("listed %d blobs, want 2", len(store.Blobs()))
			}
			if err := store.Delete(b.ID); err != nil {
				t.Fatal(err)
			}
			if store.Has(b.ID, 1) || len(store.Blobs()) != 1 {
				t.Fatal("a deleted blob is still held")
			}
		})
	}
}

// TestDirStoreReopens: a DirStore opened again on its directory holds what
// the first held, pieces and proofs alike, and one left half-sealed by a
// crash is gone.
func TestDirStoreReopens(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 1, piece(b, 1, 1), []Hash{{4}}); err != nil {
		t.Fatal(err)
	}
	data := random(t, MinPieceSize+3)
	s, err := SealTo(d, bytes.NewReader(data), MinPieceSize)
	if err != nil {
		t.Fatal(err)
	}
	crashed, err := d.Create()
	if err != nil {
		t.Fatal(err)
	}
	if err := crashed.Put(0, []byte("half a seal")); err != nil {
		t.Fatal(err)
	}
	// No Commit or Abort: the process "crashes" here.

	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.Get(b.ID, 1); err != nil || !bytes.Equal(got, piece(b, 1, 1)) {
		t.Fatalf("a piece after reopening: %v", err)
	}
	if p, ok := again.Proof(b.ID, 1); !ok || len(p) != 1 || p[0] != (Hash{4}) {
		t.Fatal("a proof after reopening")
	}
	var back bytes.Buffer
	if err := Read(again, s.Announce(nil), &back); err != nil || !bytes.Equal(back.Bytes(), data) {
		t.Fatalf("a sealed blob after reopening: %v", err)
	}
	if len(again.Blobs()) != 2 {
		t.Fatalf("listed %d blobs after reopening, want 2", len(again.Blobs()))
	}
	if left, _ := os.ReadDir(filepath.Join(dir, dirTmp)); len(left) != 0 {
		t.Fatalf("a crashed seal left %d files", len(left))
	}
}

// TestDirStoreRefusesMisfits: a piece past the blob's end, or of the wrong
// length, isn't stored.
func TestDirStoreRefusesMisfits(t *testing.T) {
	d, err := NewDirStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 2, piece(b, 1, 1), nil); err == nil {
		t.Fatal("a piece past the blob's end was stored")
	}
	if err := d.Put(b, 0, []byte("short"), nil); err == nil {
		t.Fatal("a piece of the wrong length was stored")
	}
	if d.Has(b.ID, 0) || len(d.Blobs()) != 0 {
		t.Fatal("a refused piece is held")
	}
}
