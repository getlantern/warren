package content

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// needPermissions skips a test that relies on file permissions being
// enforced: they aren't for root, or on Windows.
func needPermissions(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file permissions aren't enforced here")
	}
}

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
			if err := store.Put(b, 0, piece(b, 0, 7), []Hash{}); err != nil {
				t.Fatal(err)
			}
			if p, ok := store.Proof(b.ID, 0); !ok || len(p) != 0 {
				t.Fatalf("an empty proof (a one-piece blob's) read back as %v, %v: it isn't none", p, ok)
			}
			if err := store.Put(b, 3, piece(b, 3, 9), nil); err != nil {
				t.Fatal(err)
			}
			if _, ok := store.Proof(b.ID, 3); ok {
				t.Fatal("a replaced piece kept its old proof")
			}
			if got, err := store.Get(b.ID, 3); err != nil || !bytes.Equal(got, piece(b, 3, 9)) {
				t.Fatalf("a replaced piece's new bytes: %v", err)
			}
			got := store.Pieces(b.ID)
			slices.Sort(got)
			if !slices.Equal(got, []uint32{0, 1, 3}) {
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

// TestDirStoreFailedRecord: a piece whose file can't be written into place
// isn't reported held, and a retry once the directory is writable again
// stores it for good.
func TestDirStoreFailedRecord(t *testing.T) {
	needPermissions(t)
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	bd := d.blobDir(b.ID)
	if err := os.Chmod(bd, 0o500); err != nil { // the holdings file can't be replaced
		t.Fatal(err)
	}
	if err := d.Put(b, 1, piece(b, 1, 2), nil); err == nil {
		t.Fatal("a piece whose holdings couldn't be saved was stored")
	}
	if d.Has(b.ID, 1) {
		t.Fatal("a piece whose holdings couldn't be saved is reported held")
	}
	if err := os.Chmod(bd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.Put(b, 1, piece(b, 1, 2), nil); err != nil {
		t.Fatal(err)
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Has(b.ID, 1) {
		t.Fatal("a retried piece is lost on reopening")
	}
}

// TestDirStoreSweepsUnfinished: a blob directory with no description
// (what a crash leaves mid-create) is removed when the store opens.
func TestDirStoreSweepsUnfinished(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(d.blobDir(b.ID), dirInfoFile)); err != nil { // as if it crashed mid-create
		t.Fatal(err)
	}
	if _, err := NewDirStore(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.blobDir(b.ID)); !os.IsNotExist(err) {
		t.Fatalf("an unfinished blob's directory survived opening: %v", err)
	}
}

// TestDirStoreTruncated: a piece whose data was cut short reads as an
// error, not as zeros.
func TestDirStoreTruncated(t *testing.T) {
	d, err := NewDirStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 1, piece(b, 1, 1), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(d.pieceFile(b.ID, 1), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Get(b.ID, 1); err == nil {
		t.Fatal("a truncated piece read without error")
	}
}

// TestDirStoreAbortCleans: an aborted seal, and one whose reader fails,
// leave no temporary file behind.
func TestDirStoreAbortCleans(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	w, err := d.Create()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(0, bytes.Repeat([]byte{1}, 100)); err != nil {
		t.Fatal(err)
	}
	if err := w.Abort(); err != nil {
		t.Fatal(err)
	}
	if _, err := SealTo(d, errReader{errors.New("boom")}, MinPieceSize); err == nil {
		t.Fatal("a seal whose reader failed succeeded")
	}
	if left, _ := os.ReadDir(filepath.Join(dir, dirTmp)); len(left) != 0 {
		t.Fatalf("aborted seals left %d files", len(left))
	}
}

// TestDirStoreSparse: a blob with one piece of very many held lists that
// piece alone.
func TestDirStoreSparse(t *testing.T) {
	d, err := NewDirStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: uint64(MaxPieces) * MinPieceSize, PieceSize: MinPieceSize}
	last := uint32(MaxPieces - 1)
	if err := d.Put(b, last, piece(b, last, 1), nil); err != nil {
		t.Fatal(err)
	}
	if got := d.Pieces(b.ID); len(got) != 1 || got[0] != last {
		t.Fatalf("pieces %v", got)
	}
	if info, ok := d.Info(b.ID); !ok || info != b {
		t.Fatal("info")
	}
}

// TestDirStoreKeepsUnreadable: a blob whose description can't be read is
// left alone on opening (not listed, not deleted), and shows again once it
// can be read.
func TestDirStoreKeepsUnreadable(t *testing.T) {
	needPermissions(t)
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	have := filepath.Join(d.blobDir(b.ID), dirInfoFile)
	if err := os.Chmod(have, 0); err != nil {
		t.Fatal(err)
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Has(b.ID, 0) {
		t.Fatal("an unreadable blob is listed")
	}
	if err := again.Put(b, 0, piece(b, 0, 2), nil); err == nil {
		t.Fatal("a Put overwrote an unreadable blob's holdings")
	}
	if err := os.Chmod(have, 0o600); err != nil {
		t.Fatal(err)
	}
	third, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := third.Get(b.ID, 0); err != nil || !bytes.Equal(got, piece(b, 0, 1)) {
		t.Fatalf("a blob once unreadable, readable again: %v", err)
	}
}

// TestDirStoreSealFillsHeld: committing a blob already held in part
// (fetched, say) replaces its pieces with the sealed ones (which need no
// proof), and the blob reads back whole, after reopening too.
func TestDirStoreSealFillsHeld(t *testing.T) {
	dir := t.TempDir()
	data := random(t, 3*MinPieceSize+5)
	scratch := NewMemStore() // to learn the blob's pieces
	s, err := SealTo(scratch, bytes.NewReader(data), MinPieceSize)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: s.ID, Size: s.Size, PieceSize: s.PieceSize}
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	p1, _ := scratch.Get(b.ID, 1)
	if err := d.Put(b, 1, p1, []Hash{{9}}); err != nil { // fetched, with its proof
		t.Fatal(err)
	}
	// The same blob committed whole (sealing gives a fresh key, so the
	// same pieces come only from the same blob: written here directly).
	w, err := d.Create()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := Pieces(b.Size, b.PieceSize)
	for i := range n {
		p, _ := scratch.Get(b.ID, i)
		if err := w.Put(i, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(b); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Proof(b.ID, 1); ok {
		t.Fatal("a fetched piece kept its proof once replaced by the sealed one")
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	var back bytes.Buffer
	if err := Read(again, s.Announce(nil), &back); err != nil || !bytes.Equal(back.Bytes(), data) {
		t.Fatalf("a blob filled in by sealing: %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, dirTmp)); len(left) != 0 {
		t.Fatalf("filling in left %d temporary files", len(left))
	}
}

// TestDirStoreRetriesUnfinished: a blob directory a failed create left (no
// description, nothing recorded) doesn't block storing the blob, on the
// open store.
func TestDirStoreRetriesUnfinished(t *testing.T) {
	d, err := NewDirStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: MinPieceSize, PieceSize: MinPieceSize}
	if err := os.MkdirAll(d.blobDir(b.ID), 0o700); err != nil { // as a failed create leaves it
		t.Fatal(err)
	}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatalf("storing after a failed create: %v", err)
	}
	if !d.Has(b.ID, 0) {
		t.Fatal("not held")
	}
}

// TestDirStoreRejectsConflict: a Put describing a held blob differently is
// refused, and what's held stays, across reopening too.
func TestDirStoreRejectsConflict(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	other := Blob{ID: b.ID, Size: 3 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(other, 2, piece(other, 2, 2), nil); err == nil {
		t.Fatal("a conflicting description was taken")
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info, ok := again.Info(b.ID); !ok || info != b || !again.Has(b.ID, 0) {
		t.Fatalf("what's held after a refused conflict: %v %v", info, ok)
	}
}

// TestDirStoreSealSizes: blobs of every shape seal, read back, and read
// back again after reopening: empty, one short piece, one full piece, and
// several.
func TestDirStoreSealSizes(t *testing.T) {
	for _, size := range []int{0, 10, MinPieceSize, 3*MinPieceSize + 1} {
		dir := t.TempDir()
		d, err := NewDirStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		data := random(t, size)
		s, err := SealTo(d, bytes.NewReader(data), MinPieceSize)
		if err != nil {
			t.Fatalf("seal %d bytes: %v", size, err)
		}
		for _, store := range []func() *DirStore{func() *DirStore { return d }, func() *DirStore {
			again, err := NewDirStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			return again
		}} {
			var back bytes.Buffer
			if err := Read(store(), s.Announce(nil), &back); err != nil || !bytes.Equal(back.Bytes(), data) {
				t.Fatalf("read back %d bytes: %v", size, err)
			}
		}
	}
}

// TestDirStoreDamagedProof: a piece whose file is damaged (its proof cut
// short) reads as not held, never as a piece stored without a proof, so
// it's fetched again.
func TestDirStoreDamagedProof(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 1, piece(b, 1, 1), []Hash{{4}}); err != nil {
		t.Fatal(err)
	}
	pf := d.pieceFile(b.ID, 1)
	if err := os.WriteFile(pf, []byte("\x05not a whole proof"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Proof(b.ID, 1); ok {
		t.Fatal("a damaged proof read back")
	}
	if d.Has(b.ID, 1) {
		t.Fatal("a piece with a damaged proof is still held")
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Has(b.ID, 1) {
		t.Fatal("a piece dropped for its damaged proof is held after reopening")
	}
}

// TestDirStoreReplacedReopens: a replaced piece's new bytes are what a
// reopened store holds.
func TestDirStoreReplacedReopens(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: MinPieceSize, PieceSize: MinPieceSize}
	for _, fill := range []byte{1, 2} {
		if err := d.Put(b, 0, piece(b, 0, fill), nil); err != nil {
			t.Fatal(err)
		}
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.Get(b.ID, 0); err != nil || !bytes.Equal(got, piece(b, 0, 2)) {
		t.Fatalf("a replaced piece after reopening: %v", err)
	}
}

// TestDirStoreListAgreesWithReads: a piece file whose header no longer
// matches its size (a flipped byte) is neither listed nor read: Pieces,
// Info and Has agree with Get.
func TestDirStoreListAgreesWithReads(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	if err := d.Put(b, 1, piece(b, 1, 2), []Hash{{4}}); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(d.pieceFile(b.ID, 1), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{2}, 0); err != nil { // claims two hashes: the size is wrong for that
		t.Fatal(err)
	}
	_ = f.Close()
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Pieces(b.ID); len(got) != 1 || got[0] != 0 {
		t.Fatalf("listed %v, want only piece 0", got)
	}
	if again.Has(b.ID, 1) {
		t.Fatal("a damaged piece is held")
	}
	if _, err := again.Get(b.ID, 1); err == nil {
		t.Fatal("a damaged piece read")
	}
}

// TestDirStoreSweepsEmpty: a described blob directory with no whole piece
// (a first piece that failed to store) is removed when the store opens.
func TestDirStoreSweepsEmpty(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(d.pieceFile(b.ID, 0)); err != nil { // as if the piece never landed
		t.Fatal(err)
	}
	if _, err := NewDirStore(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.blobDir(b.ID)); !os.IsNotExist(err) {
		t.Fatalf("an empty blob directory survived opening: %v", err)
	}
}

// TestDirStoreKeepsUnreadablePieces: opening the store leaves a blob whose
// piece files can't be read for now (not swept as empty), and it reads
// again once they can be.
func TestDirStoreKeepsUnreadablePieces(t *testing.T) {
	needPermissions(t)
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	pf := d.pieceFile(b.ID, 0)
	if err := os.Chmod(pf, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDirStore(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pf, 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.Get(b.ID, 0); err != nil || !bytes.Equal(got, piece(b, 0, 1)) {
		t.Fatalf("a blob once unreadable: %v", err)
	}
}

// TestDirStoreCommitRepairs: committing a blob held with a damaged piece
// replaces that piece, so the blob reads back whole.
func TestDirStoreCommitRepairs(t *testing.T) {
	data := random(t, 2*MinPieceSize+3)
	scratch := NewMemStore()
	s, err := SealTo(scratch, bytes.NewReader(data), MinPieceSize)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: s.ID, Size: s.Size, PieceSize: s.PieceSize}
	d, err := NewDirStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	n, _ := Pieces(b.Size, b.PieceSize)
	for i := range n {
		p, _ := scratch.Get(b.ID, i)
		if err := d.Put(b, i, p, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Truncate(d.pieceFile(b.ID, 1), 5); err != nil { // damaged
		t.Fatal(err)
	}
	w, err := d.Create()
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		p, _ := scratch.Get(b.ID, i)
		if err := w.Put(i, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(b); err != nil {
		t.Fatal(err)
	}
	var back bytes.Buffer
	if err := Read(d, s.Announce(nil), &back); err != nil || !bytes.Equal(back.Bytes(), data) {
		t.Fatalf("a damaged piece after recommitting: %v", err)
	}
}

// TestDirStoreDamagedDescription: a blob whose description is damaged
// (cut short, or valid in length but not as a blob) is dropped on opening
// like an unfinished one, and stores again from a Put.
func TestDirStoreDamagedDescription(t *testing.T) {
	long := append(encodeInfo(Blob{Size: 2 * MinPieceSize, PieceSize: MinPieceSize}), 0) // sound, and a byte past
	for _, damage := range [][]byte{{1, 2, 3, 4, 5}, make([]byte, 12), long} {           // short; piece size 0; long
		dir := t.TempDir()
		d, err := NewDirStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
		if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d.blobDir(b.ID), dirInfoFile), damage, 0o600); err != nil {
			t.Fatal(err)
		}
		again, err := NewDirStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(d.blobDir(b.ID)); !os.IsNotExist(err) {
			t.Fatalf("a blob with a damaged description survived opening: %v", err)
		}
		if err := again.Put(b, 1, piece(b, 1, 2), nil); err != nil || !again.Has(b.ID, 1) {
			t.Fatalf("storing again after a damaged description: %v", err)
		}
	}
}

// TestDirStoreRevalidatesDescription: a description damaged after it was
// read doesn't let a Put store into the blob as if it were sound: the blob
// is dropped first, so the new piece is what survives reopening.
func TestDirStoreRevalidatesDescription(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.blobDir(b.ID), dirInfoFile), []byte{1}, 0o600); err != nil { // damaged while open
		t.Fatal(err)
	}
	if err := d.Put(b, 1, piece(b, 1, 2), nil); err != nil {
		t.Fatal(err)
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Has(b.ID, 1) {
		t.Fatal("a piece acknowledged after the damage was lost on reopening")
	}
}

// TestDirStoreProofShape: Proof reads a piece's proof without its
// ciphertext, and a file whose size doesn't fit its header has none.
func TestDirStoreProofShape(t *testing.T) {
	d, err := NewDirStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2 * MinPieceSize, PieceSize: MinPieceSize}
	if err := d.Put(b, 1, piece(b, 1, 1), []Hash{{4}, {5}}); err != nil {
		t.Fatal(err)
	}
	if p, ok := d.Proof(b.ID, 1); !ok || len(p) != 2 || p[1] != (Hash{5}) {
		t.Fatalf("proof %v %v", p, ok)
	}
	if err := os.Truncate(d.pieceFile(b.ID, 1), 1+2*32+10); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Proof(b.ID, 1); ok {
		t.Fatal("a proof from a cut-short piece file")
	}
}

// TestDirStoreRereadsDescription: a description changed on disk since it
// was read (another valid size) is caught by the next Put, which refuses
// the mismatch rather than storing a piece that couldn't be read after
// reopening.
func TestDirStoreRereadsDescription(t *testing.T) {
	d, err := NewDirStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 2*MinPieceSize + 5, PieceSize: MinPieceSize}
	if err := d.Put(b, 0, piece(b, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
	changed := Blob{ID: b.ID, Size: 2*MinPieceSize + 4, PieceSize: MinPieceSize}
	if err := os.WriteFile(filepath.Join(d.blobDir(b.ID), dirInfoFile), encodeInfo(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Put(b, 2, piece(b, 2, 2), nil); err == nil {
		t.Fatal("a Put stored into a blob whose description changed under it")
	}
}

// TestDirStoreOutOfRange: a piece file past a blob's last piece (left from
// a description that was longer) doesn't read as a piece, and a piece file
// longer than any piece's shape doesn't either.
func TestDirStoreOutOfRange(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := Blob{ID: ID{7}, Size: 3 * MinPieceSize, PieceSize: MinPieceSize}
	for i := uint32(0); i < 3; i++ {
		if err := d.Put(b, i, piece(b, i, byte(i+1)), nil); err != nil {
			t.Fatal(err)
		}
	}
	short := Blob{ID: b.ID, Size: MinPieceSize, PieceSize: MinPieceSize}
	if err := os.WriteFile(filepath.Join(d.blobDir(b.ID), dirInfoFile), encodeInfo(short), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Get(b.ID, 2); !errors.Is(err, ErrNotStored) {
		t.Fatalf("a piece past the blob's end read (err %v)", err)
	}
	f, err := os.OpenFile(again.pieceFile(b.ID, 0), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, 0xFF*len(Hash{}))); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := again.Get(b.ID, 0); !errors.Is(err, ErrNotStored) {
		t.Fatalf("an overlong piece file read (err %v)", err)
	}
}
