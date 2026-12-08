//go:build unix || windows

package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestTryLock: the OS lock refuses a second open of the file, as another
// process's would be, until the first closes.
func TestTryLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), lockFile)
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	first, second := open(), open()
	defer second.Close()
	if ok, err := tryLock(first); !ok || err != nil {
		t.Fatalf("first tryLock: %v, %v", ok, err)
	}
	if ok, err := tryLock(second); ok || err != nil {
		t.Fatalf("second tryLock while the first holds it: %v, %v; want false, nil", ok, err)
	}
	_ = first.Close()
	if ok, err := tryLock(second); !ok || err != nil {
		t.Fatalf("tryLock after the first closed: %v, %v", ok, err)
	}
}

// TestLockDirSameFile: with no OS lock to lean on (NFS, or a platform
// without one), the in-process guard alone refuses a second App, knowing
// the directory by its identity, not its path.
func TestLockDirSameFile(t *testing.T) {
	osLock = func(*os.File) (bool, error) { return true, nil }
	t.Cleanup(func() { osLock = tryLock })
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	l, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockDir(link); !errors.Is(err, ErrDirInUse) {
		t.Fatalf("lockDir through a symlink to a held directory: %v, want ErrDirInUse", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l, err = lockDir(link)
	if err != nil {
		t.Fatalf("lockDir after Close: %v", err)
	}
	_ = l.Close()
}
