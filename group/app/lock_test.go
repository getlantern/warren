//go:build unix || windows

package app

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestTryLock: the OS lock refuses a second open of the file, as another
// process's would be, until the first lets go.
func TestTryLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), lockFile)
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	first, second := open(), open()
	if ok, err := tryLock(first); !ok || err != nil {
		t.Fatalf("first tryLock: %v, %v", ok, err)
	}
	ok, err := tryLock(second)
	if err != nil {
		t.Fatalf("second tryLock: %v", err)
	}
	if ok {
		// A TempDir on a filesystem without locks, or on NFS (per-process
		// locks), lets both through; the usual test machines' don't.
		if runtime.GOOS == "darwin" || runtime.GOOS == "linux" || runtime.GOOS == "windows" {
			t.Fatal("second tryLock while the first holds it succeeded (TMPDIR on NFS or a lockless filesystem?)")
		}
		t.Skip("this filesystem's locks don't conflict within a process")
	}
	_ = first.Close() // no unlock, as a crash leaves it
	if ok, err := tryLock(second); !ok || err != nil {
		t.Fatalf("tryLock after the first closed: %v, %v", ok, err)
	}
	unlock(second)
	third := open()
	if ok, err := tryLock(third); !ok || err != nil {
		t.Fatalf("tryLock after unlock: %v, %v", ok, err)
	}
}

// TestLockDirSameFile: with no OS lock to lean on (a filesystem without
// locks, or a platform without them), the in-process guard alone refuses
// a second App, knowing the directory by its identity, not its path.
func TestLockDirSameFile(t *testing.T) {
	setOSLock(t, func(*os.File) (bool, error) { return true, nil })
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	l, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if l2, err := lockDir(link); !errors.Is(err, ErrDirInUse) {
		if l2 != nil {
			_ = l2.Close()
		}
		_ = l.Close()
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

// setOSLock swaps the OS lock for the test.
func setOSLock(t *testing.T, f func(*os.File) (bool, error)) {
	held.mu.Lock()
	prev := held.osLock
	held.osLock = f
	held.mu.Unlock()
	t.Cleanup(func() {
		held.mu.Lock()
		held.osLock = prev
		held.mu.Unlock()
	})
}
