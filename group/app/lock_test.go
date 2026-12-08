//go:build unix || windows

package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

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

// TestLockDirCleansPath: a path through a symlink and back up (..) is the
// directory the App's own paths name, not the symlink target's parent.
func TestLockDirCleansPath(t *testing.T) {
	setOSLock(t, func(*os.File) (bool, error) { return true, nil })
	base, other := t.TempDir(), t.TempDir()
	child := filepath.Join(other, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(child, filepath.Join(base, "link")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	l, err := lockDir(filepath.Join(base, "link") + string(filepath.Separator) + "..")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := os.Stat(filepath.Join(base, lockFile)); err != nil {
		t.Fatalf("lock file not in base: %v", err)
	}
	lo, err := lockDir(other)
	if err != nil {
		t.Fatalf("lockDir of the unrelated %s: %v", other, err)
	}
	_ = lo.Close()
	if _, err := lockDir(base); !errors.Is(err, ErrDirInUse) {
		t.Fatalf("lockDir of the held base: %v, want ErrDirInUse", err)
	}
}
