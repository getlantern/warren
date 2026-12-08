//go:build unix || windows

package flock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestTryLock: the OS lock refuses a second open of the file, as another
// process's would be, until the first lets go.
func TestTryLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".lock")
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	first, second := open(), open()
	if err := rawLock(first); err != nil {
		if ok, lerr := lockResult(err); ok && lerr == nil {
			t.Skip("this filesystem takes no locks:", err) // what the fallback is for
		}
		t.Fatalf("first lock: %v", err)
	}
	if ok, err := TryLock(second); ok || err != nil {
		t.Fatalf("second TryLock while the first holds it: %v, %v; want false, nil (TMPDIR on NFS, whose locks are per process?)", ok, err)
	}
	_ = first.Close() // no unlock, as a crash leaves it
	// Windows frees a closed handle's locks when it gets to them: soon, but
	// not necessarily by the time CloseHandle returns.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		ok, err := TryLock(second)
		if err != nil {
			t.Fatalf("TryLock after the first closed: %v", err)
		}
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the lock outlived the file that held it")
		}
	}
	Unlock(second)
	third := open()
	if ok, err := TryLock(third); !ok || err != nil {
		t.Fatalf("TryLock after unlock: %v, %v", ok, err)
	}
}

// TestTryLockStrict: taken when free, not taken while another open of the
// file holds it.
func TestTryLockStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	first, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	ok, err := TryLockStrict(first)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Skip("this filesystem takes no locks")
	}
	if ok, err := TryLockStrict(second); ok || err != nil {
		t.Fatalf("second TryLockStrict while held: %v, %v; want false, nil (TMPDIR on NFS, whose locks are per process?)", ok, err)
	}
}
