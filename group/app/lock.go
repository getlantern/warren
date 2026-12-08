package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// lockFile is the file in Dir whose OS lock says an App owns it.
const lockFile = ".lock"

// held lists the directories this process's Apps hold, so a second Open
// here is refused even where the OS lock can't tell (NFS emulates flock
// with per-process locks, and some platforms or filesystems have none).
var held struct {
	mu   sync.Mutex
	dirs []*dirLock
	// osLock takes the lock file's OS lock (tryLock); tests swap it for
	// none, as a filesystem without locks gives.
	osLock func(*os.File) (bool, error)
}

func init() { held.osLock = tryLock }

// dirLock is an App's hold on its directory.
type dirLock struct {
	f  *os.File    // the lock file, its OS lock held while open
	fi os.FileInfo // the directory's, its identity read when taken
}

// lockDir takes dir for an App: two on one directory would load the same
// member keys and sign different entries at one sequence number.
func lockDir(dir string) (*dirLock, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("app: opening %s: %w", dir, err)
	}
	// Its identity read now (Windows reads it lazily, by path, at the first
	// comparison), so a rename later doesn't change what's held.
	if !os.SameFile(fi, fi) {
		return nil, fmt.Errorf("app: opening %s: can't read its identity", dir)
	}
	held.mu.Lock() // after the Stat: one hung directory doesn't hold up every Open and Close
	defer held.mu.Unlock()
	// Checked before opening the lock file: where flock is emulated with
	// POSIX locks (NFS), closing any descriptor of it would drop the
	// holder's lock.
	for _, l := range held.dirs {
		if os.SameFile(l.fi, fi) {
			return nil, fmt.Errorf("%w: %s", ErrDirInUse, dir)
		}
	}
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("app: opening %s: %w", dir, err)
	}
	fail := func(err error) (*dirLock, error) {
		_ = f.Close()
		return nil, err
	}
	ok, err := held.osLock(f)
	if err != nil {
		return fail(fmt.Errorf("app: locking %s: %w", dir, err))
	}
	if !ok {
		return fail(fmt.Errorf("%w: %s", ErrDirInUse, dir))
	}
	l := &dirLock{f: f, fi: fi}
	held.dirs = append(held.dirs, l)
	return l, nil
}

// Close lets the directory go, for another App to open.
func (l *dirLock) Close() error {
	held.mu.Lock()
	defer held.mu.Unlock()
	held.dirs = slices.DeleteFunc(held.dirs, func(d *dirLock) bool { return d == l })
	unlock(l.f)
	return l.f.Close()
}
