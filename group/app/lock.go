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
}

// osLock takes the lock file's OS lock (tryLock); tests swap it for none,
// as NFS or a platform without locks gives.
var osLock = tryLock

// dirLock is an App's hold on its directory.
type dirLock struct {
	fi os.FileInfo // the directory, compared with os.SameFile
	f  *os.File    // the lock file, its OS lock held while open
}

// lockDir takes dir for an App: two on one directory would load the same
// member keys and sign different entries at one sequence number.
func lockDir(dir string) (*dirLock, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("app: opening %s: %w", dir, err)
	}
	held.mu.Lock()
	defer held.mu.Unlock()
	for _, l := range held.dirs {
		if os.SameFile(l.fi, fi) {
			return nil, fmt.Errorf("%w: %s", ErrDirInUse, dir)
		}
	}
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("app: opening %s: %w", dir, err)
	}
	ok, err := osLock(f)
	if err == nil && !ok {
		err = fmt.Errorf("%w: %s", ErrDirInUse, dir)
	} else if err != nil {
		err = fmt.Errorf("app: locking %s: %w", dir, err)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	l := &dirLock{fi: fi, f: f}
	held.dirs = append(held.dirs, l)
	return l, nil
}

// Close lets the directory go, for another App to open.
func (l *dirLock) Close() error {
	held.mu.Lock()
	defer held.mu.Unlock()
	held.dirs = slices.DeleteFunc(held.dirs, func(d *dirLock) bool { return d == l })
	return l.f.Close()
}
