package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/getlantern/warren/internal/flock"
)

// lockFile is the file in Dir whose OS lock says an App owns it.
const lockFile = ".lock"

// held lists the directories this process's Apps hold, so a second Open
// here is refused even where the OS lock can't tell (NFS emulates flock
// with per-process locks, and some platforms or filesystems have none).
var held struct {
	mu   sync.Mutex
	dirs []*dirLock
	// osLock takes the lock file's OS lock (flock.TryLock); tests swap it for
	// none, as a filesystem without locks gives.
	osLock func(*os.File) (bool, error)
}

func init() { held.osLock = flock.TryLock }

// dirLock is an App's hold on its directory.
type dirLock struct {
	f  *os.File    // the lock file, its OS lock held while open; nil while being taken
	fi os.FileInfo // the directory's, its identity read when taken
}

// lockDir takes dir for an App: two on one directory would load the same
// member keys and sign different entries at one sequence number.
func lockDir(dir string) (*dirLock, error) {
	dir = filepath.Clean(dir) // as the App's paths are (filepath.Join): base/link/.. is base
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("app: opening %s: %w", dir, err)
	}
	// Its identity read now, so a rename later doesn't change what's held:
	// Windows reads it lazily, by path, at the first comparison, and this
	// comparison is false there if it can't (elsewhere it's always true).
	if !os.SameFile(fi, fi) {
		return nil, fmt.Errorf("app: opening %s: can't read its identity", dir)
	}
	// Reserved before the lock file is opened (where flock is emulated with
	// POSIX locks, NFS, closing any descriptor of it would drop a holder's
	// lock), and the files touched outside the mutex, so a stalled mount
	// doesn't hold up every Open and Close.
	l := &dirLock{fi: fi}
	held.mu.Lock()
	for _, h := range held.dirs {
		if os.SameFile(h.fi, fi) {
			held.mu.Unlock()
			return nil, fmt.Errorf("%w: %s", ErrDirInUse, dir)
		}
	}
	held.dirs = append(held.dirs, l)
	osLock := held.osLock
	held.mu.Unlock()
	fail := func(err error) (*dirLock, error) {
		if l.f != nil {
			_ = l.f.Close()
		}
		l.release()
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fail(fmt.Errorf("app: opening %s: %w", dir, err))
	}
	l.f = f
	ok, err := osLock(f)
	if err != nil {
		return fail(fmt.Errorf("app: locking %s: %w", dir, err))
	}
	if !ok {
		return fail(fmt.Errorf("%w: %s", ErrDirInUse, dir))
	}
	return l, nil
}

// Close lets the directory go, for another App to open: it stays reserved
// until its lock file is unlocked and closed.
func (l *dirLock) Close() error {
	flock.Unlock(l.f)
	err := l.f.Close()
	l.release()
	return err
}

// release drops l's reservation.
func (l *dirLock) release() {
	held.mu.Lock()
	defer held.mu.Unlock()
	held.dirs = slices.DeleteFunc(held.dirs, func(d *dirLock) bool { return d == l })
}
