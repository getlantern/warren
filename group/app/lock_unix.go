//go:build unix

package app

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// tryLock takes f's exclusive OS lock without waiting, false if another
// open of the file holds it. The lock goes with the file, so a crash frees
// it.
func tryLock(f *os.File) (bool, error) { return lockResult(rawLock(f)) }

// rawLock is the OS's answer to taking f's lock, unread.
func rawLock(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

// lockResult reads flock's answer. A filesystem that takes no locks at all
// (some FUSE and network mounts) leaves only lockDir's in-process guard,
// rather than failing Open; a lock it can't take now (ENOLCK, its lock
// daemon down, say) fails Open, since going on would drop the guard
// against another process.
func lockResult(err error) (bool, error) {
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, unix.EWOULDBLOCK), errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EACCES):
		return false, nil // held (SMB says EACCES for another client's lock)
	case errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOSYS):
		return true, nil
	}
	return false, err
}

// unlock lets f's OS lock go before it closes.
func unlock(f *os.File) { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }
