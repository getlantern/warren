//go:build windows

package flock

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// TryLock takes f's exclusive OS lock without waiting, false if another
// open of the file holds it. The lock goes with the file, so a crash frees
// it.
func TryLock(f *os.File) (bool, error) { return lockResult(rawLock(f)) }

// TryLockStrict is TryLock, but a filesystem that takes no locks reads
// as not taken: for a caller that must not act without the lock (removing
// a file another may be using).
func TryLockStrict(f *os.File) (bool, error) {
	err := rawLock(f)
	if err == nil {
		return true, nil
	}
	_, lerr := lockResult(err)
	return false, lerr
}

// rawLock is the OS's answer to taking f's lock, unread.
func rawLock(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
}

// lockResult reads LockFileEx's answer. A filesystem that takes no
// byte-range locks (some redirectors) reads as taken, the caller's own
// guards being all there is.
func lockResult(err error) (bool, error) {
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, windows.ERROR_LOCK_VIOLATION):
		return false, nil
	case errors.Is(err, windows.ERROR_NOT_SUPPORTED), errors.Is(err, windows.ERROR_INVALID_FUNCTION):
		return true, nil
	}
	return false, err
}

// Unlock lets f's OS lock go before it closes: Windows frees a closed
// handle's locks when it gets to it, so a lock right after the close could
// still find them held.
func Unlock(f *os.File) {
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
}
