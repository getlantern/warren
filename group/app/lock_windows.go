//go:build windows

package app

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// tryLock takes f's exclusive OS lock without waiting, false if another
// open of the file holds it. The lock goes with the file, so a crash frees
// it.
func tryLock(f *os.File) (bool, error) { return lockResult(rawLock(f)) }

// rawLock is the OS's answer to taking f's lock, unread.
func rawLock(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
}

// lockResult reads LockFileEx's answer. A filesystem that takes no
// byte-range locks (some redirectors) leaves only lockDir's in-process
// guard, rather than failing Open.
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

// unlock lets f's OS lock go before it closes: Windows frees a closed
// handle's locks when it gets to it, so an Open right after Close could
// still find them held.
func unlock(f *os.File) {
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
}
