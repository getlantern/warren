//go:build windows

package app

import (
	"os"

	"golang.org/x/sys/windows"
)

// tryLock takes f's exclusive lock without waiting, false if another
// open of the file holds it, in this process or another. The lock goes
// with the file, so a crash frees it.
func tryLock(f *os.File) (bool, error) {
	ol := new(windows.Overlapped)
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
	if err == windows.ERROR_LOCK_VIOLATION {
		return false, nil
	}
	return err == nil, err
}
