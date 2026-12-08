//go:build !unix && !windows

package flock

import "os"

// TryLock has no OS lock to take here, so it reads as taken: the caller's
// own guards are all there is.
func TryLock(*os.File) (bool, error) { return true, nil }

// Unlock has nothing to let go here.
func Unlock(*os.File) {}

// TryLockStrict has no OS lock to take here, so it reads as not taken.
func TryLockStrict(*os.File) (bool, error) { return false, nil }
