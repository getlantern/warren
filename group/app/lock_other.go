//go:build !unix && !windows

package app

import "os"

// tryLock has no lock to take here: one App per directory is left to the
// caller.
func tryLock(*os.File) (bool, error) { return true, nil }
