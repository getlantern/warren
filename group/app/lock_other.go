//go:build !unix && !windows

package app

import "os"

// tryLock has no OS lock to take here: lockDir's in-process guard is all
// there is.
func tryLock(*os.File) (bool, error) { return true, nil }

func unlock(*os.File) {}
