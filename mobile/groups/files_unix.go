//go:build !windows

package groups

import "os"

// createTemp is os.CreateTemp: a file another may rename or remove while
// it's open, as Unix allows any.
func createTemp(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }

// openShared opens an existing file to lock it, letting it be removed
// while open.
func openShared(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDWR, 0) }
