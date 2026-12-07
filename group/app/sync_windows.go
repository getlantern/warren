package app

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// syncDir is a no-op on Windows: a directory can't be opened to flush.
// rename makes the replacement durable itself.
func syncDir(string) error { return nil }

// rename replaces to with from, returning once the rename is on disk
// (MOVEFILE_WRITE_THROUGH): journaling alone keeps the volume consistent,
// not the rename durable. Both paths get the long-path prefix os adds for
// itself, so a path past MAX_PATH renames as os would create it.
func rename(from, to string) error {
	f, err := windows.UTF16PtrFromString(longPath(from))
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(longPath(to))
	if err != nil {
		return err
	}
	return windows.MoveFileEx(f, t, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

// longPath is path made absolute and given the long-path prefix when it's
// past MAX_PATH, as the os package does: \\?\ for a drive path, \\?\UNC\
// for a network one; a path already in either form, or a device path, is
// left as it is (as group/content's).
func longPath(path string) string {
	if strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return path
	}
	abs, err := filepath.Abs(path) // a short relative path can be long once absolute
	if err != nil || len(abs) < 248 {
		return path
	}
	if rest, ok := strings.CutPrefix(abs, `\\`); ok {
		return `\\?\UNC\` + rest
	}
	return `\\?\` + abs
}
