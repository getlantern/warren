//go:build windows

package content

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// syncDir does nothing on Windows: a directory handle can't be flushed
// there (FlushFileBuffers refuses it), and NTFS journals renames itself.
func syncDir(string) error { return nil }

// rename and removeAll retry briefly on Windows, where a file another
// process has open (an antivirus scan, say) can't be replaced or removed
// for that moment, and a directory whose files are pending deletion isn't
// empty yet. A lasting refusal (a real permission error) gives up within
// about a tenth of a second.
func rename(from, to string) error { return retry(func() error { return os.Rename(from, to) }) }

func removeAll(path string) error { return retry(func() error { return os.RemoveAll(path) }) }

func retry(op func() error) error {
	var err error
	for wait := time.Millisecond; wait <= 32*time.Millisecond; wait *= 2 {
		if err = op(); err == nil || !transient(err) {
			return err
		}
		time.Sleep(wait)
	}
	return err
}

// transient is a refusal that a file in use, or one pending deletion,
// causes: sharing violation (32), access denied, directory not empty (145).
func transient(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == 32 || errno == syscall.ERROR_ACCESS_DENIED || errno == 145)
}

// readFile reads a file opened to share deletion, so a rename over it, or
// its removal, isn't refused while it's read.
func readFile(path string) ([]byte, error) {
	f, err := openShared(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// openShared opens a file for reading, sharing deletion (os.Open doesn't),
// and with the long-path prefix os adds for itself, so a path past
// MAX_PATH opens as it does through os.
func openShared(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(longPath(path))
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// longPath is path made absolute and given the long-path prefix when it's
// past MAX_PATH, as the os package does: \\?\ for a drive path, \\?\UNC\
// for a network one.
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
