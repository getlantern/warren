//go:build windows

package content

import (
	"errors"
	"io"
	"os"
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
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	return io.ReadAll(f)
}
