//go:build unix

package groups

import (
	"fmt"
	"os"
	"syscall"
)

// openRegular opens path for reading if it's a regular file. It opens
// without blocking and checks the handle, not the path, so a FIFO (or a
// path swapped for one) can't hang the call: a regular file's reads ignore
// O_NONBLOCK.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("%s isn't a regular file", path)
		}
		return nil, err
	}
	return f, nil
}
