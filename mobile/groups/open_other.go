//go:build !unix

package groups

import (
	"fmt"
	"os"
)

// openRegular opens path for reading if it's a regular file.
func openRegular(path string) (*os.File, error) {
	f, err := os.Open(path)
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
