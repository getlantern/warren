//go:build !windows

package content

import "os"

// syncDir makes a rename or removal in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

func rename(from, to string) error { return os.Rename(from, to) }

func removeAll(path string) error { return os.RemoveAll(path) }

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }

func openShared(path string) (*os.File, error) { return os.Open(path) }
