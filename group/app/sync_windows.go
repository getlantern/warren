package app

import "golang.org/x/sys/windows"

// syncDir is a no-op on Windows: a directory can't be opened to flush.
// rename makes the replacement durable itself.
func syncDir(string) error { return nil }

// rename replaces to with from, returning once the rename is on disk
// (MOVEFILE_WRITE_THROUGH): journaling alone keeps the volume consistent,
// not the rename durable.
func rename(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(f, t, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
