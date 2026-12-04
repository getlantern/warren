//go:build windows

package content

// syncDir does nothing on Windows: a directory handle can't be flushed
// there (FlushFileBuffers refuses it), and NTFS journals renames itself.
func syncDir(string) error { return nil }
