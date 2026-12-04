package app

// syncDir is a no-op on Windows: a directory can't be opened to flush, and
// NTFS journals renames.
func syncDir(string) error { return nil }
