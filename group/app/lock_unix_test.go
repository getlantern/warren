//go:build unix

package app

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// TestLockResult: flock's answers, held or free or failing Open.
func TestLockResult(t *testing.T) {
	for _, c := range []struct {
		err     error
		ok      bool
		failing bool
	}{
		{nil, true, false},
		{unix.EWOULDBLOCK, false, false},
		{unix.EACCES, false, false},
		{unix.ENOTSUP, true, false},
		{unix.ENOSYS, true, false},
		{unix.ENOLCK, false, true}, // can't lock now: failing Open keeps the guard
		{unix.EINVAL, false, true},
	} {
		ok, err := lockResult(c.err)
		if ok != c.ok || (err != nil) != c.failing || (err != nil && !errors.Is(err, c.err)) {
			t.Errorf("lockResult(%v) = %v, %v; want ok %v, failing %v", c.err, ok, err, c.ok, c.failing)
		}
	}
}
