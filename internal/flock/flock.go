// Package flock takes exclusive, non-blocking OS locks on open files:
// flock on Unix (iOS and Android included), LockFileEx on Windows, none
// elsewhere. A lock goes with the open file, so a crash frees it, and is
// per open file, so a second open in the same process is refused too
// (except where flock is emulated with POSIX locks, NFS). A filesystem
// that takes no locks reads as taken.
package flock
