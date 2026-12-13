// Package filelock makes whoever holds a file's lock the only writer of a directory, across
// processes. The lock dies with its holder.
package filelock

import (
	"os"
	"syscall"
)

// Acquire blocks until this process holds the lock, and returns the function that releases it.
func Acquire(path string) (release func(), err error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}
