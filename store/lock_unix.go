//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openLock opens the store's LOCK file and takes a non-blocking exclusive
// advisory flock(2) on it. The lock is owned by the open file description,
// so a second Open of the same directory — from this process or another —
// fails with ErrLocked while the first handle is held. Because the kernel
// drops the lock when the owning process exits or is killed, a LOCK file
// left behind by a crash does not block a restart.
func openLock(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "LOCK"), os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, fmt.Errorf("store: lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("store: lock: %w", err)
	}
	return f, nil
}

// releaseLock drops the advisory lock by closing the descriptor. The LOCK
// file itself is intentionally left in place: removing it would race with a
// concurrent Open and is unnecessary since existence no longer implies a
// held lock.
func releaseLock(f *os.File) error {
	return f.Close()
}
