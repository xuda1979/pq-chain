//go:build !unix

package store

import (
	"fmt"
	"os"
	"path/filepath"
)

// openLock falls back to exclusive-create (O_EXCL) semantics on platforms
// without flock(2). This keeps the single-writer guarantee, at the cost that
// a LOCK file left by a hard crash must be removed manually before restart.
func openLock(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "LOCK"), os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		if os.IsExist(err) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("store: lock: %w", err)
	}
	return f, nil
}

// releaseLock removes the LOCK file and closes its descriptor.
func releaseLock(f *os.File) error {
	removeErr := os.Remove(f.Name())
	closeErr := f.Close()
	if closeErr != nil {
		return closeErr
	}
	if removeErr != nil && !os.IsNotExist(removeErr) {
		return removeErr
	}
	return nil
}
