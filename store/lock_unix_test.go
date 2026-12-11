//go:build unix

package store

import (
	"os"
	"path/filepath"
	"testing"
)

// TestStaleLockFromCrashDoesNotBlockRestart verifies that a LOCK file left
// behind by a crashed (SIGKILL / power-loss) writer — which the kernel has
// already released — does not prevent a fresh Open from taking the store.
func TestStaleLockFromCrashDoesNotBlockRestart(t *testing.T) {
	dir := t.TempDir()
	// Simulate a crash: the LOCK file exists on disk but no process holds
	// the flock (equivalent to the kernel dropping it after SIGKILL).
	if err := os.WriteFile(filepath.Join(dir, "LOCK"), []byte("stale"), 0o640); err != nil {
		t.Fatalf("seed stale LOCK: %v", err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("restart after crash: want success, got %v", err)
	}
	if err := s.Append(testBlock(1)); err != nil {
		t.Fatalf("append after stale-lock restart: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// A second Open after close must also succeed (lock released).
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	defer s2.Close()
	if s2.Height() != 1 {
		t.Fatalf("height after reopen: want 1, got %d", s2.Height())
	}
}

// TestCloseReleasesLockForReopen verifies a normal Close frees the directory
// for a subsequent writer in the same process.
func TestCloseReleasesLockForReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen after close: want success, got %v", err)
	}
	s2.Close()
}
