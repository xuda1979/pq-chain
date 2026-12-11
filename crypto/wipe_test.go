package crypto

import (
	"bytes"
	"testing"
)

// TestWipeZeroizes pins the core hygiene contract: after Wipe, every byte of
// the slice is zero. This is the property key material needs when it is
// released — a Wipe that leaves residue is a memory-leak of secrets.
func TestWipeZeroizes(t *testing.T) {
	sk := []byte("0123456789abcdef0123456789abcdef")
	before := bytes.Clone(sk)
	Wipe(sk)
	if !bytes.Equal(sk, make([]byte, len(sk))) {
		t.Fatalf("Wipe left residue: got %x, want all zero", sk)
	}
	// Sanity: the test's own clone is untouched (Wipe touches only its arg).
	if !bytes.Equal(before, []byte("0123456789abcdef0123456789abcdef")) {
		t.Fatal("Wipe corrupted memory outside its argument")
	}
}

// TestWipeNoOpOnEmptyAndNil pins that Wipe is total: nil and empty slices are
// safe no-ops, so callers can wipe unconditionally (e.g. on error paths where
// the key material may not exist yet).
func TestWipeNoOpOnEmptyAndNil(t *testing.T) {
	Wipe(nil)
	Wipe([]byte{})
}

// TestWipeRepeatedIsIdempotent: wiping twice must stay zeroed (callers wipe in
// defer and on explicit early-return paths).
func TestWipeRepeatedIsIdempotent(t *testing.T) {
	b := []byte("key-material")
	Wipe(b)
	Wipe(b)
	if !bytes.Equal(b, make([]byte, len(b))) {
		t.Fatalf("second Wipe changed state: %x", b)
	}
}
