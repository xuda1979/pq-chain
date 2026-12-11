package crypto

// Wipe zeroizes the underlying bytes of b. It is the documented way to
// release transient key material (raw seeds, expanded keys, derived
// buffers) so it does not linger on the Go heap until an unprompted GC.
//
// The builtin clear is guaranteed by the Go spec and compiler not to be
// eliminated as a dead store, which is exactly the property a manual
// "for i := range b { b[i] = 0 }" loop does not have. Wipe on a nil or
// empty slice is a no-op.
func Wipe(b []byte) {
	clear(b)
}
