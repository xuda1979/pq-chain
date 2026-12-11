module github.com/xuda1979/pq-chain

go 1.27

// SLH-DSA (FIPS 205) verification for the dual-family hedge lives in
// Cloudflare's circl, pinned and vendored (see QUANTUM-SECURITY.md §3).
// Verification is consensus-critical and open; circl's slhdsa package is
// the reference path and is vendored so the network never depends on a
// live network fetch.
require github.com/cloudflare/circl v1.6.5

require (
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)
