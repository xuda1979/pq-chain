package e2e

// Test support for the integration behavior simulations. This file is built
// only as part of the e2e test binary (it is not in a package on any
// production import path); it provides a deterministic clock so the
// network-behavior tests produce blocks that the consensus layer accepts
// deterministically.

import "sync/atomic"

// testClock is a deterministic, monotonic wall clock used by the timestamp
// window inside state.ApplyBlock (MaxFutureBlockTime). Block builders that
// need reproducible timestamps drive it with testClock.now. Peers that only
// serve/sync never touch it.
type testClock struct{ nowMs atomic.Uint64 }

// now returns the current deterministic time in unix milliseconds.
func (c *testClock) now() uint64 { return c.nowMs.Load() }

// advance bumps the clock by delta ms; genesis starts at 0, so producers
// advance before the first block to clear MaxFutureBlockTime checks.
func (c *testClock) advance(delta uint64) { c.nowMs.Add(delta) }
