//go:build race

package e2e

// Race instrumentation makes hash-based signatures CPU intensive. Dozens
// of independent nodes on one runner would otherwise spend their socket
// deadlines waiting to be scheduled. Give handshakes and block validation
// independent queues, so each can progress while the other is busy.
// Keep every node, real signature, deadline and convergence check.
func init() {
	dialSlots = make(chan struct{}, 2)
	applySlots = make(chan struct{}, 3)
}
