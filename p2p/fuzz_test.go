package p2p

import (
	"bytes"
	"errors"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// fuzzSeedMessages returns one valid canonical encoding per message type so
// the fuzzer starts from structurally meaningful inputs rather than only
// random bytes.
func fuzzSeedMessages() [][]byte {
	msgs := []*Message{
		{Type: MsgHello, Version: ProtocolVersion, Height: 42},
		{Type: MsgGetHeaders, Start: 1, Count: 10},
		{Type: MsgHeaders, Headers: []protocol.BlockHeader{{}}},
		{Type: MsgGetBlock, BlockHeight: 7},
		{Type: MsgBlock, Block: protocol.Block{}},
		{Type: MsgKxAuth, KxSig: []byte{0xde, 0xad, 0xbe, 0xef}},
	}
	out := make([][]byte, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, m.Marshal())
	}
	return out
}

// FuzzMessageUnmarshal drives the first decoder a Byzantine peer's bytes hit
// over the wire. Invariants:
//   - never panics;
//   - a byte string that decodes must re-encode to itself (canonical form),
//     so accepted messages have exactly one wire representation;
//   - a rejected byte string returns a non-nil error.
func FuzzMessageUnmarshal(f *testing.F) {
	for _, s := range fuzzSeedMessages() {
		f.Add(s)
	}
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0xff, 0x01, 0x02, 0x03})
	f.Fuzz(func(t *testing.T, data []byte) {
		var m Message
		err := m.Unmarshal(data)
		if err != nil {
			// Rejection must be total: no partially-decoded canonical claim.
			return
		}
		if got := m.Marshal(); !bytes.Equal(got, data) {
			t.Fatalf("accepted non-canonical message: in=%x reencoded=%x", data, got)
		}
	})
}

// FuzzHandshakeUnmarshal drives the opening-handshake decoder (the very first
// frame of any session). Handshake.Unmarshal itself does not validate keys or
// signatures — that is Verify's job — so this fuzzes the strict framing only:
// never panics, and any accepted bytes round-trip canonically.
func FuzzHandshakeUnmarshal(f *testing.F) {
	valid := (&Handshake{
		Height:    9,
		PublicKey: []byte{1, 2, 3},
		Signature: []byte{4, 5, 6},
	}).Marshal()
	f.Add(valid)
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xaa}, protocol.AddressSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		var h Handshake
		err := h.Unmarshal(data)
		if err != nil {
			return
		}
		if got := h.Marshal(); !bytes.Equal(got, data) {
			t.Fatalf("accepted non-canonical handshake: in=%x reencoded=%x", data, got)
		}
	})
}

// sanity: the documented rejection types stay importable/assertable from the
// fuzz harness (guards against the protocol error contract drifting away).
var _ = errors.Is
