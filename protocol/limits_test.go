package protocol

import "testing"

// TestBlockMarshaledSizeMatchesMarshal pins the load-bearing invariant behind
// the consensus MaxBlockSize guard: Block.MarshaledSize() must equal
// len(Block.Marshal()) exactly. ApplyBlock now rejects a block whose
// MarshaledSize exceeds MaxBlockSize; if the prediction ever diverged from the
// real encoding, a block could be rejected that actually fits (liveness) or —
// worse — accepted but too big for the wire (a consensus/wire split). This
// fuzz-style table covers empty, tiny, variable-payload and
// MaxSignatureSize-fat transactions.
func TestBlockMarshaledSizeMatchesMarshal(t *testing.T) {
	cases := []struct {
		name string
		blk  func() *Block
	}{
		{"empty", func() *Block {
			b := &Block{}
			b.Header.TxRoot = b.ComputeTxRoot()
			return b
		}},
		{"one_tiny_tx", func() *Block {
			b := &Block{Transactions: []*Transaction{{Nonce: 1, Kind: TxTransfer, Amount: 1, Fee: 1, SigScheme: SchemeMLDSA44}}}
			b.Header.TxRoot = b.ComputeTxRoot()
			return b
		}},
		{"varied_payload_and_sig", func() *Block {
			txs := make([]*Transaction, 0, 20)
			for i := 0; i < 20; i++ {
				txs = append(txs, &Transaction{
					Nonce:     uint64(i),
					Kind:      TxRegisterKey,
					Payload:   make([]byte, i*37),
					SigScheme: SchemeSLHDSA128s,
					Signature: make([]byte, i*11),
				})
			}
			b := &Block{Transactions: txs}
			b.Header.ProposerSig = make([]byte, 123)
			b.Header.TxRoot = b.ComputeTxRoot()
			return b
		}},
		{"fat_signatures_just_under_1MiB", func() *Block {
			// Fill with MaxSignatureSize-sized signatures until close to the
			// 1 MiB consensus cap, proving the size math holds at the scale
			// that matters.
			txs := make([]*Transaction, 0, 64)
			for i := 0; i < 63; i++ {
				txs = append(txs, &Transaction{
					Nonce:     uint64(i),
					Kind:      TxTransfer,
					Amount:    1,
					Fee:       1,
					SigScheme: SchemeMLDSA87,
					Signature: make([]byte, MaxSignatureSize),
				})
			}
			b := &Block{Transactions: txs}
			b.Header.ProposerSig = make([]byte, MaxSignatureSize)
			b.Header.TxRoot = b.ComputeTxRoot()
			return b
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.blk()
			want := len(b.Marshal())
			if got := b.MarshaledSize(); got != want {
				t.Fatalf("MarshaledSize() = %d, len(Marshal()) = %d (they must be identical)", got, want)
			}
			// And it must decode back to the same size.
			var back Block
			if err := back.Unmarshal(b.Marshal()); err != nil {
				t.Fatalf("round-trip unmarshal: %v", err)
			}
			if got := back.MarshaledSize(); got != want {
				t.Fatalf("decoded MarshaledSize() = %d, want %d", got, want)
			}
		})
	}
}

// TestMaxBlockSizeEquGeWireCap documents the invariant the guard relies on: the
// consensus block-size cap and the wire reader's variable-blob cap are the
// same value, so "fits consensus" and "fits the wire" can never diverge. If a
// future change moves one without the other, this fails loudly.
func TestMaxBlockSizeEqualsWireCap(t *testing.T) {
	if MaxBlockSize != MaxVarBytes {
		t.Fatalf("MaxBlockSize (%d) != MaxVarBytes (%d): a consensus-valid block could exceed what the p2p MsgBlock envelope can decode", MaxBlockSize, MaxVarBytes)
	}
}
