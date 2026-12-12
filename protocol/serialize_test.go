package protocol

import (
	"bytes"
	"errors"
	"testing"
)

func TestTransactionRoundTrip(t *testing.T) {
	tx := &Transaction{
		Nonce:     7,
		Kind:      TxTransfer,
		Amount:    1000,
		Fee:       10,
		Payload:   []byte("stake-pubkey"),
		SigScheme: SchemeMLDSA65,
		Signature: bytes.Repeat([]byte{0xAB}, 3309),
	}
	copy(tx.Sender[:], []byte("sender-sender-sender-sender-32"))
	copy(tx.To[:], []byte("recipient-recipient-recipient!"))

	data := tx.Marshal()
	var got Transaction
	if err := got.Unmarshal(data); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Hash() != tx.Hash() {
		t.Fatal("hash mismatch after round trip")
	}
	if !bytes.Equal(got.SignBytes(), tx.SignBytes()) {
		t.Fatal("sign bytes mismatch after round trip")
	}
}

func TestTransactionRejectsTrailingBytes(t *testing.T) {
	tx := &Transaction{Nonce: 1, Kind: TxTransfer, SigScheme: SchemeMLDSA44}
	data := append(tx.Marshal(), 0x00)
	var got Transaction
	if err := got.Unmarshal(data); err == nil {
		t.Fatal("expected error for trailing bytes")
	}
}

func TestHeaderRoundTrip(t *testing.T) {
	h := &BlockHeader{
		Version:   1,
		Height:    42,
		Timestamp: 1730000000000,
		Proposer:  Address{1, 2, 3},
	}
	copy(h.PrevHash[:], []byte("prev hash bytes exactly 32 long!"))
	copy(h.TxRoot[:], []byte("tx root bytes exactly 32 long!!"))
	h.ProposerSig = bytes.Repeat([]byte{0xCD}, 4627)

	var got BlockHeader
	if err := got.Unmarshal(h.Marshal()); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Hash() != h.Hash() {
		t.Fatal("hash mismatch after round trip")
	}
	if !bytes.Equal(got.SignBytes(), h.SignBytes()) {
		t.Fatal("sign bytes mismatch after round trip")
	}
}

func TestComputeTxRoot(t *testing.T) {
	b := &Block{}
	if root := b.ComputeTxRoot(); !root.IsZero() {
		t.Fatal("empty block must have zero tx root")
	}

	b.Transactions = []*Transaction{
		{Nonce: 1, Kind: TxTransfer, Amount: 5},
		{Nonce: 2, Kind: TxTransfer, Amount: 6},
		{Nonce: 3, Kind: TxStake, Amount: 100},
	}
	root := b.ComputeTxRoot()
	if root.IsZero() {
		t.Fatal("non-empty block must have non-zero tx root")
	}

	// Reordering transactions must change the root.
	b.Transactions[0], b.Transactions[1] = b.Transactions[1], b.Transactions[0]
	if reordered := b.ComputeTxRoot(); reordered == root {
		t.Fatal("reordering transactions must change the tx root")
	}
}

// TestComputeTxRootNoOddDuplicationMalleability pins the RFC 6962 fix for the
// Bitcoin-style odd-node-duplication defect (CVE-2012-2459 class): under the
// old scheme [A,B,C] and [A,B,C,C] hashed to the SAME root, so two distinct
// serialized blocks could share one header hash. The header commits to TxRoot
// but not to the transaction count, so that ambiguity would break the
// block-hash==header-hash==contents invariant the sync/durability layers rely
// on. RFC 6962 leaf/node domain separation plus split-at-power-of-two makes
// every transaction-list length a distinct tree shape, so no two different
// transaction lists can collide.
func TestComputeTxRootNoOddDuplicationMalleability(t *testing.T) {
	mk := func(n int) []*Transaction {
		txs := make([]*Transaction, n)
		for i := 0; i < n; i++ {
			txs[i] = &Transaction{Nonce: uint64(i + 1), Kind: TxTransfer, Amount: 1, Fee: 1, SigScheme: SchemeMLDSA44}
		}
		return txs
	}
	// The exact historical collision: 3 txs vs the same 3 with the last
	// duplicated (a 4-tx block).
	base := mk(3)
	three := (&Block{Transactions: base}).ComputeTxRoot()
	withDup := (&Block{Transactions: append(append([]*Transaction{}, base...), base[2])}).ComputeTxRoot()
	if three == withDup {
		t.Fatal("tx root collision: [A,B,C] and [A,B,C,C] share a root (odd-duplication malleability)")
	}

	// Broader: every prefix of a fixed sequence, and that sequence with its
	// last element duplicated, must have distinct roots — the tree shape is a
	// function of the length alone.
	seq := mk(9)
	seen := make(map[Hash]int)
	for n := 1; n <= len(seq); n++ {
		r := (&Block{Transactions: seq[:n]}).ComputeTxRoot()
		if prev, ok := seen[r]; ok {
			t.Fatalf("tx root collision between length %d and %d", prev, n)
		}
		seen[r] = n
	}

	// A leaf must not be confused with an internal node: a two-tx block whose
	// two txs are equal must not collide with a one-tx block of that tx.
	one := (&Block{Transactions: mk(1)}).ComputeTxRoot()
	twoSame := base[:1]
	two := (&Block{Transactions: append(append([]*Transaction{}, twoSame...), twoSame[0])}).ComputeTxRoot()
	if one == two {
		t.Fatal("tx root collision: 1-tx block equals 2-tx block of the same tx (leaf/node domain confusion)")
	}
}

func TestBlockRoundTrip(t *testing.T) {
	b := &Block{
		Header: BlockHeader{
			Version:   1,
			Height:    7,
			Timestamp: 1730000000000,
			Proposer:  Address{9, 9, 9},
		},
		Transactions: []*Transaction{
			{Nonce: 1, Kind: TxTransfer, Amount: 10, Fee: 5, SigScheme: SchemeMLDSA44},
			{Nonce: 2, Kind: TxStake, Amount: 100, Fee: 5, SigScheme: SchemeMLDSA65, Payload: []byte("key")},
		},
	}
	copy(b.Header.PrevHash[:], []byte("prev hash bytes exactly 32 long!"))
	copy(b.Header.TxRoot[:], []byte("tx root bytes exactly 32 long!!"))
	b.Header.ProposerSig = bytes.Repeat([]byte{0xEF}, 4627)
	b.Transactions[0].Signature = bytes.Repeat([]byte{0x11}, 2420)

	// Header hash must match the round-tripped header hash (canonical).
	data := b.Marshal()
	var got Block
	if err := got.Unmarshal(data); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Header.Hash() != b.Header.Hash() {
		t.Fatal("header hash mismatch after round trip")
	}
	if got.Header.Height != b.Header.Height || got.Header.Proposer != b.Header.Proposer {
		t.Fatal("header fields mismatch after round trip")
	}
	if len(got.Transactions) != 2 {
		t.Fatalf("want 2 txs, got %d", len(got.Transactions))
	}
	for i := range got.Transactions {
		if got.Transactions[i].Hash() != b.Transactions[i].Hash() {
			t.Fatalf("tx %d hash mismatch after round trip", i)
		}
	}
	if got.ComputeTxRoot() != b.ComputeTxRoot() {
		t.Fatal("tx root mismatch after round trip")
	}
}

// TestHeaderUnmarshalRejections pins the strict header-decoding guards on
// hostile wire bytes: an oversized proposer signature (above MaxSignatureSize),
// trailing bytes, and every truncation. A silent accept of any of these would
// let a peer smuggle a non-canonical or oversized header past the decoder.
func TestHeaderUnmarshalRejections(t *testing.T) {
	h := &BlockHeader{
		Version:   1,
		Height:    42,
		Timestamp: 1730000000000,
		Proposer:  Address{1, 2, 3},
	}
	h.ProposerSig = bytes.Repeat([]byte{0xCD}, 64)
	good := h.Marshal()

	// Oversized signature: one byte above the consensus cap. Bypass Marshal
	// (which would happily encode it) by building via a longer sig and
	// shrinking is wrong, so construct the wire form directly: Marshal then
	// re-encode is overkill — instead encode a header with MaxSignatureSize+1.
	big := *h
	big.ProposerSig = make([]byte, MaxSignatureSize+1)
	if err := (&BlockHeader{}).Unmarshal(big.Marshal()); err == nil {
		t.Fatal("header with oversized ProposerSig accepted")
	}

	// Trailing bytes.
	if err := (&BlockHeader{}).Unmarshal(append(append([]byte(nil), good...), 0x00)); !errors.Is(err, ErrTrailingBytes) {
		t.Fatalf("header trailing bytes: want ErrTrailingBytes, got %v", err)
	}

	// Every truncation must error, never panic.
	for cut := 0; cut < len(good); cut++ {
		if err := (&BlockHeader{}).Unmarshal(good[:cut]); err == nil {
			t.Fatalf("truncated header accepted at cut %d", cut)
		}
	}
}

// TestTransactionRejectsTruncated: every prefix of a valid transaction
// encoding that drops a required field must be rejected. Complements
// TestTransactionRejectsTrailingBytes (over-long) with the under-long case.
func TestTransactionRejectsTruncated(t *testing.T) {
	tx := &Transaction{
		Nonce: 1, Kind: TxTransfer, Amount: 5, Fee: 1,
		SigScheme: SchemeMLDSA44, Payload: []byte("pk"),
		Signature: bytes.Repeat([]byte{0xAB}, 64),
	}
	data := tx.Marshal()
	for cut := 0; cut < len(data); cut += 3 {
		if err := (&Transaction{}).Unmarshal(data[:cut]); err == nil {
			t.Fatalf("truncated transaction accepted at cut %d", cut)
		}
	}
}

func TestBlockRejectsTrailingBytes(t *testing.T) {
	b := &Block{Transactions: []*Transaction{{Nonce: 1, Kind: TxTransfer, SigScheme: SchemeMLDSA44}}}
	data := append(b.Marshal(), 0xFF, 0xFF)
	var got Block
	if err := got.Unmarshal(data); err == nil {
		t.Fatal("expected error for trailing bytes")
	}
}

func TestBlockRejectsTruncated(t *testing.T) {
	b := &Block{
		Header:       BlockHeader{Version: 1, Height: 1},
		Transactions: []*Transaction{{Nonce: 1, Kind: TxTransfer, SigScheme: SchemeMLDSA44, Fee: 5}},
	}
	data := b.Marshal()
	for cut := 0; cut < len(data); cut += 7 {
		var got Block
		if err := got.Unmarshal(data[:cut]); err == nil {
			t.Fatalf("expected error for truncated block at cut %d", cut)
		}
	}
}

func TestBlockRejectsTooManyTxs(t *testing.T) {
	data := []byte{0, 0, 0, 0} // 4 zero bytes: tx count 0 with no header
	data[0] = 0xFF
	data[1] = 0xFF
	data[2] = 0xFF
	data[3] = 0x7F // 2^31-1, above MaxBlockTransactions
	var got Block
	if err := got.Unmarshal(data); err == nil {
		t.Fatal("expected error for oversized tx count")
	}
}
