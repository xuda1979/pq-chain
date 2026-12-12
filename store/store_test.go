package store

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// testBlock builds a minimal valid-height block without signature checks
// (store only validates continuity + serialization, not consensus).
func testBlock(height uint64) *protocol.Block {
	h := protocol.BlockHeader{Version: 1, Height: height, Timestamp: 1730000000000 + height}
	copy(h.PrevHash[:], []byte("prev hash bytes exactly 32 long!"))
	h.ProposerSig = []byte{0x01, 0x02, 0x03}
	b := &protocol.Block{Header: h}
	b.Transactions = []*protocol.Transaction{
		{Nonce: height, Kind: protocol.TxTransfer, Amount: 100, Fee: 5, SigScheme: protocol.SchemeMLDSA44},
	}
	b.Transactions[0].Signature = []byte{0xAB, 0xCD}
	return b
}

func TestAppendGetRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	if !s.Empty() {
		t.Fatal("fresh store must be empty")
	}
	for h := uint64(1); h <= 5; h++ {
		if err := s.Append(testBlock(h)); err != nil {
			t.Fatalf("append %d: %v", h, err)
		}
	}
	if s.Height() != 5 {
		t.Fatalf("height %d, want 5", s.Height())
	}
	for h := uint64(1); h <= 5; h++ {
		got, err := s.Get(h)
		if err != nil {
			t.Fatalf("get %d: %v", h, err)
		}
		if got.Header.Height != h {
			t.Fatalf("height mismatch at %d", h)
		}
		if got.Header.Hash() != testBlock(h).Header.Hash() {
			t.Fatalf("block hash mismatch at %d", h)
		}
	}
	if _, err := s.Get(6); err != ErrOutOfRange {
		t.Fatalf("get beyond top: want ErrOutOfRange, got %v", err)
	}
	if _, err := s.Get(0); err != ErrOutOfRange {
		t.Fatalf("get 0: want ErrOutOfRange, got %v", err)
	}
}

func TestReopenPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for h := uint64(1); h <= 3; h++ {
		if err := s.Append(testBlock(h)); err != nil {
			t.Fatalf("append %d: %v", h, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if s2.Height() != 3 {
		t.Fatalf("reopened height %d, want 3", s2.Height())
	}
	got, err := s2.Get(2)
	if err != nil {
		t.Fatalf("reopened get 2: %v", err)
	}
	if got.Header.Hash() != testBlock(2).Header.Hash() {
		t.Fatal("reopened block mismatch")
	}
	// Append must continue at 4.
	if err := s2.Append(testBlock(4)); err != nil {
		t.Fatalf("append after reopen: %v", err)
	}
}

func TestTornTailIsTruncated(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for h := uint64(1); h <= 3; h++ {
		if err := s.Append(testBlock(h)); err != nil {
			t.Fatalf("append %d: %v", h, err)
		}
	}
	// Simulate a crash mid-block-4-append: file has the length prefix and
	// a partial record. Reopen must truncate the tail and keep 1..3.
	file, err := os.OpenFile(filepath.Join(dir, "chain.journal"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open journal for corruption: %v", err)
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], 700) // claims a block way bigger than the partial bytes
	file.Write(lenBuf[:])
	file.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF}) // partial block bytes
	file.Close()
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen after tear: %v", err)
	}
	defer s2.Close()
	if s2.Height() != 3 {
		t.Fatalf("after tear: height %d, want 3", s2.Height())
	}
	if err := s2.Append(testBlock(4)); err != nil {
		t.Fatalf("append after tear: %v", err)
	}
}

// TestRecoverTruncatesBadLengthPrefix covers the two corrupt-length branches
// of recover(): a zero length prefix and one above MaxRecordLen both mean the
// tail is corrupt, so recover must truncate from that offset and keep the
// valid prefix. Without this a corrupted prefix could be read as a valid
// record (misparse) or trigger a huge allocation.
func TestRecoverTruncatesBadLengthPrefix(t *testing.T) {
	cases := []struct {
		name  string
		lenv  uint32
		extra []byte
	}{
		{"zero_length", 0, nil},
		{"over_max", MaxRecordLen + 1, []byte{0x01}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(dir)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			for h := uint64(1); h <= 2; h++ {
				if err := s.Append(testBlock(h)); err != nil {
					t.Fatalf("append %d: %v", h, err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			// Append a corrupt record header at the tail.
			file, err := os.OpenFile(filepath.Join(dir, "chain.journal"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatalf("open journal: %v", err)
			}
			var lenBuf [4]byte
			binary.LittleEndian.PutUint32(lenBuf[:], tc.lenv)
			file.Write(lenBuf[:])
			if tc.extra != nil {
				file.Write(tc.extra)
			}
			file.Close()

			s2, err := Open(dir)
			if err != nil {
				t.Fatalf("reopen after corrupt length: %v", err)
			}
			defer s2.Close()
			if s2.Height() != 2 {
				t.Fatalf("after corrupt length: height %d, want 2", s2.Height())
			}
			// The truncation must let appends resume cleanly at height 3.
			if err := s2.Append(testBlock(3)); err != nil {
				t.Fatalf("append after truncation: %v", err)
			}
		})
	}
}

// TestRecoverRejectsNonIncreasingHeight covers the recover-time guard: if the
// journal somehow contains a record whose height is not strictly greater than
// the previous one (e.g. bit-rot that still decodes), recover must refuse to
// index it rather than silently accept a non-contiguous chain.
func TestRecoverRejectsNonIncreasingHeight(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for h := uint64(1); h <= 3; h++ {
		if err := s.Append(testBlock(h)); err != nil {
			t.Fatalf("append %d: %v", h, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Append a well-formed but duplicate-height (3) record.
	dup := testBlock(3)
	rec := dup.Marshal()
	file, err := os.OpenFile(filepath.Join(dir, "chain.journal"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(rec)))
	file.Write(lenBuf[:])
	file.Write(rec)
	file.Close()

	if _, err := Open(dir); err == nil {
		t.Fatal("recover accepted a non-increasing (duplicate) block height")
	}
}

// TestGetEmptyRejects pins the ErrEmpty contract: Get on a journal with no
// records must return ErrEmpty (distinct from ErrOutOfRange), so callers can
// tell "no chain yet" from "height past the tip".
func TestGetEmptyRejects(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	if !s.Empty() {
		t.Fatal("fresh store must be Empty()")
	}
	if _, err := s.Get(1); err != ErrEmpty {
		t.Fatalf("get from empty: want ErrEmpty, got %v", err)
	}
}

func TestAppendRejectsGap(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	if err := s.Append(testBlock(1)); err != nil {
		t.Fatalf("append 1: %v", err)
	}
	if err := s.Append(testBlock(3)); err == nil {
		t.Fatal("append height 3 after 1 must be rejected (gap)")
	}
	if err := s.Append(testBlock(1)); err == nil {
		t.Fatal("append duplicate height must be rejected")
	}
}

func TestLockedByAnotherOpen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	if _, err := Open(dir); err != ErrLocked {
		t.Fatalf("second open: want ErrLocked, got %v", err)
	}
}

// TestAppendAfterReopenKeepsJournalContiguous guards the restart-append path:
// recover() rebuilds the index via ReadAt and never moves the file cursor, so
// Append must write at the tracked appendOff (WriteAt) rather than relying on
// the descriptor position. Before the fix, a reopen-then-append wrote the new
// record at offset 0, overwriting earlier blocks and corrupting the journal.
func TestAppendAfterReopenKeepsJournalContiguous(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for h := uint64(1); h <= 2; h++ {
		if err := s.Append(testBlock(h)); err != nil {
			t.Fatalf("append %d: %v", h, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Restart: reopen, confirm recovered height, then append the next block.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if s2.Height() != 2 {
		t.Fatalf("height after reopen: want 2, got %d", s2.Height())
	}
	if err := s2.Append(testBlock(3)); err != nil {
		t.Fatalf("append after reopen: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("close2: %v", err)
	}

	// Third open must reconstruct all three contiguous heights, none clobbered.
	s3, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen after append: journal corrupted: %v", err)
	}
	defer s3.Close()
	if s3.Height() != 3 {
		t.Fatalf("height after third open: want 3, got %d", s3.Height())
	}
	for h := uint64(1); h <= 3; h++ {
		b, err := s3.Get(h)
		if err != nil {
			t.Fatalf("get %d: %v", h, err)
		}
		if b.Header.Height != h {
			t.Fatalf("get %d returned height %d", h, b.Header.Height)
		}
	}
}
