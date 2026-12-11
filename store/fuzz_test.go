package store

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// journalBytes assembles length-prefixed journal records exactly as Append
// writes them, for seeding the fuzz corpus with valid and truncated journals.
func journalBytes(blocks ...*protocol.Block) []byte {
	var out []byte
	for _, b := range blocks {
		rec := b.Marshal()
		var lb [4]byte
		binary.LittleEndian.PutUint32(lb[:], uint32(len(rec)))
		out = append(out, lb[:]...)
		out = append(out, rec...)
	}
	return out
}

// FuzzStoreOpenArbitraryJournal feeds arbitrary journal-file bytes to Open.
// A crash or power loss can leave the journal (and its length prefixes) in any
// state, so recover() must never panic on hostile or torn input: it must
// either load a contiguous prefix and truncate the rest, or return an error.
// Any panicking input is a durability/DoS defect (a corrupted journal could
// crash a restarting node).
func FuzzStoreOpenArbitraryJournal(f *testing.F) {
	full := journalBytes(testBlock(1), testBlock(2), testBlock(3))
	f.Add(full)
	f.Add([]byte{})
	f.Add(full[:len(full)/2]) // torn mid-record
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "chain.journal"), data, 0o640); err != nil {
			t.Fatal(err)
		}
		// A LOCK file presence must never block recovery (flock, not existence).
		if err := os.WriteFile(filepath.Join(dir, "LOCK"), nil, 0o640); err != nil {
			t.Fatal(err)
		}
		s, err := Open(dir)
		if err != nil {
			return // a clean error on corrupt input is acceptable
		}
		defer s.Close()
		// If Open succeeded, every height it reports must be readable without
		// panicking (bounded so a hostile height can't spin the fuzzer).
		h := s.Height()
		if h > 1024 {
			h = 1024
		}
		for x := uint64(1); x <= h; x++ {
			_, _ = s.Get(x)
		}
	})
}
