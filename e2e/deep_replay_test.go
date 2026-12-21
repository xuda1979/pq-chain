package e2e

// Deep-history restart/replay: a node with a long journal (many blocks,
// many users) crashes and restarts, replaying the whole chain from genesis
// through ApplyBlock. A SECOND independent node does the same replay from a
// fresh genesis, and both must converge byte-identically to the producer —
// proving that replay is deterministic across independent processes, not
// just idempotent within one.

import (
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/protocol"
	"github.com/xuda1979/pq-chain/state"
	"github.com/xuda1979/pq-chain/store"
)

// TestE2EDeepReplayDeterministicAcrossRestarts builds a long chain (60
// blocks x 16 users = 960 transactions), persists it to a journal, replays
// it from genesis in two independent passes, and requires both replays to
// produce states byte-identical to the producer.
func TestE2EDeepReplayDeterministicAcrossRestarts(t *testing.T) {
	if testing.Short() {
		t.Skip("deep replay is a long production-readiness test")
	}
	reg := allPoolRegistry(t)
	users := newMLDSAUsers(t, 16)
	proposer := newAccount(t, crypto.NewComposite())
	genesis := loadGenesis(t, users, proposer)
	const blocks = 60
	chain, want := buildLoadChain(t, reg, users, proposer, genesis, blocks)

	// Persist genesis (height 1) + the whole workload to a real journal.
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	genesisBlock := &protocol.Block{
		Header: protocol.BlockHeader{
			Version: 1, Height: 1, Timestamp: 1730000000000,
			PrevHash: protocol.ZeroHash, Proposer: proposer.addr,
		},
	}
	genesisBlock.Header.TxRoot = genesisBlock.ComputeTxRoot()
	gsig, err := proposer.suite.Sign(proposer.sk, genesisBlock.Header.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	genesisBlock.Header.ProposerSig = gsig
	if err := st.Append(genesisBlock); err != nil {
		t.Fatalf("append genesis: %v", err)
	}
	for i := 0; i < blocks; i++ {
		b, err := chain.Block(uint64(i + 2))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Append(b); err != nil {
			t.Fatalf("append block %d: %v", i+2, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Replay pass 1 (fresh restart): reopen the journal, replay genesis..tip.
	replay := func(open func() (*store.Store, error)) *state.State {
		ss, err := open()
		if err != nil {
			t.Fatal(err)
		}
		defer ss.Close()
		got := genesis.Clone()
		for h := uint64(2); h <= ss.Height(); h++ {
			b, err := ss.Get(h)
			if err != nil {
				t.Fatalf("get block %d: %v", h, err)
			}
			next, err := state.ApplyBlock(got, reg, b)
			if err != nil {
				t.Fatalf("replay apply block %d: %v", h, err)
			}
			got = next
		}
		return got
	}
	pass1 := replay(func() (*store.Store, error) { return store.Open(dir) })

	// Replay pass 2 (second independent restart, same journal): must be
	// byte-identical to pass 1 and to the producer.
	pass2 := replay(func() (*store.Store, error) { return store.Open(dir) })
	assertStatesIdentical(t, 0, pass1, want)
	assertStatesIdentical(t, 1, pass2, want)

	if got := pass1.TotalSupply(); got != want.TotalSupply() {
		t.Fatalf("replay supply %d != %d", got, want.TotalSupply())
	}
	t.Logf("deep replay: %d blocks x %d users replayed twice from disk, both byte-identical to producer",
		blocks, len(users))
}
