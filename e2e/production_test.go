package e2e

// Production-behavior tests: the adversarial-node and restart/resume
// scenarios a real deployment faces, exercised through the same code paths
// production nodes run (p2p transport + ApplyBlock + store journal).
//
// TestE2EMaliciousSeedRejectedOverWire closes a gap the direct-ApplyBlock
// negative controls leave open: it serves a LINKAGE-VALID but
// consensus-invalid chain from a hostile seed over the real hybrid-handshake
// transport and proves a syncing follower rejects it and never advances its
// state. This is exactly the "different node behaviors" a production node
// must survive.
//
// TestE2ECompositeRestartResumesFromJournal proves a node restarted from its
// persisted block journal reconstructs the identical post-composite state,
// so composite-signed history survives a process restart (production
// durability), not just in-memory.

import (
	"context"
	"fmt"
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/p2p"
	"github.com/xuda1979/pq-chain/protocol"
	"github.com/xuda1979/pq-chain/state"
	"github.com/xuda1979/pq-chain/store"
)

// wireGenesis builds a genesis state with a composite-funded payer and a
// staked composite proposer, both registered, for the wire tests.
func wireGenesis(t *testing.T, payer, proposer account) *state.State {
	t.Helper()
	g, err := state.NewGenesis([]state.Allocation{
		{Address: payer.addr, Amount: 10_000 * state.MinStake},
		{Address: proposer.addr, Amount: 100 * state.MinStake},
	})
	if err != nil {
		t.Fatal(err)
	}
	g.Accounts[payer.addr].PubKey = append([]byte(nil), payer.pk...)
	g.Accounts[payer.addr].SigScheme = payer.scheme
	g.Accounts[proposer.addr].PubKey = append([]byte(nil), proposer.pk...)
	g.Accounts[proposer.addr].SigScheme = proposer.scheme
	g.Accounts[proposer.addr].Staked = state.MinStake
	g.LastBlockHash = protocol.ZeroHash
	return g
}

// serveChain starts a seed node over the given chain backend and returns its
// dial address plus a shutdown func. Any p2p.Chain works, not just *memChain.
func serveChain(t *testing.T, reg *crypto.Registry, chain p2p.Chain) (string, func()) {
	t.Helper()
	id, err := p2p.NewIdentity(crypto.NewComposite())
	if err != nil {
		t.Fatal(err)
	}
	cfg := p2p.Config{
		Version:  p2p.ProtocolVersion,
		Registry: reg,
		NewSuite: func() crypto.Signer { return crypto.NewComposite() },
		Chain:    chain,
	}
	seed, err := p2p.Listen(cfg, id, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go seed.Serve(ctx)
	return seed.Addr().String(), func() { cancel(); seed.Close() }
}

// flakyChain is a p2p.Chain that advertises the full chain height (Headers
// are served from the embedded memChain) but makes Block fetches fail past
// blockLimit — a seed that vanishes or errors partway through a sync. This
// lets a follower make real partial progress, then lose the peer.
type flakyChain struct {
	*memChain
	blockLimit uint64 // highest height whose block is still served
}

func (f *flakyChain) Block(height uint64) (*protocol.Block, error) {
	if height > f.blockLimit {
		return nil, fmt.Errorf("flaky seed: dropped serving block %d", height)
	}
	return f.memChain.Block(height)
}

// TestE2ESeedFailsMidSyncThenResumes models a flaky network: a seed vanishes
// partway through a follower's catch-up. The follower must keep the blocks it
// already validated-and-applied (no rollback), then resume from exactly its
// achieved height against a healthy peer and converge on the producer's state.
// Existing sync tests only exercise all-or-nothing success or outright
// rejection; this covers the partial-progress-then-recover path.
func TestE2ESeedFailsMidSyncThenResumes(t *testing.T) {
	reg := fullRegistry(t)
	payer := newAccount(t, crypto.NewComposite())
	proposer := newAccount(t, crypto.NewComposite())
	genesis := wireGenesis(t, payer, proposer)

	recipient := protocol.Address{0x3C}
	genesis.Accounts[recipient] = &state.Account{}

	// Produce n composite-signed transfer blocks at heights 2..n+1.
	chain := &memChain{}
	parent := genesis
	ts := uint64(1730000000000)
	const n = 6
	for i := 0; i < n; i++ {
		h := uint64(i + 2)
		tx := &protocol.Transaction{
			Sender: payer.addr, Nonce: uint64(i), Kind: protocol.TxTransfer,
			To: recipient, Amount: state.MinStake, Fee: state.BaseFee,
			SigScheme: payer.scheme,
		}
		sig, err := payer.suite.Sign(payer.sk, tx.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		tx.Signature = sig
		b := &protocol.Block{
			Header: protocol.BlockHeader{
				Version: 1, Height: h, Timestamp: ts,
				PrevHash: parent.LastBlockHash, Proposer: proposer.addr,
			},
			Transactions: []*protocol.Transaction{tx},
		}
		b.Header.TxRoot = b.ComputeTxRoot()
		hsig, err := proposer.suite.Sign(proposer.sk, b.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		b.Header.ProposerSig = hsig
		next, err := state.ApplyBlock(parent, reg, b)
		if err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
		chain.append(b)
		parent = next
		ts += 1000
	}
	want := parent

	// syncFrom dials addr and applies every served block from st via
	// ApplyBlock, returning the advanced state and the heights it applied.
	syncFrom := func(st *state.State, addr string) (*state.State, []uint64, error) {
		id, err := p2p.NewIdentity(crypto.NewComposite())
		if err != nil {
			return nil, nil, err
		}
		cfg := p2p.Config{
			Version:  p2p.ProtocolVersion,
			Registry: reg,
			NewSuite: func() crypto.Signer { return crypto.NewComposite() },
			Chain:    &memChain{},
		}
		client := p2p.NewClient(cfg, id)
		peer, err := client.Dial(addr)
		if err != nil {
			return nil, nil, fmt.Errorf("dial: %w", err)
		}
		defer peer.Close()
		var got []uint64
		_, err = p2p.Sync(peer, st.Height, 10, func(b *protocol.Block) error {
			next, err := state.ApplyBlock(st, reg, b)
			if err != nil {
				return fmt.Errorf("apply block %d: %w", b.Header.Height, err)
			}
			st = next
			got = append(got, b.Header.Height)
			return nil
		})
		return st, got, err
	}

	// Phase 1: flaky seed serves headers for the whole chain but drops the
	// connection after block 3. The follower applies 2 and 3, then errors.
	flaky := &flakyChain{memChain: chain, blockLimit: 3}
	addr, stop := serveChain(t, reg, flaky)
	st, got, err := syncFrom(genesis.Clone(), addr)
	stop()
	if err == nil {
		t.Fatalf("sync from a vanishing seed succeeded; expected mid-sync failure")
	}
	if len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("partial sync applied %v, want [2 3]", got)
	}
	if st.Height != 3 {
		t.Fatalf("partial state height %d, want 3 (progress must be kept, not rolled back)", st.Height)
	}

	// Phase 2: a healthy peer now serves the full chain. The follower resumes
	// from its achieved height and receives only the missing 4..n+1.
	addr2, stop2 := serveChain(t, reg, chain)
	defer stop2()
	st2, got2, err := syncFrom(st, addr2)
	if err != nil {
		t.Fatalf("resume sync from height 3: %v", err)
	}
	wantResume := n - 2
	if len(got2) != wantResume {
		t.Fatalf("resume fetched %v, want %d blocks (heights 4..%d)", got2, wantResume, n+1)
	}
	for i, h := range got2 {
		if h != uint64(4+i) {
			t.Fatalf("resume height[%d] = %d, want %d", i, h, 4+i)
		}
	}

	// The follower that survived the lost seed must converge on the producer.
	if st2.Height != want.Height {
		t.Fatalf("resumed height %d, want %d", st2.Height, want.Height)
	}
	if !st2.LastBlockHash.Equal(want.LastBlockHash) {
		t.Fatalf("resumed state root diverged from producer")
	}
	if st2.TotalSupply() != want.TotalSupply() {
		t.Fatalf("resumed supply %d, want %d", st2.TotalSupply(), want.TotalSupply())
	}
	if st2.Accounts[recipient].Balance != want.Accounts[recipient].Balance {
		t.Fatalf("resumed recipient balance %d, want %d",
			st2.Accounts[recipient].Balance, want.Accounts[recipient].Balance)
	}
	if st2.Accounts[proposer.addr].Balance != want.Accounts[proposer.addr].Balance {
		t.Fatalf("resumed proposer fee balance diverged from producer")
	}
}

// TestE2EMaliciousSeedRejectedOverWire serves three LINKAGE-VALID but
// consensus-invalid blocks from a hostile seed. Each passes p2p.Sync's cheap
// structural checks (height contiguity, header hash == block hash) and is
// only caught by the follower's consensus gate (state.ApplyBlock). The
// follower must reject the chain and keep its state at genesis.
func TestE2EMaliciousSeedRejectedOverWire(t *testing.T) {
	reg := fullRegistry(t)
	payer := newAccount(t, crypto.NewComposite())
	proposer := newAccount(t, crypto.NewComposite())
	attacker := newAccount(t, crypto.NewComposite())
	genesis := wireGenesis(t, payer, proposer)

	// mkBlock2 builds a height-2 block linking to genesis with the given
	// prev-hash (so we can make it either well-linked or mis-linked). The
	// proposer signature is always valid unless the caller tampers it.
	mkBlock2 := func(tx *protocol.Transaction, prevHash protocol.Hash) *protocol.Block {
		b := &protocol.Block{
			Header: protocol.BlockHeader{
				Version: 1, Height: 2, Timestamp: 1730000000000,
				PrevHash: prevHash, Proposer: proposer.addr,
			},
			Transactions: []*protocol.Transaction{tx},
		}
		b.Header.TxRoot = b.ComputeTxRoot()
		sig, err := proposer.suite.Sign(proposer.sk, b.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		b.Header.ProposerSig = sig
		return b
	}

	// honestTx is a well-formed transfer from payer; its signature is valid
	// unless a subtest forges it.
	honestTx := func() *protocol.Transaction {
		tx := &protocol.Transaction{
			Sender: payer.addr, Nonce: 0, Kind: protocol.TxTransfer,
			To: protocol.Address{0xAA}, Amount: state.MinStake, Fee: state.BaseFee,
			SigScheme: payer.scheme,
		}
		sig, err := payer.suite.Sign(payer.sk, tx.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		tx.Signature = sig
		return tx
	}

	cases := []struct {
		name  string
		build func() *protocol.Block
	}{
		{
			// Well-linked block, but the transfer is signed by the wrong
			// (attacker) key: a forgery must die at ApplyBlock even though the
			// transport and sync layer happily relay it.
			name: "forged_tx_signature",
			build: func() *protocol.Block {
				tx := honestTx()
				bad, err := attacker.suite.Sign(attacker.sk, tx.SignBytes())
				if err != nil {
					t.Fatal(err)
				}
				tx.Signature = bad
				return mkBlock2(tx, genesis.LastBlockHash)
			},
		},
		{
			// Valid transaction, but the block claims a parent that is not
			// our genesis: chain-continuity violation (ApplyBlock check 3).
			name: "wrong_prev_hash",
			build: func() *protocol.Block {
				return mkBlock2(honestTx(), protocol.Hash{0xDE, 0xAD})
			},
		},
		{
			// Valid transaction, but the proposer header signature is
			// tampered: fee-collecting header forgery (ApplyBlock check 6).
			name: "forged_proposer_header",
			build: func() *protocol.Block {
				b := mkBlock2(honestTx(), genesis.LastBlockHash)
				b.Header.ProposerSig = append([]byte(nil), b.Header.ProposerSig...)
				b.Header.ProposerSig[0] ^= 0x01
				return b
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain := &memChain{}
			chain.append(tc.build())
			addr, stop := serveChain(t, reg, chain)
			defer stop()

			// The follower dials the hostile seed and applies whatever it
			// serves through ApplyBlock. It must error and not advance.
			reached, err := syncFollower(reg, func() crypto.Signer { return crypto.NewComposite() }, addr, genesis)
			if err == nil {
				t.Fatalf("follower accepted a malicious chain from the seed (reached height %d)", reached.Height)
			}
			if reached != nil && reached.Height != genesis.Height {
				t.Fatalf("follower advanced to height %d despite rejecting the chain (want %d)",
					reached.Height, genesis.Height)
			}
		})
	}
}

// TestE2EFollowerSyncPersistsAndRestarts is the full production follower
// loop: a follower DIALS a seed over the real hybrid-handshake transport,
// validates each served block through p2p.Sync, PERSISTS it to its own
// store journal, and applies it to consensus state — then the follower
// "restarts" (close + reopen its journal) and must reconstruct the exact
// producer state from disk alone, without the network. This is the one
// path neither the p2p-sync tests (in-memory only) nor the store-replay
// tests (no network) exercise: it proves the network-fed journal that a
// real node grows is itself replayable, i.e. sync → Append → restart-replay
// all agree. It also appends one post-restart block to prove a restarted,
// network-synced node keeps a contiguous journal (the WriteAt/flock fixes
// must interoperate with live sync, not just a synthetic chain).
func TestE2EFollowerSyncPersistsAndRestarts(t *testing.T) {
	reg := fullRegistry(t)
	payer := newAccount(t, crypto.NewComposite())
	proposer := newAccount(t, crypto.NewComposite())
	genesis := wireGenesis(t, payer, proposer)

	recipient := protocol.Address{0x5A}
	genesis.Accounts[recipient] = &state.Account{}

	// Producer builds n composite-signed blocks at heights 2..n+1 and serves
	// them over the real transport.
	chain := &memChain{}
	parent := genesis
	ts := uint64(1730000000000)
	const n = 5
	for i := 0; i < n; i++ {
		h := uint64(i + 2)
		tx := &protocol.Transaction{
			Sender: payer.addr, Nonce: uint64(i), Kind: protocol.TxTransfer,
			To: recipient, Amount: 2 * state.MinStake, Fee: state.BaseFee,
			SigScheme: payer.scheme,
		}
		sig, err := payer.suite.Sign(payer.sk, tx.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		tx.Signature = sig
		b := &protocol.Block{
			Header: protocol.BlockHeader{
				Version: 1, Height: h, Timestamp: ts,
				PrevHash: parent.LastBlockHash, Proposer: proposer.addr,
			},
			Transactions: []*protocol.Transaction{tx},
		}
		b.Header.TxRoot = b.ComputeTxRoot()
		hsig, err := proposer.suite.Sign(proposer.sk, b.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		b.Header.ProposerSig = hsig
		next, err := state.ApplyBlock(parent, reg, b)
		if err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
		chain.append(b)
		parent = next
		ts += 1000
	}
	want := parent

	addr, stop := serveChain(t, reg, chain)
	defer stop()

	// Follower: open its own journal, persist a genesis block (height 1) so the
	// journal is contiguous from 1, then sync over the wire applying + storing
	// each block.
	dir := t.TempDir()
	fs, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	genHdr := protocol.BlockHeader{Version: state.BlockVersion, Height: 1,
		TxRoot: protocol.ZeroHash, PrevHash: protocol.ZeroHash, Proposer: proposer.addr}
	gsig, err := proposer.suite.Sign(proposer.sk, genHdr.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	genHdr.ProposerSig = gsig
	if err := fs.Append(&protocol.Block{Header: genHdr}); err != nil {
		t.Fatal(err)
	}

	id, err := p2p.NewIdentity(crypto.NewComposite())
	if err != nil {
		t.Fatal(err)
	}
	cfg := p2p.Config{
		Version:  p2p.ProtocolVersion,
		Registry: reg,
		NewSuite: func() crypto.Signer { return crypto.NewComposite() },
		Chain:    &memChain{},
	}
	peer, err := p2p.NewClient(cfg, id).Dial(addr)
	if err != nil {
		t.Fatalf("dial seed: %v", err)
	}
	fst := genesis.Clone()
	_, err = p2p.Sync(peer, fst.Height, 10, func(b *protocol.Block) error {
		next, err := state.ApplyBlock(fst, reg, b)
		if err != nil {
			return fmt.Errorf("apply block %d: %w", b.Header.Height, err)
		}
		fst = next
		if err := fs.Append(b); err != nil {
			return fmt.Errorf("persist block %d: %w", b.Header.Height, err)
		}
		return nil
	})
	peer.Close()
	stop() // seed gone: the restart must rely on disk only
	if err != nil {
		t.Fatalf("follower sync: %v", err)
	}
	if fst.Height != want.Height {
		t.Fatalf("live follower height %d, want %d", fst.Height, want.Height)
	}
	if !fst.LastBlockHash.Equal(want.LastBlockHash) {
		t.Fatalf("live follower state root diverged from producer")
	}
	if err := fs.Close(); err != nil {
		t.Fatalf("close follower journal: %v", err)
	}

	// Restart: reopen the network-fed journal with no network and replay it
	// through the same consensus path. The reconstructed state must equal the
	// producer's exactly — the journal the follower grew from live blocks is
	// itself a faithful, replayable chain.
	fs2, err := store.Open(dir)
	if err != nil {
		t.Fatalf("reopen network-fed journal: %v", err)
	}
	defer fs2.Close()
	if got, w := fs2.Height(), want.Height; got != w {
		t.Fatalf("reopened journal height %d, want %d", got, w)
	}
	rebuilt := genesis.Clone()
	for h := uint64(2); h <= fs2.Height(); h++ {
		b, err := fs2.Get(h)
		if err != nil {
			t.Fatalf("get %d: %v", h, err)
		}
		next, err := state.ApplyBlock(rebuilt, reg, b)
		if err != nil {
			t.Fatalf("replay block %d: %v", h, err)
		}
		rebuilt = next
	}
	if rebuilt.Height != want.Height || !rebuilt.LastBlockHash.Equal(want.LastBlockHash) {
		t.Fatalf("restarted state diverged: height %d vs %d, root match %v",
			rebuilt.Height, want.Height, rebuilt.LastBlockHash.Equal(want.LastBlockHash))
	}
	if rebuilt.TotalSupply() != want.TotalSupply() {
		t.Fatalf("restarted supply %d, want %d", rebuilt.TotalSupply(), want.TotalSupply())
	}
	if rebuilt.Accounts[recipient].Balance != want.Accounts[recipient].Balance {
		t.Fatalf("restarted recipient balance %d, want %d",
			rebuilt.Accounts[recipient].Balance, want.Accounts[recipient].Balance)
	}

	// A restarted node keeps growing: append one more block at the next height
	// after restart and confirm the journal stays contiguous (the earlier live
	// sync records are not clobbered by the post-restart append).
	h := uint64(n + 2)
	tx2 := &protocol.Transaction{
		Sender: payer.addr, Nonce: uint64(n), Kind: protocol.TxTransfer,
		To: recipient, Amount: state.MinStake, Fee: state.BaseFee,
		SigScheme: payer.scheme,
	}
	sig2, err := payer.suite.Sign(payer.sk, tx2.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	tx2.Signature = sig2
	b2 := &protocol.Block{
		Header: protocol.BlockHeader{
			Version: 1, Height: h, Timestamp: ts,
			PrevHash: rebuilt.LastBlockHash, Proposer: proposer.addr,
		},
		Transactions: []*protocol.Transaction{tx2},
	}
	b2.Header.TxRoot = b2.ComputeTxRoot()
	hsig2, err := proposer.suite.Sign(proposer.sk, b2.Header.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	b2.Header.ProposerSig = hsig2
	if _, err := state.ApplyBlock(rebuilt, reg, b2); err != nil {
		t.Fatalf("apply post-restart block %d: %v", h, err)
	}
	if err := fs2.Append(b2); err != nil {
		t.Fatalf("append post-restart block %d: %v", h, err)
	}
	if err := fs2.Close(); err != nil {
		t.Fatal(err)
	}
	fs3, err := store.Open(dir)
	if err != nil {
		t.Fatalf("reopen after post-restart append: %v", err)
	}
	defer fs3.Close()
	if got, w := fs3.Height(), uint64(n+2); got != w {
		t.Fatalf("journal height after post-restart append: got %d, want %d", got, w)
	}
	for hh := uint64(1); hh <= fs3.Height(); hh++ {
		if _, err := fs3.Get(hh); err != nil {
			t.Fatalf("get height %d after network-fed restart: %v", hh, err)
		}
	}
}

// TestE2ECompositeRestartResumesFromJournal persists a composite-signed
// chain to a store journal, "restarts" the node (close + reopen the store),
// replays the journal through ApplyBlock, and requires the reconstructed
// state to equal the pre-restart state exactly.
func TestE2ECompositeRestartResumesFromJournal(t *testing.T) {
	reg := fullRegistry(t)
	dir := t.TempDir()

	payer := newAccount(t, crypto.NewComposite())
	proposer := newAccount(t, crypto.NewComposite())
	genesis := wireGenesis(t, payer, proposer)

	// Persist a genesis block (height 1) so the journal is contiguous
	// starting at 1; replay then applies heights 2..N over the genesis state.
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	genHdr := protocol.BlockHeader{Version: state.BlockVersion, Height: 1,
		TxRoot: protocol.ZeroHash, PrevHash: protocol.ZeroHash, Proposer: proposer.addr}
	gsig, err := proposer.suite.Sign(proposer.sk, genHdr.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	genHdr.ProposerSig = gsig
	if err := st.Append(&protocol.Block{Header: genHdr}); err != nil {
		t.Fatal(err)
	}

	// Produce and persist three composite-signed transfer blocks.
	recipient := protocol.Address{0xEE}
	genesis.Accounts[recipient] = &state.Account{}
	parent := genesis
	ts := uint64(1730000000000)
	const n = 3
	for i := 0; i < n; i++ {
		h := uint64(i + 2)
		tx := &protocol.Transaction{
			Sender: payer.addr, Nonce: uint64(i), Kind: protocol.TxTransfer,
			To: recipient, Amount: 3 * state.MinStake, Fee: 2 * state.BaseFee,
			SigScheme: payer.scheme,
		}
		sig, err := payer.suite.Sign(payer.sk, tx.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		tx.Signature = sig
		block := &protocol.Block{
			Header: protocol.BlockHeader{
				Version: 1, Height: h, Timestamp: ts,
				PrevHash: parent.LastBlockHash, Proposer: proposer.addr,
			},
			Transactions: []*protocol.Transaction{tx},
		}
		block.Header.TxRoot = block.ComputeTxRoot()
		hsig, err := proposer.suite.Sign(proposer.sk, block.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		block.Header.ProposerSig = hsig

		next, err := state.ApplyBlock(parent, reg, block)
		if err != nil {
			t.Fatalf("apply block %d: %v", h, err)
		}
		if err := st.Append(block); err != nil {
			t.Fatalf("append block %d: %v", h, err)
		}
		parent = next
		ts += 1000
	}
	want := parent
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart: reopen the journal and replay it through the open-source
	// consensus path from a fresh copy of genesis.
	st2, err := store.Open(dir)
	if err != nil {
		t.Fatalf("reopen store (restart): %v", err)
	}
	defer st2.Close()

	if st2.Height() != uint64(n+1) {
		t.Fatalf("reopened journal height %d, want %d", st2.Height(), n+1)
	}
	rebuilt := genesis.Clone()
	for h := uint64(2); h <= st2.Height(); h++ {
		b, err := st2.Get(h)
		if err != nil {
			t.Fatalf("get %d: %v", h, err)
		}
		next, err := state.ApplyBlock(rebuilt, reg, b)
		if err != nil {
			t.Fatalf("replay block %d: %v", h, err)
		}
		rebuilt = next
	}

	// The restarted node must reconstruct byte-identical consensus state.
	if rebuilt.Height != want.Height {
		t.Fatalf("restarted height %d, want %d", rebuilt.Height, want.Height)
	}
	if !rebuilt.LastBlockHash.Equal(want.LastBlockHash) {
		t.Fatalf("restarted state root diverged after journal replay")
	}
	if rebuilt.TotalSupply() != want.TotalSupply() {
		t.Fatalf("restarted supply %d, want %d", rebuilt.TotalSupply(), want.TotalSupply())
	}
	if rebuilt.Accounts[recipient].Balance != want.Accounts[recipient].Balance {
		t.Fatalf("restarted recipient balance diverged: %d vs %d",
			rebuilt.Accounts[recipient].Balance, want.Accounts[recipient].Balance)
	}
	if rebuilt.Accounts[proposer.addr].Balance != want.Accounts[proposer.addr].Balance {
		t.Fatalf("restarted proposer fee balance diverged")
	}

	// A restarted node must be able to keep extending the journal, not just
	// read it back. Append one more block at the next height and reopen again
	// to prove appends after recovery stay contiguous (a position-cursor bug
	// would overwrite earlier records and corrupt the journal).
	h := uint64(n + 2)
	tx2 := &protocol.Transaction{
		Sender: payer.addr, Nonce: uint64(n), Kind: protocol.TxTransfer,
		To: recipient, Amount: state.MinStake, Fee: state.BaseFee,
		SigScheme: payer.scheme,
	}
	sig2, err := payer.suite.Sign(payer.sk, tx2.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	tx2.Signature = sig2
	block2 := &protocol.Block{
		Header: protocol.BlockHeader{
			Version: 1, Height: h, Timestamp: ts,
			PrevHash: rebuilt.LastBlockHash, Proposer: proposer.addr,
		},
		Transactions: []*protocol.Transaction{tx2},
	}
	block2.Header.TxRoot = block2.ComputeTxRoot()
	hsig2, err := proposer.suite.Sign(proposer.sk, block2.Header.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	block2.Header.ProposerSig = hsig2
	if _, err := state.ApplyBlock(rebuilt, reg, block2); err != nil {
		t.Fatalf("apply post-restart block %d: %v", h, err)
	}
	if err := st2.Append(block2); err != nil {
		t.Fatalf("append post-restart block %d: %v", h, err)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("close after post-restart append: %v", err)
	}

	// Reopen once more: the journal must hold n+2 contiguous records, with the
	// earlier heights intact (not overwritten by the post-restart append).
	st3, err := store.Open(dir)
	if err != nil {
		t.Fatalf("reopen after post-restart append: journal corrupted: %v", err)
	}
	defer st3.Close()
	if got, want := st3.Height(), uint64(n+2); got != want {
		t.Fatalf("journal height after post-restart append: got %d, want %d", got, want)
	}
	for hh := uint64(1); hh <= st3.Height(); hh++ {
		if _, err := st3.Get(hh); err != nil {
			t.Fatalf("get height %d after post-restart append: %v", hh, err)
		}
	}
}
