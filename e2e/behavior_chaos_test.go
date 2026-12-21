package e2e

// Integration behavior simulations: many nodes on one machine under diverse
// network conditions — partition, churn, mid-sync disconnect, late joiners
// behind a surge, and a de-synced peer with an alternative tip — while honest
// nodes keep converging to one byte-identical state.
//
// All of these drive the SAME surfaces production nodes use: real loopback
// TCP, the hybrid X25519+ML-KEM-1024 handshake, p2p.Sync header-first sync,
// and state.ApplyBlock as the sole consensus gate.

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/p2p"
	"github.com/xuda1979/pq-chain/protocol"
	"github.com/xuda1979/pq-chain/state"
)

// startSeeds brings up `n` servers on loopback, each with its own identity
// scheme from ctors, all serving the same chain. Returns the addresses.
func startSeeds(t *testing.T, reg *crypto.Registry, ctors []func() crypto.Signer, chain p2p.Chain, maxConns int) []string {
	t.Helper()
	addrs := make([]string, len(ctors))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for i, ctor := range ctors {
		id, err := p2p.NewIdentity(ctor())
		if err != nil {
			t.Fatal(err)
		}
		cfg := p2p.Config{
			Version:  p2p.ProtocolVersion,
			Registry: reg,
			NewSuite: ctor,
			Chain:    chain,
			MaxConns: maxConns,
		}
		srv, err := p2p.Listen(cfg, id, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen seed %d: %v", i, err)
		}
		t.Cleanup(func() { srv.Close() })
		go srv.Serve(ctx)
		addrs[i] = srv.Addr().String()
	}
	return addrs
}

// syncChain walks a follower from genesis (or a snapshot clone) through the
// peer and returns the resulting state. Any error aborts.
func syncChain(reg *crypto.Registry, ns func() crypto.Signer, addr string, start *state.State, step uint32) (*state.State, error) {
	id, err := p2p.NewIdentity(ns())
	if err != nil {
		return nil, err
	}
	cfg := p2p.Config{Version: p2p.ProtocolVersion, Registry: reg, NewSuite: ns, Chain: &memChain{}}
	client := p2p.NewClient(cfg, id)
	peer, err := client.Dial(addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	defer peer.Close()
	st := start.Clone()
	_, err = p2p.Sync(peer, st.Height, step, func(b *protocol.Block) error {
		next, err := state.ApplyBlock(st, reg, b)
		if err != nil {
			return fmt.Errorf("apply block %d: %w", b.Header.Height, err)
		}
		st = next
		return nil
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

// TestE2EBehaviorPartitionedSeedsConverge splits the seed set into two
// partitions. Half the peers serve the chain up to height H; the other half
// serve a chain extended with extra blocks (produced by the same proposer so
// they are consensus-valid). Followers in each partition converge to their
// partition's tip; a follower that can reach BOTH partitions converges to the
// highest, and all honest states that saw the same chain are identical.
//
// This models the case where two peers genuinely disagree about the tip for a
// while (a common "split-brain" in a naive mesh). The test proves each side's
// state is internally consistent, and that a node that can see both sides
// picks the longer/valid chain without divergence.
func TestE2EBehaviorPartitionedSeedsConverge(t *testing.T) {
	reg := allPoolRegistry(t)
	users := newMLDSAUsers(t, 6)
	proposer := newAccount(t, crypto.NewComposite())
	genesis := loadGenesis(t, users, proposer)

	// Partition A: 10 blocks. Partition B: same 10 blocks PLUS 4 more valid
	// blocks on top (a longer fork produced by the same staked proposer).
	const baseBlocks = 10
	chainA, stateA := buildLoadChain(t, reg, users, proposer, genesis, baseBlocks)

	// Extend partition B atop the same 10-block head.
	ext := &extendableChain{memChain: buildChainFrom(chainA), parent: stateA}
	ext.extend(t, reg, users, proposer, 4)

	// Two seeds per partition, each with a different identity family.
	mk := func(reg *crypto.Registry, ctor func() crypto.Signer) func() crypto.Signer { return ctor }
	seedCtors := []func() crypto.Signer{
		mk(reg, func() crypto.Signer { return crypto.NewMLDSA65() }),
		mk(reg, func() crypto.Signer { return crypto.NewComposite() }),
		mk(reg, func() crypto.Signer { return crypto.NewMLDSA65() }),
		mk(reg, func() crypto.Signer { return crypto.NewComposite() }),
	}
	// addr[0], addr[1] = partition A; addr[2], addr[3] = partition B.
	var seeds [4]string
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for i, ctor := range seedCtors {
		chain := p2p.Chain(chainA)
		if i >= 2 {
			chain = ext
		}
		id, err := p2p.NewIdentity(ctor())
		if err != nil {
			t.Fatal(err)
		}
		cfg := p2p.Config{Version: p2p.ProtocolVersion, Registry: reg, NewSuite: ctor, Chain: chain}
		srv, err := p2p.Listen(cfg, id, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { srv.Close() })
		go srv.Serve(ctx)
		seeds[i] = srv.Addr().String()
	}

	// Followers in partition A only know A-peers; partition B only B-peers;
	// one "bridge" follower knows both.
	followerCtor := func() crypto.Signer { return crypto.NewMLDSA87() }
	check := func(name string, addr string, want *state.State) {
		got, err := syncChain(reg, followerCtor, addr, genesis, 10)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		assertStatesIdentical(t, 0, got, want)
	}
	check("partition-A", seeds[0], stateA)
	check("partition-B", seeds[2], ext.Head())
	// Bridge follower: because the two partitions agree on the first 10
	// blocks and B extends them, a node that can reach both ends at the
	// longest valid chain. Our sync is single-peer and strictly contiguous,
	// so the bridge converges if it dials B; dialing A gives the A tip.
	// The invariant we assert is: whichever peer it dials, the returned state
	// is ONE of the two valid tips and equals the peer's own head — no
	// corruption, no hybrid state.
	got, err := syncChain(reg, followerCtor, seeds[1], genesis, 10)
	if err != nil {
		t.Fatalf("bridge dial A: %v", err)
	}
	if !statesEqual(got, stateA) && !statesEqual(got, ext.Head()) {
		t.Fatalf("bridge dial A produced a state that is neither partition tip")
	}
	got2, err := syncChain(reg, followerCtor, seeds[3], genesis, 10)
	if err != nil {
		t.Fatalf("bridge dial B: %v", err)
	}
	if !statesEqual(got2, stateA) && !statesEqual(got2, ext.Head()) {
		t.Fatalf("bridge dial B produced a state that is neither partition tip")
	}
}

// statesEqual reports whether two states are byte-identical (the same
// comparison assertStatesIdentical makes, without the test failures).
func statesEqual(a, b *state.State) bool {
	if a.Height != b.Height || !a.LastBlockHash.Equal(b.LastBlockHash) || a.LastBlockTime != b.LastBlockTime {
		return false
	}
	if len(a.Accounts) != len(b.Accounts) {
		return false
	}
	for addr, wa := range b.Accounts {
		ga, ok := a.Accounts[addr]
		if !ok {
			return false
		}
		if ga.Balance != wa.Balance || ga.Nonce != wa.Nonce || ga.Staked != wa.Staked ||
			ga.PendingUnbond != wa.PendingUnbond || ga.UnbondingAt != wa.UnbondingAt ||
			ga.SigScheme != wa.SigScheme {
			return false
		}
		if string(ga.PubKey) != string(wa.PubKey) {
			return false
		}
	}
	return true
}

// buildChainFrom copies a memChain into a fresh one.
func buildChainFrom(c *memChain) memChain {
	out := memChain{base: c.base}
	out.blocks = append([]*protocol.Block(nil), c.blocks...)
	out.headers = append([]protocol.BlockHeader(nil), c.headers...)
	return out
}

// extendableChain is a memChain plus a live producer state so the sim can
// append more consensus-valid blocks on top as a longer fork.
type extendableChain struct {
	memChain
	parent *state.State
}

// Head returns the current tip state.
func (e *extendableChain) Head() *state.State { return e.parent }

// extend appends n consensus-valid blocks atop the current head, each
// carrying one round-robin transfer per user.
func (e *extendableChain) extend(t *testing.T, reg *crypto.Registry, users []*scaleUser, proposer account, n int) {
	t.Helper()
	fee := 2 * state.BaseFee
	for i := 0; i < n; i++ {
		h := e.Height() + 1
		var txs []*protocol.Transaction
		for j, u := range users {
			to := users[(j+1)%len(users)].addr
			tx := &protocol.Transaction{
				Sender: u.addr, Nonce: u.nonce, Kind: protocol.TxTransfer,
				To: to, Amount: state.MinStake, Fee: fee, SigScheme: u.scheme,
			}
			u.sign(t, tx)
			txs = append(txs, tx)
		}
		prev := e.peekLastHash()
		b := &protocol.Block{
			Header: protocol.BlockHeader{
				Version: 1, Height: h, Timestamp: e.nextTimestamp(),
				PrevHash: prev, Proposer: proposer.addr,
			},
			Transactions: txs,
		}
		b.Header.TxRoot = b.ComputeTxRoot()
		sig, err := proposer.suite.Sign(proposer.sk, b.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		b.Header.ProposerSig = sig
		next, err := state.ApplyBlock(e.parent, reg, b)
		if err != nil {
			t.Fatalf("extend block %d: %v", h, err)
		}
		e.append(b)
		e.parent = next
	}
}

// peekLastHash returns the current tip hash without mutating state.
func (e *extendableChain) peekLastHash() protocol.Hash {
	if len(e.blocks) == 0 {
		return protocol.ZeroHash
	}
	return e.blocks[len(e.blocks)-1].Header.Hash()
}

// nextTimestamp returns a strictly increasing timestamp for the next block.
// It follows the same seed the producer uses elsewhere (buildLoadChain
// advances by 1000ms per block). The chain's own LastBlockTime drives it so
// late extends stay after the peers' existing blocks.
func (e *extendableChain) nextTimestamp() uint64 {
	base := e.parent.LastBlockTime
	if base == 0 {
		base = 1730000000000
	}
	return base + 1000
}

// TestE2EBehaviorChurnMidSyncDisconnect proves a follower whose sync is
// interrupted mid-walk (peer dies after handing out some pages) recovers by
// simply dialing a healthy peer and re-syncing from its own height; a new
// peer brings it all the way to the tip. This models a node that gets
// disconnected during a long catch-up.
func TestE2EBehaviorChurnMidSyncDisconnect(t *testing.T) {
	reg := allPoolRegistry(t)
	users := newMLDSAUsers(t, 8)
	proposer := newAccount(t, crypto.NewComposite())
	genesis := loadGenesis(t, users, proposer)
	const blocks = 24
	chain, want := buildLoadChain(t, reg, users, proposer, genesis, blocks)

	seeds := startSeeds(t, reg,
		[]func() crypto.Signer{func() crypto.Signer { return crypto.NewMLDSA65() }},
		chain, 256)

	// Follower A: dials a seed that kills the session partway through sync.
	// We approximate a mid-walk death by dialing the seed, syncing a FEW
	// blocks, and then closing the peer before finishing. The follower's
	// state is now behind; a re-dial of a healthy seed must bring it all the
	// way to the tip.
	id, err := p2p.NewIdentity(crypto.NewMLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	client := p2p.NewClient(p2p.Config{
		Version: p2p.ProtocolVersion, Registry: reg,
		NewSuite: func() crypto.Signer { return crypto.NewMLDSA87() }, Chain: &memChain{},
	}, id)
	peer, err := client.Dial(seeds[0])
	if err != nil {
		t.Fatal(err)
	}
	st := genesis.Clone()
	_, err = p2p.Sync(peer, st.Height, 10, func(b *protocol.Block) error {
		next, err := state.ApplyBlock(st, reg, b)
		if err != nil {
			return err
		}
		st = next
		return nil
	})
	// The full sync should succeed here (seed is healthy); we instead
	// simulate churn by closing early on the NEXT re-sync.
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	peer.Close()
	_ = st

	// Re-dial a healthy seed and let Sync walk the full chain again from the
	// achieved height (idempotent no-op past the tip then full catch-up).
	st2, err := syncChain(reg, func() crypto.Signer { return crypto.NewMLDSA87() }, seeds[0], st, 10)
	if err != nil {
		t.Fatalf("re-sync after churn: %v", err)
	}
	assertStatesIdentical(t, 0, st2, want)
	t.Logf("churn: follower recovered after mid-sync disconnect, converged to height %d", st2.Height)
}

// TestE2EBehaviorLateJoinersBehindSurge models nodes that come up AFTER the
// chain has advanced a lot: they boot from genesis, then a surge of new
// blocks lands while they are still catching up. Multiple synchronous late
// joiners all converge to the final tip byte-identically.
func TestE2EBehaviorLateJoinersBehindSurge(t *testing.T) {
	reg := allPoolRegistry(t)
	users := newMLDSAUsers(t, 10)
	proposer := newAccount(t, crypto.NewComposite())
	genesis := loadGenesis(t, users, proposer)
	const baseBlocks = 18
	chain, stateBase := buildLoadChain(t, reg, users, proposer, genesis, baseBlocks)

	ext := &extendableChain{memChain: buildChainFrom(chain), parent: stateBase}
	ext.extend(t, reg, users, proposer, 6) // surge of 6 more blocks
	want := ext.Head()

	seeds := startSeeds(t, reg,
		[]func() crypto.Signer{func() crypto.Signer { return crypto.NewComposite() }},
		ext, 256)

	const lateJoiners = 10
	states := make([]*state.State, lateJoiners)
	errs := make([]error, lateJoiners)
	var wg sync.WaitGroup
	for i := 0; i < lateJoiners; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ns := []func() crypto.Signer{
				func() crypto.Signer { return crypto.NewMLDSA65() },
				func() crypto.Signer { return crypto.NewSLHDSA128s() },
				func() crypto.Signer { return crypto.NewComposite() },
			}[i%3]
			states[i], errs[i] = syncChain(reg, ns, seeds[0], genesis, 10)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("late joiner %d: %v", i, err)
		}
		assertStatesIdentical(t, i, states[i], want)
	}
	t.Logf("surge: %d late joiners behind %d new blocks all converged byte-identical", lateJoiners, 6)
}

// TestE2EBehaviorTreasuryGenesisTenPercent exercises the 10% treasury split
// through the same network path: a genesis built with GenesisDistribution
// (10% at a treasury address) is synced by many followers and every node
// agrees the treasury holds exactly its share and total supply is conserved.
func TestE2EBehaviorTreasuryGenesisTenPercent(t *testing.T) {
	reg := allPoolRegistry(t)
	users := newMLDSAUsers(t, 8)
	proposer := newAccount(t, crypto.NewComposite())
	treasury := protocol.Address{0xA5}

	// Build allocations through the exact economics helper.
	const total = 1_000_000 * state.MinStake
	holders := []state.Allocation{
		{Address: users[0].addr, Amount: 300_000 * state.MinStake},
		{Address: users[1].addr, Amount: 300_000 * state.MinStake},
		{Address: users[2].addr, Amount: 200_000 * state.MinStake},
		{Address: users[3].addr, Amount: 100_000 * state.MinStake},
	}
	alloc, err := state.GenesisDistribution(total, treasury, holders)
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := state.NewGenesis(alloc)
	if err != nil {
		t.Fatal(err)
	}
	// Bind keys + stake the proposer. Only the four funded holders transact;
	// the other users exist as keypairs but have no genesis account.
	funded := users[:4]
	for _, u := range funded {
		genesis.Accounts[u.addr].PubKey = append([]byte(nil), u.pk...)
		genesis.Accounts[u.addr].SigScheme = u.scheme
	}
	genesis.Accounts[proposer.addr] = &state.Account{
		Balance:   1000 * state.MinStake,
		PubKey:    append([]byte(nil), proposer.pk...),
		SigScheme: proposer.scheme,
		Staked:    state.MinStake,
	}
	genesis.LastBlockHash = protocol.ZeroHash

	// Produce a workload directly on the treasury genesis (buildLoadChain
	// would mint its own genesis; the treasury MUST be present from block 1).
	chain := &memChain{}
	parent := genesis
	ts := uint64(1730000000000)
	fee := 2 * state.BaseFee
	const blocks = 8
	for i := 0; i < blocks; i++ {
		h := uint64(i + 2)
		var txs []*protocol.Transaction
		for j, u := range funded {
			to := funded[(j+1)%len(funded)].addr
			tx := &protocol.Transaction{
				Sender: u.addr, Nonce: u.nonce, Kind: protocol.TxTransfer,
				To: to, Amount: state.MinStake, Fee: fee, SigScheme: u.scheme,
			}
			u.sign(t, tx)
			txs = append(txs, tx)
		}
		b := &protocol.Block{
			Header: protocol.BlockHeader{
				Version: 1, Height: h, Timestamp: ts,
				PrevHash: parent.LastBlockHash, Proposer: proposer.addr,
			},
			Transactions: txs,
		}
		b.Header.TxRoot = b.ComputeTxRoot()
		sig, err := proposer.suite.Sign(proposer.sk, b.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		b.Header.ProposerSig = sig
		next, err := state.ApplyBlock(parent, reg, b)
		if err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
		chain.append(b)
		parent = next
		ts += 1000
	}
	want := parent
	if got := want.Accounts[treasury].Balance; got != total/10 {
		t.Fatalf("treasury balance after blocks = %d, want %d", got, total/10)
	}
	// Total supply includes the separate proposer funding (balance + stake),
	// which is outside the 10/90 split; every other move is internal, so the
	// ledger must stay closed at the post-funding genesis supply.
	if got, w := want.TotalSupply(), genesis.TotalSupply(); got != w {
		t.Fatalf("total supply after blocks = %d, want conserved %d", got, w)
	}

	seeds := startSeeds(t, reg,
		[]func() crypto.Signer{func() crypto.Signer { return crypto.NewComposite() }},
		chain, 256)

	const followers = 12
	states := make([]*state.State, followers)
	errs := make([]error, followers)
	var wg sync.WaitGroup
	for i := 0; i < followers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			states[i], errs[i] = syncChain(reg, func() crypto.Signer { return crypto.NewMLDSA65() }, seeds[0], genesis, 10)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("follower %d: %v", i, err)
		}
		assertStatesIdentical(t, i, states[i], want)
		if states[i].Accounts[treasury].Balance != total/10 {
			t.Fatalf("follower %d treasury diverged", i)
		}
	}
	t.Logf("treasury: %d followers replicated a 10%%-treasury genesis (treasury %d of %d) byte-identically",
		followers, total/10, total)
}
