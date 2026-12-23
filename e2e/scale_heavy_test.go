package e2e

// Heavy-scale integration run: the "production mesh" simulation. More
// users, more blocks, more followers than the baseline scale test, all on
// one machine, all converging byte-identical.

import (
	"context"
	"sync"
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/p2p"
	"github.com/xuda1979/pq-chain/protocol"
	"github.com/xuda1979/pq-chain/state"
)

// TestE2EHeavyScaleManyNodesLongLoad exercises a larger workload than the
// baseline scale test: 100 users across three families, 40 blocks of
// round-robin transfers (4000 transactions), served from 6 seeds, synced by
// 48 followers plus 12 late joiners. Every node must converge byte-identical
// to the producer and total supply must be conserved exactly.
//
// Kept out of `go test -short` so the default suite stays fast; this is the
// production-readiness "hold for hours" gate.
func TestE2EHeavyScaleManyNodesLongLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("heavy scale is a production-readiness gate; use -short to skip")
	}
	reg := allPoolRegistry(t)

	// 100 users: 90 ML-DSA (cheap), 5 SLH-DSA, 5 composite.
	familyCtors := []struct {
		name  string
		count int
		f     func() crypto.Signer
	}{
		{"mldsa", 90, func() crypto.Signer { return crypto.NewMLDSA65() }},
		{"slhdsa", 5, func() crypto.Signer { return crypto.NewSLHDSA128s() }},
		{"composite", 5, func() crypto.Signer { return crypto.NewComposite() }},
	}
	var specs []userSpec
	for _, fc := range familyCtors {
		for i := 0; i < fc.count; i++ {
			specs = append(specs, userSpec{suite: fc.f})
		}
	}
	users := make([]*scaleUser, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(i int, sp userSpec) {
			defer wg.Done()
			users[i] = newScaleUser(t, sp.suite())
		}(i, sp)
	}
	wg.Wait()

	proposer := newAccount(t, crypto.NewComposite())

	const userFunds = 200 * state.MinStake
	alloc := make([]state.Allocation, 0, len(users)+1)
	for _, u := range users {
		alloc = append(alloc, state.Allocation{Address: u.addr, Amount: userFunds})
	}
	alloc = append(alloc, state.Allocation{Address: proposer.addr, Amount: 1000 * state.MinStake})
	genesis, err := state.NewGenesis(alloc)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		genesis.Accounts[u.addr].PubKey = append([]byte(nil), u.pk...)
		genesis.Accounts[u.addr].SigScheme = u.scheme
	}
	genesis.Accounts[proposer.addr].PubKey = append([]byte(nil), proposer.pk...)
	genesis.Accounts[proposer.addr].SigScheme = proposer.scheme
	genesis.Accounts[proposer.addr].Staked = state.MinStake
	genesis.LastBlockHash = protocol.ZeroHash

	// Workload: blocks of round-robin transfers (one per user per block).
	const blocks = 40
	chain := &memChain{}
	parent := genesis
	ts := uint64(1730000000000)
	const txFee = 2 * state.BaseFee
	txCount := 0
	for i := 0; i < blocks; i++ {
		h := uint64(i + 2)
		var txs []*protocol.Transaction
		for j, u := range users {
			to := users[(j+1)%len(users)].addr
			tx := &protocol.Transaction{
				Sender: u.addr, Nonce: u.nonce, Kind: protocol.TxTransfer,
				To: to, Amount: state.MinStake, Fee: txFee, SigScheme: u.scheme,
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
		txCount += len(txs)
		ts += 1000
	}
	want := parent
	if got, w := want.TotalSupply(), genesis.TotalSupply(); got != w {
		t.Fatalf("supply not conserved: %d != %d", got, w)
	}

	// Six seeds, two of each identity family.
	seedCtors := []func() crypto.Signer{
		func() crypto.Signer { return crypto.NewMLDSA65() },
		func() crypto.Signer { return crypto.NewSLHDSA128s() },
		func() crypto.Signer { return crypto.NewComposite() },
		func() crypto.Signer { return crypto.NewMLDSA65() },
		func() crypto.Signer { return crypto.NewSLHDSA128s() },
		func() crypto.Signer { return crypto.NewComposite() },
	}
	seedAddrs := make([]string, len(seedCtors))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i, ctor := range seedCtors {
		id, err := p2p.NewIdentity(ctor())
		if err != nil {
			t.Fatal(err)
		}
		cfg := p2p.Config{Version: p2p.ProtocolVersion, Registry: reg, NewSuite: ctor, Chain: chain}
		srv, err := p2p.Listen(cfg, id, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen seed %d: %v", i, err)
		}
		defer srv.Close()
		go srv.Serve(ctx)
		seedAddrs[i] = srv.Addr().String()
	}

	// 48 followers + 12 late joiners (from genesis and from mid-chain).
	followerCtor := func(i int) func() crypto.Signer {
		cs := []func() crypto.Signer{
			func() crypto.Signer { return crypto.NewMLDSA65() },
			func() crypto.Signer { return crypto.NewSLHDSA128s() },
			func() crypto.Signer { return crypto.NewComposite() },
		}
		return cs[i%len(cs)]
	}
	const followers = 48
	fs := make([]*state.State, followers)
	fErrs := make([]error, followers)
	var fwg sync.WaitGroup
	for i := 0; i < followers; i++ {
		fwg.Add(1)
		go func(i int) {
			defer fwg.Done()
			seed := seedAddrs[i%len(seedAddrs)]
			fs[i], fErrs[i] = syncChain(reg, followerCtor(i), seed, genesis, 10)
		}(i)
	}
	fwg.Wait()
	for i, err := range fErrs {
		if err != nil {
			t.Fatalf("follower %d: %v", i, err)
		}
	}

	const lateJoiners = 12
	ls := make([]*state.State, lateJoiners)
	lErrs := make([]error, lateJoiners)
	var lwg sync.WaitGroup
	// Late joiners start mid-chain from a trusted snapshot at the height-2
	// head (the same trusted-snapshot catch-up pattern a production node
	// uses), then page only the blocks above it.
	snap := genesis.Clone()
	b2, err := chain.Block(2)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := state.ApplyBlock(snap, reg, b2)
	if err != nil {
		t.Fatalf("snapshot h2: %v", err)
	}
	snap = ns

	for i := 0; i < lateJoiners; i++ {
		lwg.Add(1)
		go func(i int) {
			defer lwg.Done()
			seed := seedAddrs[i%len(seedAddrs)]
			ls[i], lErrs[i] = syncChain(reg, followerCtor(i), seed, snap, 10)
		}(i)
	}
	lwg.Wait()
	for i, err := range lErrs {
		if err != nil {
			t.Fatalf("late joiner %d: %v", i, err)
		}
	}

	// Convergence: identical state and defended supply.
	for i, got := range fs {
		assertStatesIdentical(t, i, got, want)
		if got.TotalSupply() != want.TotalSupply() {
			t.Fatalf("follower %d supply diverged", i)
		}
	}
	for i, got := range ls {
		assertStatesIdentical(t, followers+i, got, want)
		if got.TotalSupply() != want.TotalSupply() {
			t.Fatalf("late joiner %d supply diverged", i)
		}
	}

	t.Logf("heavy scale: %d users across 3 families, %d blocks, %d txs; %d seeds, %d followers + %d late joiners all byte-identical to producer, supply conserved",
		len(users), blocks, txCount, len(seedAddrs), followers, lateJoiners)
}
