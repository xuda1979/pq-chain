package e2e

// Scale test: MANY nodes and MANY users transacting on one machine.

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

// syncFollowerFrom is like syncFollower but bootstraps a late-joining node
// from an intermediate consensus snapshot instead of genesis: it starts from
// `start` and pages only the blocks above start.Height. This exercises the
// production pattern of a node catching up from a trusted snapshot rather
// than replaying history from block zero.
func syncFollowerFrom(reg *crypto.Registry, ns func() crypto.Signer, addr string, start *state.State) (*state.State, error) {
	id, err := p2p.NewIdentity(ns())
	if err != nil {
		return nil, err
	}
	chain := &memChain{}
	cfg := p2p.Config{Version: p2p.ProtocolVersion, Registry: reg, NewSuite: ns, Chain: chain}
	client := p2p.NewClient(cfg, id)
	peer, err := client.Dial(addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	defer peer.Close()

	st := start.Clone()
	_, err = p2p.Sync(peer, st.Height, 10, func(b *protocol.Block) error {
		next, err := state.ApplyBlock(st, reg, b)
		if err != nil {
			return fmt.Errorf("apply block %d: %w", b.Header.Height, err)
		}
		st = next
		chain.append(b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

// TestE2EScaleManyNodesManyUsers stands up several independent seed nodes on
// real loopback TCP (each with a different hybrid-KX identity scheme), drives
// a realistic multi-block workload from a population of users spanning every
// signature family (ML-DSA, SLH-DSA, composite), including staking, an
// unstake that opens an unbonding, and a live key rotation, and then has a
// fleet of follower nodes — more than there are seeds — concurrently dial,
// hybrid-handshake, sync, and apply the whole chain through the exact
// consensus entrypoint production nodes use (state.ApplyBlock).
//
// Acceptance is convergence, not liveness alone: every follower, regardless
// of which seed it synced from or which identity scheme it holds, must end
// with a state BYTE-IDENTICAL to the producer's across every account and all
// chain metadata, and total supply must be conserved exactly. This is the
// "simulate many nodes and users doing transactions locally" harness.

// scale user spec: which family the account enrols with.
type userSpec struct {
	suite func() crypto.Signer
}

// scaleUser is a user's mutable signing identity as the workload progresses.
// A key rotation swaps suite/pk/sk/scheme in place, so later transactions
// from that user are signed by — and verified against — the rotated key.
type scaleUser struct {
	addr   protocol.Address
	suite  crypto.Signer
	pk     crypto.PublicKey
	sk     crypto.PrivateKey
	scheme protocol.SignatureScheme
	nonce  uint64
}

func (u *scaleUser) sign(t *testing.T, tx *protocol.Transaction) {
	t.Helper()
	sig, err := u.suite.Sign(u.sk, tx.SignBytes())
	if err != nil {
		t.Fatalf("sign tx for %x: %v", u.addr[:4], err)
	}
	tx.Signature = sig
	u.nonce++
}

// newScaleUser generates one user keypair. Key generation for the hash-based
// families is comparatively slow, so callers generate users concurrently.
func newScaleUser(t *testing.T, suite crypto.Signer) *scaleUser {
	t.Helper()
	pk, sk, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(suite.Scheme(), pk)
	if err != nil {
		t.Fatal(err)
	}
	return &scaleUser{addr: addr, suite: suite, pk: pk, sk: sk, scheme: suite.Scheme()}
}

func TestE2EScaleManyNodesManyUsers(t *testing.T) {
	const (
		followers = 16 // many followers fan-in over a small seed set
		// Workload blocks (heights 2..blocks+1). Kept above the Sync page
		// size used below (step=10) so each follower must page through the
		// chain in multiple batches — exercising paginated sync convergence,
		// not a single-shot fetch.
		blocks = 12
	)
	reg := fullRegistry(t)

	// --- Generate the user population concurrently (keygen is the slow part) ---
	// Per-family population sizes: ML-DSA keygen/sign is ~1.6ms while the
	// hash-based families are ~240ms, so the bulk "many users" crowd is
	// ML-DSA and the expensive families stay at a representative 3 each.
	// 45 ML-DSA + 3 SLH-DSA + 3 composite = 51 users.
	familyCtors := []struct {
		name  string
		count int
		f     func() crypto.Signer
	}{
		{"mldsa", 45, func() crypto.Signer { return crypto.NewMLDSA65() }},
		{"slhdsa", 3, func() crypto.Signer { return crypto.NewSLHDSA128s() }},
		{"composite", 3, func() crypto.Signer { return crypto.NewComposite() }},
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

	// --- Genesis: fund every user and the staked proposer, bind keys ---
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

	// --- Producer: build a realistic multi-block workload ---
	chain := &memChain{}
	parent := genesis
	ts := uint64(1730000000000)
	txCount := 0
	var proposerFees uint64
	const txFee = 2 * state.BaseFee

	// seedKey is a helper to sign a proposer header for the given height/prev.
	buildBlock := func(h uint64, txs []*protocol.Transaction) *protocol.Block {
		b := &protocol.Block{
			Header: protocol.BlockHeader{
				Version: 1, Height: h, Timestamp: ts,
				PrevHash: parent.LastBlockHash, Proposer: proposer.addr,
			},
			Transactions: txs,
		}
		b.Header.TxRoot = b.ComputeTxRoot()
		hsig, err := proposer.suite.Sign(proposer.sk, b.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		b.Header.ProposerSig = hsig
		return b
	}
	commit := func(b *protocol.Block) {
		next, err := state.ApplyBlock(parent, reg, b)
		if err != nil {
			t.Fatalf("produce block %d (%d txs): %v", b.Header.Height, len(b.Transactions), err)
		}
		chain.append(b)
		parent = next
		txCount += len(b.Transactions)
		proposerFees += uint64(len(b.Transactions)) * txFee
		ts += 1000
	}

	// Height 2: every user stakes the minimum (admission to the validator set).
	{
		var txs []*protocol.Transaction
		for _, u := range users {
			tx := &protocol.Transaction{
				Sender: u.addr, Nonce: u.nonce, Kind: protocol.TxStake,
				Amount: state.MinStake, Fee: txFee, SigScheme: u.scheme,
			}
			u.sign(t, tx)
			txs = append(txs, tx)
		}
		commit(buildBlock(2, txs))
	}
	// snapshotH2 is a valid intermediate consensus state (every user staked).
	// Late joiners bootstrap from it and page only the blocks above it, the
	// way a production node catches up from a trusted snapshot instead of
	// replaying history from genesis.
	snapshotH2 := parent

	// Height 3: user 0 unstakes (opens an unbonding); everyone else transfers
	// one slot round-robin to the next user.
	{
		var txs []*protocol.Transaction
		for i, u := range users {
			var tx *protocol.Transaction
			if i == 0 {
				tx = &protocol.Transaction{
					Sender: u.addr, Nonce: u.nonce, Kind: protocol.TxUnstake,
					Amount: state.MinStake, Fee: txFee, SigScheme: u.scheme,
				}
			} else {
				to := users[(i+1)%len(users)].addr
				tx = &protocol.Transaction{
					Sender: u.addr, Nonce: u.nonce, Kind: protocol.TxTransfer,
					To: to, Amount: state.MinStake, Fee: txFee, SigScheme: u.scheme,
				}
			}
			u.sign(t, tx)
			txs = append(txs, tx)
		}
		commit(buildBlock(3, txs))
	}

	// Height 4: user 0 rotates its signature key to a fresh ML-DSA-65 key
	// (migration path), then keeps transacting under the NEW key. Other users
	// transfer as usual.
	{
		var txs []*protocol.Transaction
		rot := users[0]
		newSuite := crypto.NewMLDSA65()
		newPK, newSK, err := newSuite.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		rotTx := &protocol.Transaction{
			Sender: rot.addr, Nonce: rot.nonce, Kind: protocol.TxRegisterKey,
			Fee: txFee, Payload: append([]byte(nil), newPK...), SigScheme: newSuite.Scheme(),
		}
		// Rotation is authorized by the OLD key, committed over the new key.
		rot.sign(t, rotTx)
		txs = append(txs, rotTx)
		// Adopt the new identity for subsequent blocks.
		rot.suite, rot.pk, rot.sk, rot.scheme = newSuite, newPK, newSK, newSuite.Scheme()
		for i, u := range users {
			if i == 0 {
				continue
			}
			to := users[(i+1)%len(users)].addr
			tx := &protocol.Transaction{
				Sender: u.addr, Nonce: u.nonce, Kind: protocol.TxTransfer,
				To: to, Amount: state.MinStake, Fee: txFee, SigScheme: u.scheme,
			}
			u.sign(t, tx)
			txs = append(txs, tx)
		}
		commit(buildBlock(4, txs))
	}

	// Heights 5..blocks+1: a steady state of every user transferring each
	// block. Every user (including the rotated one, now on its new key) must
	// keep producing consensus-valid transactions.
	for h := uint64(5); h <= blocks+1; h++ {
		var txs []*protocol.Transaction
		for i, u := range users {
			to := users[(i+1)%len(users)].addr
			tx := &protocol.Transaction{
				Sender: u.addr, Nonce: u.nonce, Kind: protocol.TxTransfer,
				To: to, Amount: state.MinStake, Fee: txFee, SigScheme: u.scheme,
			}
			u.sign(t, tx)
			txs = append(txs, tx)
		}
		commit(buildBlock(h, txs))
	}
	want := parent

	// Supply conservation on the producer: transfers/stakes/unstakes and fees
	// are all internal moves, so total supply is unchanged from genesis.
	if got, w := want.TotalSupply(), genesis.TotalSupply(); got != w {
		t.Fatalf("producer total supply %d, want conserved %d", got, w)
	}
	if got, w := want.Accounts[proposer.addr].Balance-genesis.Accounts[proposer.addr].Balance, proposerFees; got != w {
		t.Fatalf("proposer collected %d in fees, want %d", got, w)
	}
	// The unstake at height 3 must have opened a pending unbonding for user 0
	// with the protocol's unbonding delay.
	u0 := users[0]
	if a := want.Accounts[u0.addr]; a.PendingUnbond != state.MinStake || a.UnbondingAt == 0 {
		t.Fatalf("user0 unbonding not pending: PendingUnbond=%d UnbondingAt=%d",
			a.PendingUnbond, a.UnbondingAt)
	}
	if a := want.Accounts[u0.addr]; a.SigScheme != crypto.NewMLDSA65().Scheme() {
		t.Fatalf("user0 key rotation did not take effect: scheme=%s", a.SigScheme)
	}
	// Every user signs exactly one transaction in every workload block
	// (heights 2..blocks+1), so each account's on-chain nonce must equal the
	// block count. This proves all 51 users' transactions actually landed and
	// were applied — not merely that the nodes replicate whatever state exists.
	for i, u := range users {
		if got := want.Accounts[u.addr].Nonce; got != blocks {
			t.Fatalf("user %d nonce = %d, want %d (one tx per block)", i, got, blocks)
		}
	}

	// --- Serve the chain from several seed nodes on real loopback TCP ---
	// Each seed holds a DIFFERENT hybrid identity scheme, so followers
	// handshake across all families they might meet in a real network.
	seedCtors := []func() crypto.Signer{
		func() crypto.Signer { return crypto.NewComposite() },
		func() crypto.Signer { return crypto.NewMLDSA65() },
		func() crypto.Signer { return crypto.NewSLHDSA128s() },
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

	// --- Fleet of followers fan-in to the seeds, each with a distinct identity ---
	followerCtors := []func() crypto.Signer{
		func() crypto.Signer { return crypto.NewMLDSA65() },
		func() crypto.Signer { return crypto.NewSLHDSA128s() },
		func() crypto.Signer { return crypto.NewComposite() },
	}
	finalStates := make([]*state.State, followers)
	errs := make([]error, followers)
	var fwg sync.WaitGroup
	for i := 0; i < followers; i++ {
		fwg.Add(1)
		go func(i int) {
			defer fwg.Done()
			ns := followerCtors[i%len(followerCtors)]
			seed := seedAddrs[i%len(seedAddrs)]
			finalStates[i], errs[i] = syncFollower(reg, ns, seed, genesis)
		}(i)
	}
	fwg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("follower %d (seed %d): %v", i, i%len(seedAddrs), err)
		}
	}

	// --- Late joiners: bootstrap from the height-2 snapshot, page only the tail ---
	// These nodes come online AFTER the chain has advanced, so instead of
	// replaying history from genesis they start from a trusted intermediate
	// snapshot and sync just the blocks above it. They must still converge to
	// the exact same head state as everyone else.
	const lateJoiners = 6
	lateStates := make([]*state.State, lateJoiners)
	lateErrs := make([]error, lateJoiners)
	var lwg sync.WaitGroup
	for i := 0; i < lateJoiners; i++ {
		lwg.Add(1)
		go func(i int) {
			defer lwg.Done()
			ns := followerCtors[i%len(followerCtors)]
			seed := seedAddrs[i%len(seedAddrs)]
			lateStates[i], lateErrs[i] = syncFollowerFrom(reg, ns, seed, snapshotH2)
		}(i)
	}
	lwg.Wait()
	for i, err := range lateErrs {
		if err != nil {
			t.Fatalf("late joiner %d (seed %d): %v", i, i%len(seedAddrs), err)
		}
	}

	// --- Acceptance: full convergence, not just liveness ---
	for i, got := range finalStates {
		assertStatesIdentical(t, i, got, want)
		if gs, w := got.TotalSupply(), want.TotalSupply(); gs != w {
			t.Fatalf("follower %d total supply %d, want %d", i, gs, w)
		}
		if a := got.Accounts[u0.addr]; a.PendingUnbond != state.MinStake || a.UnbondingAt != want.Accounts[u0.addr].UnbondingAt {
			t.Fatalf("follower %d unbonding diverged: %+v", i, *a)
		}
	}
	for i, got := range lateStates {
		assertStatesIdentical(t, followers+i, got, want)
		if gs, w := got.TotalSupply(), want.TotalSupply(); gs != w {
			t.Fatalf("late joiner %d total supply %d, want %d", i, gs, w)
		}
	}

	t.Logf("scale sim converged: %d users across 3 families, %d blocks, %d txs, %d fees; %d seeds, %d followers + %d late-joiners (from snapshot h2) all byte-identical to producer",
		len(users), blocks, txCount, proposerFees, len(seedAddrs), followers, lateJoiners)
}
