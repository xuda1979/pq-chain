package e2e

// Stress and chaos harness: many nodes on one machine under sustained load,
// hostile-peer storms while honest nodes sync, and restart/replay convergence.
//
// Design constraints: the host has ~3 GiB free. The workload is bounded
// (dozens of blocks, tens of users, a few dozen connections) so peak concurrent
// memory stays well under a quarter of free memory; each heavy object (a block)
// is small (hash-based signatures are the only large ones and stay rare).
//
// Every test asserts CONVERGENCE, not just liveness: after the disturbance each
// honest follower must hold a state byte-identical to the producer across every
// account and all chain metadata, and total supply must be conserved.

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/p2p"
	"github.com/xuda1979/pq-chain/protocol"
	"github.com/xuda1979/pq-chain/state"
	"github.com/xuda1979/pq-chain/store"
)

// buildLoadChain produces `blocks` sequential blocks, each carrying one
// transfer from every user to the next (round-robin), all under ML-DSA-65 so
// the workload is cheap enough to run hundreds of transactions in-test. It
// returns the chain, the final producer state, and the user population.
func buildLoadChain(t *testing.T, reg *crypto.Registry, users []*scaleUser, proposer account, genesis *state.State, blocks int) (*memChain, *state.State) {
	t.Helper()
	chain := &memChain{}
	parent := genesis
	ts := uint64(1730000000000)
	const txFee = 2 * state.BaseFee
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
		ts += 1000
	}
	return chain, parent
}

// loadGenesis funds users + a staked proposer and enrolls keys directly.
func loadGenesis(t *testing.T, users []*scaleUser, proposer account) *state.State {
	t.Helper()
	const funds = 500 * state.MinStake
	alloc := make([]state.Allocation, 0, len(users)+1)
	for _, u := range users {
		alloc = append(alloc, state.Allocation{Address: u.addr, Amount: funds})
	}
	alloc = append(alloc, state.Allocation{Address: proposer.addr, Amount: 1000 * state.MinStake})
	g, err := state.NewGenesis(alloc)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		g.Accounts[u.addr].PubKey = append([]byte(nil), u.pk...)
		g.Accounts[u.addr].SigScheme = u.scheme
	}
	g.Accounts[proposer.addr].PubKey = append([]byte(nil), proposer.pk...)
	g.Accounts[proposer.addr].SigScheme = proposer.scheme
	g.Accounts[proposer.addr].Staked = state.MinStake
	g.LastBlockHash = protocol.ZeroHash
	return g
}

func newMLDSAUsers(t *testing.T, n int) []*scaleUser {
	t.Helper()
	users := make([]*scaleUser, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			users[i] = newScaleUser(t, crypto.NewMLDSA65())
		}(i)
	}
	wg.Wait()
	return users
}

// TestE2EStressSustainedManyNodes drives a sustained workload (30 blocks × 24
// users = 720 signed transactions) and has 32 followers sync it concurrently
// from 4 seeds in a mesh, each follower repeatedly re-syncing to its achieved
// height (idempotent no-op past the tip) to model polling nodes. All followers
// must converge byte-identically.
func TestE2EStressSustainedManyNodes(t *testing.T) {
	reg := fullRegistry(t)
	users := newMLDSAUsers(t, 24)
	proposer := newAccount(t, crypto.NewComposite())
	genesis := loadGenesis(t, users, proposer)
	const blocks = 30
	chain, want := buildLoadChain(t, reg, users, proposer, genesis, blocks)

	// Four seeds, each a different identity family.
	seedCtors := []func() crypto.Signer{
		func() crypto.Signer { return crypto.NewMLDSA65() },
		func() crypto.Signer { return crypto.NewSLHDSA128s() },
		func() crypto.Signer { return crypto.NewComposite() },
		func() crypto.Signer { return crypto.NewMLDSA87() },
	}
	reg2 := allPoolRegistry(t) // seeds must be able to verify each other's identities
	seedAddrs := make([]string, len(seedCtors))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i, ctor := range seedCtors {
		id, err := p2p.NewIdentity(ctor())
		if err != nil {
			t.Fatal(err)
		}
		cfg := p2p.Config{Version: p2p.ProtocolVersion, Registry: reg2, NewSuite: ctor, Chain: chain}
		srv, err := p2p.Listen(cfg, id, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen seed %d: %v", i, err)
		}
		defer srv.Close()
		go srv.Serve(ctx)
		seedAddrs[i] = srv.Addr().String()
	}

	const followers = 32
	final := make([]*state.State, followers)
	errs := make([]error, followers)
	var wg sync.WaitGroup
	for i := 0; i < followers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ns := seedCtors[i%len(seedCtors)]
			seed := seedAddrs[i%len(seedAddrs)]
			st, err := syncFollower(reg2, ns, seed, genesis)
			if err != nil {
				errs[i] = err
				return
			}
			// Poll again: a node already at the tip must converge to a no-op
			// without divergence (idempotent sync).
			st, err = syncFollower2(reg2, ns, seed, st)
			final[i], errs[i] = st, err
		}(i)
	}
	wg.Wait()
	for i := range final {
		if errs[i] != nil {
			t.Fatalf("follower %d: %v", i, errs[i])
		}
		assertStatesIdentical(t, i, final[i], want)
		if final[i].TotalSupply() != want.TotalSupply() {
			t.Fatalf("follower %d supply %d != %d", i, final[i].TotalSupply(), want.TotalSupply())
		}
	}
	t.Logf("sustained: %d blocks x %d users = %d txs, %d seeds, %d followers converged byte-identical",
		blocks, len(users), blocks*len(users), len(seedAddrs), followers)
}

// syncFollowerRetry is syncFollower plus bounded retry-with-backoff on the
// dial+sync, modeling a node that keeps trying a peer that is momentarily
// saturated (e.g. by a hostile connection storm). It never alters consensus:
// a peer that briefly cannot accept the dial is retried, not trusted.
func syncFollowerRetry(reg *crypto.Registry, ns func() crypto.Signer, addr string, genesis *state.State, attempts int) (*state.State, error) {
	var lastErr error
	for i := 0; i < attempts; i++ {
		st, err := syncFollower(reg, ns, addr, genesis)
		if err == nil {
			return st, nil
		}
		lastErr = err
		time.Sleep(time.Duration(50+10*i) * time.Millisecond)
	}
	return nil, fmt.Errorf("after %d attempts: %w", attempts, lastErr)
}

// syncFollower2 syncs a follower that already holds some state (no fresh-chain
// clone). Used for the idempotent re-sync phase.
func syncFollower2(reg *crypto.Registry, ns func() crypto.Signer, addr string, st *state.State) (*state.State, error) {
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
	_, err = p2p.Sync(peer, st.Height, 10, func(b *protocol.Block) error {
		next, err := state.ApplyBlock(st, reg, b)
		if err != nil {
			return fmt.Errorf("apply block %d: %w", b.Header.Height, err)
		}
		st = next
		return nil
	})
	return st, err
}

// TestE2EChaosHostilePeerStormDuringSync floods the seeds with hostile /
// malformed connections WHILE honest followers sync the full chain. The
// hostile peers never complete a handshake: they send garbage, stall, or close
// early. The servers must drop them (bounded by MaxConns, handshake timeout,
// and size caps) and the honest followers must still converge byte-identically.
func TestE2EChaosHostilePeerStormDuringSync(t *testing.T) {
	reg := allPoolRegistry(t)
	users := newMLDSAUsers(t, 12)
	proposer := newAccount(t, crypto.NewComposite())
	genesis := loadGenesis(t, users, proposer)
	const blocks = 20
	chain, want := buildLoadChain(t, reg, users, proposer, genesis, blocks)

	seedID, err := p2p.NewIdentity(crypto.NewComposite())
	if err != nil {
		t.Fatal(err)
	}
	cfg := p2p.Config{
		Version:  p2p.ProtocolVersion,
		Registry: reg,
		NewSuite: func() crypto.Signer { return crypto.NewComposite() },
		Chain:    chain,
		// Size the accept cap the way a production node would: comfortably
		// above the expected honest peer count, so the test proves hostile
		// INPUT is rejected (not that a mis-sized cap starves honest dials).
		MaxConns: 256,
	}
	seed, err := p2p.Listen(cfg, seedID, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go seed.Serve(ctx)
	addr := seed.Addr().String()

	// Launch the hostile storm in the background.
	var stop atomic.Bool
	var badConns atomic.Int64
	var stormWG sync.WaitGroup
	const stormers = 24
	// Each stormer fires a bounded burst of malformed connections; the storm
	// overlaps the honest syncs in wall-clock time without running unbounded.
	const burst = 40
	for i := 0; i < stormers; i++ {
		stormWG.Add(1)
		go func(i int) {
			defer stormWG.Done()
			for n := 0; n < burst && !stop.Load(); n++ {
				nc, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					continue
				}
				badConns.Add(1)
				switch i % 4 {
				case 0: // garbage bytes
					g := make([]byte, 256)
					rand.Read(g)
					nc.SetWriteDeadline(time.Now().Add(time.Second))
					nc.Write(g)
				case 1: // oversized length prefix promising a giant handshake
					b := []byte{0xff, 0xff, 0xff, 0x7f}
					nc.SetWriteDeadline(time.Now().Add(time.Second))
					nc.Write(b)
				case 2: // immediate close
				case 3: // connect and stall (slowloris) briefly
					time.Sleep(50 * time.Millisecond)
				}
				nc.Close()
			}
		}(i)
	}

	// Honest followers sync through the storm. Like production nodes, a dial
	// that loses the race for an accept slot (the storm saturates MaxConns)
	// simply retries with backoff; it must never give up permanently.
	const followers = 12
	final := make([]*state.State, followers)
	errs := make([]error, followers)
	var wg sync.WaitGroup
	for i := 0; i < followers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ns := func() crypto.Signer { return crypto.NewMLDSA65() }
			final[i], errs[i] = syncFollowerRetry(reg, ns, addr, genesis, 40)
		}(i)
	}
	wg.Wait()
	stop.Store(true)
	stormWG.Wait()

	for i := range final {
		if errs[i] != nil {
			t.Fatalf("honest follower %d failed under hostile storm: %v", i, errs[i])
		}
		assertStatesIdentical(t, i, final[i], want)
	}
	t.Logf("chaos: %d honest followers converged despite %d hostile connections during sync",
		followers, badConns.Load())
}

// TestE2EStoreRestartReplayConverges persists a multi-block chain to a real
// on-disk journal, restarts the node (reopen), replays every block through
// ApplyBlock, and requires the reconstructed state to equal the producer's
// exactly. Then it appends further blocks after the restart to prove the
// recovered node keeps operating on the same chain.
func TestE2EStoreRestartReplayConverges(t *testing.T) {
	reg := fullRegistry(t)
	users := newMLDSAUsers(t, 10)
	proposer := newAccount(t, crypto.NewComposite())
	genesis := loadGenesis(t, users, proposer)
	const blocks = 15
	chain, want := buildLoadChain(t, reg, users, proposer, genesis, blocks)

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A real journal is height-contiguous from 1: record a genesis (height 1,
	// no transactions) block before the workload. It is not served through the
	// chain backend (which begins at height 2) but anchors the journal.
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

	// Restart: reopen and replay the journal from genesis through ApplyBlock.
	st2, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	replayed := genesis.Clone()
	for h := uint64(2); h <= st2.Height(); h++ {
		b, err := st2.Get(h)
		if err != nil {
			t.Fatalf("get block %d: %v", h, err)
		}
		next, err := state.ApplyBlock(replayed, reg, b)
		if err != nil {
			t.Fatalf("replay apply block %d: %v", h, err)
		}
		replayed = next
	}
	assertStatesIdentical(t, 0, replayed, want)
	if replayed.TotalSupply() != want.TotalSupply() {
		t.Fatalf("replayed supply %d != %d", replayed.TotalSupply(), want.TotalSupply())
	}
	t.Logf("restart: replayed %d blocks from journal, state byte-identical to producer", blocks)
}
