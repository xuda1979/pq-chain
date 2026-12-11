// Package e2e wires the p2p transport and the state transition function
// together in one real process to exercise end-to-end node behavior:
// consensus-valid blocks carrying mixed signature families are produced
// once, served over real loopback TCP sessions with the hybrid PQ
// handshake, synced by several independent follower nodes, and applied
// through the exact ApplyBlock path production nodes use. It is the
// "mimic real transactions and node behavior on one machine" harness.
package e2e

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/p2p"
	"github.com/xuda1979/pq-chain/protocol"
	"github.com/xuda1979/pq-chain/state"
)

// allSuites runs the harness across every supported signature family so a
// single test proves ML-DSA, SLH-DSA, and the composite AND-hedge all flow
// through block production, transport, sync, and consensus application.
var allSuites = []func() crypto.Signer{
	func() crypto.Signer { return crypto.NewMLDSA65() },
	func() crypto.Signer { return crypto.NewSLHDSA128s() },
	func() crypto.Signer { return crypto.NewComposite() },
}

func fullRegistry(t *testing.T) *crypto.Registry {
	t.Helper()
	reg := crypto.NewRegistry()
	for _, s := range []crypto.FullSuite{
		crypto.NewMLDSA65(), crypto.NewSLHDSA128s(), crypto.NewComposite(),
	} {
		if err := reg.Register(s); err != nil {
			t.Fatalf("register %s: %v", s.Scheme(), err)
		}
	}
	return reg
}

// account is a test keypair bound on-chain.
type account struct {
	addr   protocol.Address
	scheme protocol.SignatureScheme
	suite  crypto.Signer
	pk     crypto.PublicKey
	sk     crypto.PrivateKey
}

// newAccount generates a keypair for suite and derives its on-chain address.
func newAccount(t *testing.T, suite crypto.Signer) account {
	t.Helper()
	pk, sk, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(suite.Scheme(), pk)
	if err != nil {
		t.Fatal(err)
	}
	return account{addr: addr, scheme: suite.Scheme(), suite: suite, pk: pk, sk: sk}
}

// memChain is the p2p.Chain backend over a slice of real blocks. Heights
// are not assumed to start at 1: the lowest stored block's Height is the
// base (genesis, when allocated, is not itself served here), so chains
// that begin at height 2 still answer height-indexed requests correctly.
type memChain struct {
	base    uint64 // height of blocks[0]; 0 means empty
	blocks  []*protocol.Block
	headers []protocol.BlockHeader
}

func (m *memChain) Height() uint64 {
	if len(m.blocks) == 0 {
		return 0
	}
	return m.base + uint64(len(m.blocks)) - 1
}

func (m *memChain) index(height uint64) (int, bool) {
	if len(m.blocks) == 0 || height < m.base {
		return 0, false
	}
	i := int(height - m.base)
	if i >= len(m.blocks) {
		return 0, false
	}
	return i, true
}

func (m *memChain) Headers(start uint64, count uint32) ([]protocol.BlockHeader, error) {
	lo, ok := m.index(start)
	if !ok {
		return nil, fmt.Errorf("start %d out of range", start)
	}
	end := lo + int(count)
	if end > len(m.headers) {
		end = len(m.headers)
	}
	return m.headers[lo:end], nil
}

func (m *memChain) Block(height uint64) (*protocol.Block, error) {
	i, ok := m.index(height)
	if !ok {
		return nil, fmt.Errorf("block %d out of range", height)
	}
	return m.blocks[i], nil
}

func (m *memChain) append(b *protocol.Block) {
	if len(m.blocks) == 0 {
		m.base = b.Header.Height
	}
	m.blocks = append(m.blocks, b)
	m.headers = append(m.headers, b.Header)
}

func TestE2EMultiNodeMixedFamilyTransactions(t *testing.T) {
	reg := fullRegistry(t)

	// Genesis: fund one account per family plus a composite proposer.
	ml := newAccount(t, crypto.NewMLDSA65())
	slh := newAccount(t, crypto.NewSLHDSA128s())
	comp := newAccount(t, crypto.NewComposite())
	proposer := newAccount(t, crypto.NewComposite())

	balance := 10_000 * state.MinStake
	genesis, err := state.NewGenesis([]state.Allocation{
		{Address: ml.addr, Amount: balance},
		{Address: slh.addr, Amount: balance},
		{Address: comp.addr, Amount: balance},
		{Address: proposer.addr, Amount: 100 * state.MinStake},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Bind keys (enrollment) directly: genesis allocates balances, this
	// installs the registered keys the accounts sign with.
	for _, a := range []account{ml, slh, comp, proposer} {
		genesis.Accounts[a.addr].PubKey = append([]byte(nil), a.pk...)
		genesis.Accounts[a.addr].SigScheme = a.scheme
	}
	genesis.Accounts[proposer.addr].Staked = state.MinStake
	genesis.LastBlockHash = protocol.ZeroHash

	// Produce three consensus-valid blocks, each carrying one transfer from
	// a different family to a fresh recipient, plus the proposer fee flow.
	recipient := protocol.Address{0xEE}
	genesis.Accounts[recipient] = &state.Account{}

	producers := []account{ml, slh, comp}
	chain := &memChain{}
	parent := genesis
	ts := uint64(1730000000000)
	for i, from := range producers {
		h := uint64(i + 2)
		tx := &protocol.Transaction{
			Sender: from.addr, Nonce: 0, Kind: protocol.TxTransfer,
			To: recipient, Amount: 3 * state.MinStake, Fee: 2 * state.BaseFee,
			SigScheme: from.scheme,
		}
		sig, err := from.suite.Sign(from.sk, tx.SignBytes())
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
		hdrSig, err := proposer.suite.Sign(proposer.sk, block.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		block.Header.ProposerSig = hdrSig

		next, err := state.ApplyBlock(parent, reg, block)
		if err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
		chain.append(block)
		parent = next
		ts += 1000
	}
	want := parent

	// Serve the produced chain over the real hybrid-handshake transport.
	seedID, err := p2p.NewIdentity(crypto.NewComposite())
	if err != nil {
		t.Fatal(err)
	}
	seedCfg := p2p.Config{Version: p2p.ProtocolVersion, Registry: reg, NewSuite: func() crypto.Signer { return crypto.NewComposite() }, Chain: chain}
	seed, err := p2p.Listen(seedCfg, seedID, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go seed.Serve(ctx)

	// Three followers, each with a DIFFERENT identity scheme, sync
	// concurrently from the seed over loopback and apply every block through
	// ApplyBlock into an independent genesis state.
	friends := []func() crypto.Signer{
		func() crypto.Signer { return crypto.NewMLDSA65() },
		func() crypto.Signer { return crypto.NewSLHDSA128s() },
		func() crypto.Signer { return crypto.NewComposite() },
	}
	finalStates := make([]*state.State, len(friends))
	errs := make([]error, len(friends))
	var wg sync.WaitGroup
	for i, ns := range friends {
		wg.Add(1)
		go func(i int, ns func() crypto.Signer) {
			defer wg.Done()
			finalStates[i], errs[i] = syncFollower(reg, ns, seed.Addr().String(), genesis)
		}(i, ns)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("follower %d: %v", i, err)
		}
	}

	// Convergence: every follower, independent of its identity scheme, must
	// compute a state BYTE-IDENTICAL to the producer's — every account, every
	// field (balance, nonce, staked, pending-unbond, unbonding height, key
	// bytes, scheme), plus all chain metadata. Consensus is only safe if
	// independent nodes cannot diverge on any field, so this compares the
	// whole state map, not a sampled balance.
	for i, got := range finalStates {
		assertStatesIdentical(t, i, got, want)
	}
}

// assertStatesIdentical fails the test unless two states are byte-for-byte
// equal across all accounts and all metadata. It compares the account SET
// (no extra/missing addresses) and every field of every account, including
// the registered public key bytes and signature scheme.
func assertStatesIdentical(t *testing.T, node int, got, want *state.State) {
	t.Helper()
	if got.Height != want.Height {
		t.Fatalf("follower %d height = %d, want %d", node, got.Height, want.Height)
	}
	if !got.LastBlockHash.Equal(want.LastBlockHash) {
		t.Fatalf("follower %d LastBlockHash diverged", node)
	}
	if got.LastBlockTime != want.LastBlockTime {
		t.Fatalf("follower %d LastBlockTime = %d, want %d", node, got.LastBlockTime, want.LastBlockTime)
	}
	if len(got.Accounts) != len(want.Accounts) {
		t.Fatalf("follower %d has %d accounts, want %d", node, len(got.Accounts), len(want.Accounts))
	}
	for addr, wa := range want.Accounts {
		ga, ok := got.Accounts[addr]
		if !ok {
			t.Fatalf("follower %d missing account %x", node, addr[:4])
		}
		if ga.Balance != wa.Balance || ga.Nonce != wa.Nonce || ga.Staked != wa.Staked ||
			ga.PendingUnbond != wa.PendingUnbond || ga.UnbondingAt != wa.UnbondingAt ||
			ga.SigScheme != wa.SigScheme {
			t.Fatalf("follower %d account %x field divergence:\n got=%+v\nwant=%+v",
				node, addr[:4], *ga, *wa)
		}
		if !bytes.Equal(ga.PubKey, wa.PubKey) {
			t.Fatalf("follower %d account %x PubKey bytes diverged", node, addr[:4])
		}
	}
}

// syncFollower dials the seed, syncs all blocks through the hybrid-handshake
// transport, and applies them to a fresh clone of genesis via ApplyBlock.
func syncFollower(reg *crypto.Registry, ns func() crypto.Signer, addr string, genesis *state.State) (*state.State, error) {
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

	st := genesis.Clone()
	_, err = p2p.Sync(peer, genesis.Height, 10, func(b *protocol.Block) error {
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

// TestE2ENegativeControls feeds the harness adversarial inputs and proves
// they are rejected at the same layer production nodes use.
func TestE2ENegativeControls(t *testing.T) {
	reg := fullRegistry(t)

	comp := newAccount(t, crypto.NewComposite())
	attacker := newAccount(t, crypto.NewComposite())
	proposer := newAccount(t, crypto.NewComposite())
	balance := 10_000 * state.MinStake

	genesis, err := state.NewGenesis([]state.Allocation{
		{Address: comp.addr, Amount: balance},
		{Address: proposer.addr, Amount: 100 * state.MinStake},
	})
	if err != nil {
		t.Fatal(err)
	}
	genesis.Accounts[comp.addr].PubKey = append([]byte(nil), comp.pk...)
	genesis.Accounts[comp.addr].SigScheme = comp.scheme
	genesis.Accounts[proposer.addr].PubKey = append([]byte(nil), proposer.pk...)
	genesis.Accounts[proposer.addr].SigScheme = proposer.scheme
	genesis.Accounts[proposer.addr].Staked = state.MinStake
	genesis.LastBlockHash = protocol.ZeroHash

	mkBlock := func(tx *protocol.Transaction, ts uint64) *protocol.Block {
		b := &protocol.Block{
			Header: protocol.BlockHeader{
				Version: 1, Height: 2, Timestamp: ts,
				PrevHash: genesis.LastBlockHash, Proposer: proposer.addr,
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

	// 1. Transaction signed by the WRONG composite key (forgery): the block
	// must fail ApplyBlock.
	forged := &protocol.Transaction{
		Sender: comp.addr, Nonce: 0, Kind: protocol.TxTransfer,
		To: protocol.Address{0xAA}, Amount: state.MinStake, Fee: state.BaseFee,
		SigScheme: comp.scheme,
	}
	fsig, err := attacker.suite.Sign(attacker.sk, forged.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	forged.Signature = fsig
	if _, err := state.ApplyBlock(genesis, reg, mkBlock(forged, 1730000000000)); err == nil {
		t.Fatal("block with forged composite transaction accepted")
	}

	// 2. Honest transaction, but the composite signature has only its ML-DSA
	// half valid (SLH-DSA half from another key): reject (both families must
	// verify). Build a real sig then swap in a foreign SLH-DSA half.
	honest := &protocol.Transaction{
		Sender: comp.addr, Nonce: 0, Kind: protocol.TxTransfer,
		To: protocol.Address{0xAA}, Amount: state.MinStake, Fee: state.BaseFee,
		SigScheme: comp.scheme,
	}
	hsig, err := comp.suite.Sign(comp.sk, honest.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	// Slice layout: ML-DSA-87 sig (4627) ‖ SLH-DSA sig (7856).
	const mldsa87SigLen = 4627
	foreign := make([]byte, len(hsig))
	copy(foreign, hsig)
	_, foreignSLH, err := crypto.NewSLHDSA128s().GenerateKeyPair() // sk not needed; we just need a different hash-based half
	_ = foreignSLH
	// Replace the SLH-DSA half with a signature from an unrelated SLH-DSA key
	// over the same message.
	slh := crypto.NewSLHDSA128s()
	_, slhSK, err := slh.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	badSLH, err := slh.Sign(slhSK, honest.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	copy(foreign[mldsa87SigLen:], badSLH)
	honest.Signature = foreign
	if _, err := state.ApplyBlock(genesis, reg, mkBlock(honest, 1730000000000)); err == nil {
		t.Fatal("composite signature with only the ML-DSA half valid accepted")
	}

	// 3. Replay: a valid transfer, applied once, then a second block reusing
	// nonce 0 from the same sender must fail (nonce replay protection).
	valid := &protocol.Transaction{
		Sender: comp.addr, Nonce: 0, Kind: protocol.TxTransfer,
		To: protocol.Address{0xAA}, Amount: state.MinStake, Fee: state.BaseFee,
		SigScheme: comp.scheme,
	}
	vsig, err := comp.suite.Sign(comp.sk, valid.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	valid.Signature = vsig
	b1 := mkBlock(valid, 1730000000000)
	st1, err := state.ApplyBlock(genesis, reg, b1)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	// Same nonce again, next height, links to st1.
	replay := &protocol.Transaction{
		Sender: comp.addr, Nonce: 0, Kind: protocol.TxTransfer,
		To: protocol.Address{0xBB}, Amount: state.MinStake, Fee: state.BaseFee,
		SigScheme: comp.scheme,
	}
	rsig, err := comp.suite.Sign(comp.sk, replay.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	replay.Signature = rsig
	b2 := &protocol.Block{
		Header: protocol.BlockHeader{
			Version: 1, Height: 3, Timestamp: 1730000001000,
			PrevHash: st1.LastBlockHash, Proposer: proposer.addr,
		},
		Transactions: []*protocol.Transaction{replay},
	}
	b2.Header.TxRoot = b2.ComputeTxRoot()
	p2sig, err := proposer.suite.Sign(proposer.sk, b2.Header.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	b2.Header.ProposerSig = p2sig
	if _, err := state.ApplyBlock(st1, reg, b2); err == nil {
		t.Fatal("replayed nonce accepted")
	}

	// 4. Tampered proposer header signature: must be rejected at ApplyBlock.
	tx4 := &protocol.Transaction{
		Sender: comp.addr, Nonce: 0, Kind: protocol.TxTransfer,
		To: protocol.Address{0xAA}, Amount: state.MinStake, Fee: state.BaseFee,
		SigScheme: comp.scheme,
	}
	s4, err := comp.suite.Sign(comp.sk, tx4.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	tx4.Signature = s4
	bad := mkBlock(tx4, 1730000000000)
	bad.Header.ProposerSig = append([]byte(nil), bad.Header.ProposerSig...)
	bad.Header.ProposerSig[0] ^= 0x01
	if _, err := state.ApplyBlock(genesis, reg, bad); err == nil {
		t.Fatal("tampered proposer signature accepted")
	}
}
