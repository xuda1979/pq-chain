package e2e

// Algorithm-upgrade / asset-preservation e2e.
//
// The chain's migration story for a broken or superseded signature scheme is
// key rotation: TxRegisterKey re-binds an account to a new key (possibly of a
// completely different family) while the ACCOUNT ADDRESS — and therefore every
// balance, stake and pending unbond sitting at that address — is untouched.
// Rotation is authorized by the incumbent key and SignedBytes commits to the
// new key+scheme, so it cannot be replayed.
//
// This test proves the property the economics depend on: a holder can be moved
// from ML-DSA-65 -> ML-DSA-87 -> SLH-DSA-128s -> composite -> ML-DSA-44 across
// successive blocks, keep transacting under each new key, and end with the
// exact same address holding the exact same assets, while the retired keys are
// rejected. That is "upgrade the algorithm without ever touching holder
// assets."

import (
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/protocol"
	"github.com/xuda1979/pq-chain/state"
)

// allPoolRegistry registers every scheme the chain can verify, including the
// ML-DSA-44/87 parameter sets the other e2e helpers omit.
func allPoolRegistry(t *testing.T) *crypto.Registry {
	t.Helper()
	reg := crypto.NewRegistry()
	for _, s := range []crypto.FullSuite{
		crypto.NewMLDSA44(), crypto.NewMLDSA65(), crypto.NewMLDSA87(),
		crypto.NewSLHDSA128s(), crypto.NewComposite(),
	} {
		if err := reg.Register(s); err != nil {
			t.Fatalf("register %s: %v", s.Scheme(), err)
		}
	}
	return reg
}

// rotatingHolder is an account that keeps its address fixed while its signing
// key changes across family boundaries.
type rotatingHolder struct {
	addr   protocol.Address // fixed for the account's lifetime
	nonce  uint64
	scheme protocol.SignatureScheme
	suite  crypto.Signer
	pk     crypto.PublicKey
	sk     crypto.PrivateKey
}

func (h *rotatingHolder) sign(t *testing.T, tx *protocol.Transaction) {
	t.Helper()
	sig, err := h.suite.Sign(h.sk, tx.SignBytes())
	if err != nil {
		t.Fatalf("sign for %x: %v", h.addr[:4], err)
	}
	tx.Signature = sig
	h.nonce++
}

// TestE2EAlgorithmUpgradePreservesAssets rotates a funded account through five
// signature families and proves assets and address are invariant across the
// whole upgrade path.
func TestE2EAlgorithmUpgradePreservesAssets(t *testing.T) {
	reg := allPoolRegistry(t)

	// Enroll with ML-DSA-65. Its address is the holder's permanent identity.
	first := crypto.NewMLDSA65()
	pk0, sk0, err := first.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(first.Scheme(), pk0)
	if err != nil {
		t.Fatal(err)
	}
	holder := &rotatingHolder{addr: addr, scheme: first.Scheme(), suite: first, pk: pk0, sk: sk0}

	proposer := newAccount(t, crypto.NewComposite())
	const holderFunds = 50_000 * state.MinStake
	genesis, err := state.NewGenesis([]state.Allocation{
		{Address: addr, Amount: holderFunds},
		{Address: proposer.addr, Amount: 100 * state.MinStake},
	})
	if err != nil {
		t.Fatal(err)
	}
	genesis.Accounts[addr].PubKey = append([]byte(nil), pk0...)
	genesis.Accounts[addr].SigScheme = first.Scheme()
	genesis.Accounts[proposer.addr].PubKey = append([]byte(nil), proposer.pk...)
	genesis.Accounts[proposer.addr].SigScheme = proposer.scheme
	genesis.Accounts[proposer.addr].Staked = state.MinStake
	genesis.LastBlockHash = protocol.ZeroHash

	recipient := protocol.Address{0x77}
	genesis.Accounts[recipient] = &state.Account{}

	chain := &memChain{}
	parent := genesis
	ts := uint64(1730000000000)

	buildBlock := func(h uint64, txs []*protocol.Transaction) *protocol.Block {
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
		return b
	}
	commit := func(b *protocol.Block) {
		next, err := state.ApplyBlock(parent, reg, b)
		if err != nil {
			t.Fatalf("apply block %d: %v", b.Header.Height, err)
		}
		chain.append(b)
		parent = next
		ts += 1000
	}

	// The upgrade path: each entry is the family the holder rotates INTO.
	upgrades := []func() crypto.Signer{
		func() crypto.Signer { return crypto.NewMLDSA87() },
		func() crypto.Signer { return crypto.NewSLHDSA128s() },
		func() crypto.Signer { return crypto.NewComposite() },
		func() crypto.Signer { return crypto.NewMLDSA44() },
	}

	const txFee = 2 * state.BaseFee
	height := uint64(2)
	spent := uint64(0)

	for _, mk := range upgrades {
		nextSuite := mk()
		newPK, newSK, err := nextSuite.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}

		// Block A: rotate, authorized by the CURRENT (old) key. The payload
		// carries the new key and scheme; Sender stays the fixed address.
		rot := &protocol.Transaction{
			Sender: holder.addr, Nonce: holder.nonce, Kind: protocol.TxRegisterKey,
			Fee: txFee, Payload: append([]byte(nil), newPK...), SigScheme: nextSuite.Scheme(),
		}
		holder.sign(t, rot)
		commit(buildBlock(height, []*protocol.Transaction{rot}))
		height++
		spent += txFee

		// The address is unchanged and now bound to the new scheme/key.
		acc := parent.Accounts[holder.addr]
		if acc == nil {
			t.Fatalf("holder account vanished after rotation to %s", nextSuite.Scheme())
		}
		if acc.SigScheme != nextSuite.Scheme() {
			t.Fatalf("after rotate to %s, on-chain scheme = %s", nextSuite.Scheme(), acc.SigScheme)
		}
		if string(acc.PubKey) != string(newPK) {
			t.Fatalf("after rotate to %s, on-chain key bytes differ", nextSuite.Scheme())
		}

		// Retired key must be rejected: a transfer signed by the OLD key is
		// not valid against the newly registered key. Build it with the old
		// suite/sk and require ApplyBlock to refuse it.
		bad := &protocol.Transaction{
			Sender: holder.addr, Nonce: holder.nonce, Kind: protocol.TxTransfer,
			To: recipient, Amount: state.MinStake, Fee: txFee, SigScheme: holder.scheme,
		}
		oldSig, err := holder.suite.Sign(holder.sk, bad.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		bad.Signature = oldSig
		if _, err := state.ApplyBlock(parent, reg, buildBlock(height, []*protocol.Transaction{bad})); err == nil {
			t.Fatalf("old key accepted after rotation to %s", nextSuite.Scheme())
		}
		// Note: the rejected block was not committed, so `ts`/height are intact
		// for the next real block; buildBlock used the same height nonce but it
		// was never applied.

		// Adopt the new identity and prove it can transact: a real transfer
		// under the new key lands in the next block.
		holder.scheme, holder.suite, holder.pk, holder.sk = nextSuite.Scheme(), nextSuite, newPK, newSK
		xfer := &protocol.Transaction{
			Sender: holder.addr, Nonce: holder.nonce, Kind: protocol.TxTransfer,
			To: recipient, Amount: state.MinStake, Fee: txFee, SigScheme: holder.scheme,
		}
		holder.sign(t, xfer)
		commit(buildBlock(height, []*protocol.Transaction{xfer}))
		height++
		spent += txFee + state.MinStake
	}

	// Final invariants: same address, conserved assets, both holdings intact.
	final := parent.Accounts[holder.addr]
	wantBalance := holderFunds - spent
	if final.Balance != wantBalance {
		t.Fatalf("holder balance = %d after upgrades, want %d (assets not preserved)", final.Balance, wantBalance)
	}
	if final.SigScheme != crypto.NewMLDSA44().Scheme() {
		t.Fatalf("holder ended on %s, want ML-DSA-44", final.SigScheme)
	}
	if got := parent.Accounts[recipient].Balance; got != 4*state.MinStake {
		t.Fatalf("recipient received %d, want %d", got, 4*state.MinStake)
	}
	// Closed-ledger check: every nano-unit still accounted for.
	if got, want := parent.TotalSupply(), genesis.TotalSupply(); got != want {
		t.Fatalf("supply not conserved across upgrades: %d != %d", got, want)
	}

	t.Logf("holder stayed at %x across 4 upgrades (65->87->SLH->composite->44); balance %d preserved, supply conserved",
		holder.addr[:4], final.Balance)
}
