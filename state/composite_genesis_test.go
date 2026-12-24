package state

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/protocol"
)

func TestCompositeGenesisChecksFunding(t *testing.T) {
	suite := crypto.NewComposite()
	pk, sk, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.Wipe(sk)
	other, otherSK, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.Wipe(otherSK)
	a := CompositeAllocation{PublicKey: pk, Amount: 2 * MinStake, Stake: MinStake}
	for name, bad := range map[string][]CompositeAllocation{
		"empty": nil, "no validator": {{pk, MinStake, 0}},
		"noncomposite": {{pk[:2592], MinStake, MinStake}},
		"duplicate":    {a, a}, "overcommit": {{pk, MinStake, MinStake + 1}},
		"dust stake": {a, {other, MinStake, 1}},
		"overflow":   {a, {other, math.MaxUint64, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			if s, r, err := NewCompositeGenesis(bad); err == nil || s != nil || r != nil {
				t.Fatal("invalid genesis did not fail atomically")
			}
		})
	}
	s, reg, err := NewCompositeGenesis([]CompositeAllocation{a, {other, MinStake, 0}})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(crypto.NewMLDSA87()); err == nil {
		t.Fatal("sealed registry accepted extra suite")
	}
	addr, err := crypto.DeriveAddress(suite.Scheme(), pk)
	if err != nil {
		t.Fatal(err)
	}
	pk[0] ^= 1
	acc := s.Accounts[addr]
	if s.Height != 1 || s.TotalSupply() != 3*MinStake || acc.Balance != MinStake || acc.Staked != MinStake ||
		acc.PubKey[0] == pk[0] || acc.SigScheme != suite.Scheme() {
		t.Fatal("genesis did not preserve supply, key independence and stake")
	}
}

func TestCompositeNetworkRotation(t *testing.T) {
	suite := crypto.NewComposite()
	pk, sk, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.Wipe(sk)
	s, reg, err := NewCompositeGenesis([]CompositeAllocation{{pk, 3 * MinStake, MinStake}})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(suite.Scheme(), pk)
	if err != nil {
		t.Fatal(err)
	}
	nextPK, nextSK, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.Wipe(nextSK)
	block := func(scheme protocol.SignatureScheme, key []byte) *protocol.Block {
		t.Helper()
		tx := &protocol.Transaction{Sender: addr, Kind: protocol.TxRegisterKey, Fee: BaseFee, SigScheme: scheme, Payload: key}
		signedTxBy(t, suite, sk, tx)
		b := &protocol.Block{Header: protocol.BlockHeader{Version: BlockVersion, Height: 2, Timestamp: 1, Proposer: addr}, Transactions: []*protocol.Transaction{tx}}
		b.Header.TxRoot = b.ComputeTxRoot()
		sig, err := suite.Sign(sk, b.Header.SignBytes())
		if err != nil {
			t.Fatal(err)
		}
		b.Header.ProposerSig = sig
		var wire protocol.Block
		if err := wire.Unmarshal(b.Marshal()); err != nil {
			t.Fatal(err)
		}
		return &wire
	}
	ml := crypto.NewMLDSA87()
	mlPK, mlSK, err := ml.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.Wipe(mlSK)
	down := block(ml.Scheme(), mlPK)
	// Prove that this is a valid, incumbent-authorized rotation on mixed networks.
	mixed := crypto.NewRegistry()
	for _, v := range []crypto.FullSuite{suite, ml} {
		if err := mixed.Register(v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ApplyBlock(s, mixed, down); err != nil {
		t.Fatal(err)
	}
	if bad, err := ApplyBlock(s, reg, down); !errors.Is(err, crypto.ErrUnsupportedScheme) || bad != nil {
		t.Fatalf("unexpected rotation result: %v", err)
	}
	if !bytes.Equal(s.Accounts[addr].PubKey, pk) || s.Accounts[addr].Nonce != 0 {
		t.Fatal("failed rotation modified parent")
	}
	next, err := ApplyBlock(s, reg, block(suite.Scheme(), nextPK))
	if err != nil {
		t.Fatal(err)
	}
	if next.TotalSupply() != s.TotalSupply() || next.Accounts[addr].Nonce != 1 || !bytes.Equal(next.Accounts[addr].PubKey, nextPK) {
		t.Fatal("incorrect rotation state")
	}
	tx := &protocol.Transaction{Sender: addr, Nonce: 1, Kind: protocol.TxTransfer, To: protocol.Address{7}, Amount: 1, Fee: BaseFee, SigScheme: suite.Scheme()}
	signedTxBy(t, suite, nextSK, tx)
	if err := VerifyTransaction(next, reg, tx); err != nil {
		t.Fatal(err)
	}
	// A new account must also use both families.
	newAddr, err := crypto.DeriveAddress(ml.Scheme(), mlPK)
	if err != nil {
		t.Fatal(err)
	}
	next.Accounts[newAddr] = &Account{Balance: MinStake}
	enroll := &protocol.Transaction{Sender: newAddr, Kind: protocol.TxRegisterKey, Fee: BaseFee, SigScheme: ml.Scheme(), Payload: mlPK}
	signedTxBy(t, ml, mlSK, enroll)
	if err := VerifyTransaction(next, reg, enroll); !errors.Is(err, crypto.ErrUnsupportedScheme) {
		t.Fatalf("unexpected enrollment result: %v", err)
	}
	if err := VerifyTransaction(next, mixed, enroll); err != nil {
		t.Fatal(err)
	}
}
