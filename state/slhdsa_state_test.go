package state

import (
	"bytes"
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/protocol"
)

// registerByScheme binds pk to addr under scheme (register hardcodes
// ML-DSA-65 in state_test.go; this variant serves SLH-DSA test accounts).
func registerByScheme(s *State, addr protocol.Address, pk crypto.PublicKey, scheme protocol.SignatureScheme) error {
	a, ok := s.Accounts[addr]
	if !ok {
		a = &Account{}
		s.Accounts[addr] = a
	}
	a.PubKey = append([]byte(nil), pk...)
	a.SigScheme = scheme
	return nil
}

// signedTxBy signs tx with any registered signer (ML-DSA or SLH-DSA).
func signedTxBy(t *testing.T, signer crypto.Signer, sk crypto.PrivateKey, tx *protocol.Transaction) {
	t.Helper()
	sig, err := signer.Sign(sk, tx.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	tx.Signature = sig
}

// newSLHDSAState builds a genesis state with a funded account registered
// under an SLH-DSA-SHA2-128s key (tip-of-chain hedge), with a registry
// holding BOTH the ML-DSA-65 and the SLH-DSA-128s suites.
func newSLHDSAState(t *testing.T) (*State, *crypto.Registry, *crypto.SLHDSASuite, crypto.PrivateKey) {
	t.Helper()
	reg := crypto.NewRegistry()
	if err := reg.Register(crypto.NewMLDSA65()); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(crypto.NewSLHDSA128s()); err != nil {
		t.Fatal(err)
	}
	suite := crypto.NewSLHDSA128s()
	pk, sk, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(protocol.SchemeSLHDSA128s, pk)
	if err != nil {
		t.Fatal(err)
	}
	s := New()
	s.Accounts[addr] = &Account{Balance: 10_000 * MinStake, Nonce: 0}
	if err := registerByScheme(s, addr, pk, protocol.SchemeSLHDSA128s); err != nil {
		t.Fatal(err)
	}
	s.Height = 1
	s.LastBlockHash = protocol.ZeroHash
	return s, reg, suite, sk
}

// TestSLHDSAStateEndToEnd is the core tip-of-chain hedge proof: an account
// bound to an SLH-DSA key spends through the full consensus path
// (VerifyTransaction + ApplyTransaction), an SLH-DSA-signed block applies
// with an SLH-DSA proposer (header verification included), and a single
// block may mix both signature families.
func TestSLHDSAStateEndToEnd(t *testing.T) {
	s, reg, suite, sk := newSLHDSAState(t)
	sender := senderAddr(t, s)
	recipient := protocol.Address{9}
	s.Accounts[recipient] = &Account{}

	tx := &protocol.Transaction{
		Sender: sender, Nonce: 0, Kind: protocol.TxTransfer,
		To: recipient, Amount: 5 * MinStake, Fee: 2 * BaseFee,
		SigScheme: protocol.SchemeSLHDSA128s,
	}
	signedTxBy(t, suite, sk, tx)
	if err := VerifyTransaction(s, reg, tx); err != nil {
		t.Fatalf("SLH-DSA verify: %v", err)
	}
	next, err := s.ApplyTransaction(tx)
	if err != nil {
		t.Fatalf("SLH-DSA apply: %v", err)
	}
	if got := next.Accounts[sender].Balance; got != 10_000*MinStake-5*MinStake-2*BaseFee {
		t.Fatalf("sender balance = %d", got)
	}
	if got := next.Accounts[recipient].Balance; got != 5*MinStake {
		t.Fatalf("recipient balance = %d", got)
	}
	if got := s.Accounts[sender].Balance; got != 10_000*MinStake {
		t.Fatalf("parent state mutated: %d", got)
	}

	// Forged signature (another SLH-DSA key): must be rejected.
	_, forgedSK, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	forged := &protocol.Transaction{
		Sender: sender, Nonce: 1, Kind: protocol.TxTransfer,
		To: recipient, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeSLHDSA128s,
	}
	signedTxBy(t, suite, forgedSK, forged)
	if err := VerifyTransaction(next, reg, forged); err == nil {
		t.Fatal("forged SLH-DSA signature accepted")
	}

	// Scheme confusion: an SLH-DSA-signed tx claiming ML-DSA-65 must be
	// rejected (the address/scheme binding must hold).
	confused := &protocol.Transaction{
		Sender: sender, Nonce: 1, Kind: protocol.TxTransfer,
		To: recipient, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeMLDSA65,
	}
	signedTxBy(t, suite, sk, confused)
	if err := VerifyTransaction(next, reg, confused); err == nil {
		t.Fatal("SLH-DSA signature riding an ML-DSA scheme tag accepted")
	}
}

// TestSLHDSAApplyBlock exercises the hedge through ApplyBlock: an SLH-DSA
// proposer signs the header and an SLH-DSA account signs a transaction in
// the same block as an ordinary ML-DSA-65 account — dual-family
// verification on one chain with fees routed to the SLH-DSA proposer.
func TestSLHDSAApplyBlock(t *testing.T) {
	s, reg, slhdsaSuite, slhdsaSK := newSLHDSAState(t)
	slhdsaSender := senderAddr(t, s)

	// Second sender on the classical family.
	mlSuite := crypto.NewMLDSA65()
	mlPK, mlSK, err := mlSuite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	mlAddr, err := crypto.DeriveAddress(protocol.SchemeMLDSA65, mlPK)
	if err != nil {
		t.Fatal(err)
	}
	s.Accounts[mlAddr] = &Account{Balance: 10_000 * MinStake, Nonce: 0}
	if err := registerByScheme(s, mlAddr, mlPK, protocol.SchemeMLDSA65); err != nil {
		t.Fatal(err)
	}

	// SLH-DSA staked proposer.
	propPK, propSK, err := slhdsaSuite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	proposer, err := crypto.DeriveAddress(protocol.SchemeSLHDSA128s, propPK)
	if err != nil {
		t.Fatal(err)
	}
	s.Accounts[proposer] = &Account{Balance: 100 * MinStake, Staked: MinStake}
	if err := registerByScheme(s, proposer, propPK, protocol.SchemeSLHDSA128s); err != nil {
		t.Fatal(err)
	}

	parent := &protocol.BlockHeader{Version: 1, Height: 1, Proposer: proposer}
	s.LastBlockHash = parent.Hash()
	s.Height = 1

	rec1 := protocol.Address{9}
	rec2 := protocol.Address{10}
	s.Accounts[rec1] = &Account{}
	s.Accounts[rec2] = &Account{}

	txSLH := &protocol.Transaction{
		Sender: slhdsaSender, Nonce: 0, Kind: protocol.TxTransfer,
		To: rec1, Amount: 3 * MinStake, Fee: 5 * BaseFee,
		SigScheme: protocol.SchemeSLHDSA128s,
	}
	signedTxBy(t, slhdsaSuite, slhdsaSK, txSLH)

	txML := &protocol.Transaction{
		Sender: mlAddr, Nonce: 0, Kind: protocol.TxTransfer,
		To: rec2, Amount: 2 * MinStake, Fee: 7 * BaseFee,
		SigScheme: protocol.SchemeMLDSA65,
	}
	signedTxBy(t, mlSuite, mlSK, txML)

	block := &protocol.Block{
		Header: protocol.BlockHeader{
			Version: 1, Height: 2, Timestamp: 1730000000000,
			PrevHash: parent.Hash(), Proposer: proposer,
		},
		Transactions: []*protocol.Transaction{txSLH, txML},
	}
	block.Header.TxRoot = block.ComputeTxRoot()
	sig, err := slhdsaSuite.Sign(propSK, block.Header.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	block.Header.ProposerSig = sig

	next, err := ApplyBlock(s, reg, block)
	if err != nil {
		t.Fatalf("apply mixed-family block: %v", err)
	}
	if got := next.Accounts[slhdsaSender].Balance; got != 10_000*MinStake-3*MinStake-5*BaseFee {
		t.Fatalf("SLH-DSA sender balance = %d", got)
	}
	if got := next.Accounts[mlAddr].Balance; got != 10_000*MinStake-2*MinStake-7*BaseFee {
		t.Fatalf("ML-DSA sender balance = %d", got)
	}
	if got := next.Accounts[rec1].Balance; got != 3*MinStake {
		t.Fatalf("rec1 = %d", got)
	}
	if got := next.Accounts[rec2].Balance; got != 2*MinStake {
		t.Fatalf("rec2 = %d", got)
	}
	if got := next.Accounts[proposer].Balance; got != 100*MinStake+12*BaseFee {
		t.Fatalf("SLH-DSA proposer fees = %d", got)
	}

	// Tampered SLH-DSA header signature must be rejected.
	bad := *block
	bad.Header = block.Header
	bad.Header.ProposerSig = append([]byte(nil), block.Header.ProposerSig...)
	bad.Header.ProposerSig[0] ^= 0x01
	if _, err := ApplyBlock(s, reg, &bad); err == nil {
		t.Fatal("tampered SLH-DSA proposer signature accepted")
	}
}

// TestSLHDSAKeyRotation rotates an ML-DSA-65 account to an SLH-DSA-128s
// key (the hedge migration) and back: the incumbent key authorizes the
// rotation, and after it the account signs only under the new family.
func TestSLHDSAKeyRotation(t *testing.T) {
	s, reg, suite, _ := newSLHDSAState(t)

	// Create a fresh ML-DSA-65 account to rotate into SLH-DSA.
	mlSuite := crypto.NewMLDSA65()
	mlPK, mlSK, err := mlSuite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	mlAddr, err := crypto.DeriveAddress(protocol.SchemeMLDSA65, mlPK)
	if err != nil {
		t.Fatal(err)
	}
	s.Accounts[mlAddr] = &Account{Balance: 10_000 * MinStake, Nonce: 0}
	if err := registerByScheme(s, mlAddr, mlPK, protocol.SchemeMLDSA65); err != nil {
		t.Fatal(err)
	}

	// Rotate ML-DSA-65 -> SLH-DSA-128s: the OLD key authorizes.
	slhPK, slhSK, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rotate := &protocol.Transaction{
		Sender: mlAddr, Nonce: 0, Kind: protocol.TxRegisterKey,
		Fee: BaseFee, Payload: slhPK, SigScheme: protocol.SchemeSLHDSA128s,
	}
	signedTxBy(t, mlSuite, mlSK, rotate)

	next, err := s.ApplyTransaction(rotate)
	if err != nil {
		t.Fatalf("ML-DSA -> SLH-DSA rotation: %v", err)
	}
	acc := next.Accounts[mlAddr]
	if acc.SigScheme != protocol.SchemeSLHDSA128s {
		t.Fatalf("scheme = %s, want SLH-DSA-SHA2-128s", acc.SigScheme)
	}
	if !bytes.Equal(acc.PubKey, slhPK) {
		t.Fatal("rotated key not installed")
	}

	// Post-rotation transfer signed with the SLH-DSA key.
	after := &protocol.Transaction{
		Sender: mlAddr, Nonce: 1, Kind: protocol.TxTransfer,
		To: protocol.Address{9}, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeSLHDSA128s,
	}
	signedTxBy(t, suite, slhSK, after)
	if err := VerifyTransaction(next, reg, after); err != nil {
		t.Fatalf("post-hedge-rotation tx: %v", err)
	}

	// The old ML-DSA key no longer authorizes anything.
	stale := &protocol.Transaction{
		Sender: mlAddr, Nonce: 2, Kind: protocol.TxTransfer,
		To: protocol.Address{9}, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeMLDSA65,
	}
	signedTxBy(t, mlSuite, mlSK, stale)
	if err := VerifyTransaction(next, reg, stale); err == nil {
		t.Fatal("old-key tx accepted after rotation")
	}

	// Rotate back: the current SLH-DSA key authorizes a fresh ML-DSA key.
	mlPK2, _, err := mlSuite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	back := &protocol.Transaction{
		Sender: mlAddr, Nonce: 1, Kind: protocol.TxRegisterKey,
		Fee: BaseFee, Payload: mlPK2, SigScheme: protocol.SchemeMLDSA65,
	}
	signedTxBy(t, suite, slhSK, back)
	if err := VerifyTransaction(next, reg, back); err != nil {
		t.Fatalf("back-rotation verify: %v", err)
	}
	next2, err := next.ApplyTransaction(back)
	if err != nil {
		t.Fatalf("back-rotation apply: %v", err)
	}
	if next2.Accounts[mlAddr].SigScheme != protocol.SchemeMLDSA65 {
		t.Fatal("back-rotation did not restore ML-DSA")
	}
}

// TestSLHDSAEnrollment registers a fresh account with an SLH-DSA key
// through the first-registration path: ordinary transactions are refused
// until a self-certifying SLH-DSA enrollment is applied.
func TestSLHDSAEnrollment(t *testing.T) {
	s, reg, suite, _ := newSLHDSAState(t)
	freshPK, freshSK, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(protocol.SchemeSLHDSA128s, freshPK)
	if err != nil {
		t.Fatal(err)
	}
	s.Accounts[addr] = &Account{Balance: 100 * MinStake}

	// Non-register tx from the unregistered SLH-DSA account: rejected.
	premature := &protocol.Transaction{
		Sender: addr, Nonce: 0, Kind: protocol.TxTransfer,
		To: protocol.Address{9}, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeSLHDSA128s,
	}
	signedTxBy(t, suite, freshSK, premature)
	if err := VerifyTransaction(s, reg, premature); err == nil {
		t.Fatal("transfer from unregistered SLH-DSA account accepted")
	}

	// Correct self-certifying enrollment: accepted.
	enroll := &protocol.Transaction{
		Sender: addr, Nonce: 0, Kind: protocol.TxRegisterKey,
		Fee: BaseFee, Payload: freshPK, SigScheme: protocol.SchemeSLHDSA128s,
	}
	signedTxBy(t, suite, freshSK, enroll)
	next, err := s.ApplyTransaction(enroll)
	if err != nil {
		t.Fatalf("SLH-DSA enrollment: %v", err)
	}
	if !next.Accounts[addr].Registered() {
		t.Fatal("account not registered after SLH-DSA enrollment")
	}

	// Now ordinary SLH-DSA transfers work.
	tx := &protocol.Transaction{
		Sender: addr, Nonce: 1, Kind: protocol.TxTransfer,
		To: protocol.Address{9}, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeSLHDSA128s,
	}
	signedTxBy(t, suite, freshSK, tx)
	if err := VerifyTransaction(next, reg, tx); err != nil {
		t.Fatalf("post-enrollment SLH-DSA transfer: %v", err)
	}
}
