package state

import (
	"testing"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/protocol"
)

// newCompositeState builds a genesis state with a funded account bound to a
// COMPOSITE key (ML-DSA-87 AND SLH-DSA-128s) and a registry holding the
// composite suite alongside the classical ML-DSA-65 suite.
func newCompositeState(t *testing.T) (*State, *crypto.Registry, *crypto.CompositeSuite, crypto.PrivateKey) {
	t.Helper()
	reg := crypto.NewRegistry()
	if err := reg.Register(crypto.NewMLDSA65()); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(crypto.NewComposite()); err != nil {
		t.Fatal(err)
	}
	suite := crypto.NewComposite()
	pk, sk, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(protocol.SchemeCompositeMLDSA87SLHDSA128s, pk)
	if err != nil {
		t.Fatal(err)
	}
	s := New()
	s.Accounts[addr] = &Account{Balance: 10_000 * MinStake, Nonce: 0}
	if err := registerByScheme(s, addr, pk, protocol.SchemeCompositeMLDSA87SLHDSA128s); err != nil {
		t.Fatal(err)
	}
	s.Height = 1
	s.LastBlockHash = protocol.ZeroHash
	return s, reg, suite, sk
}

// TestCompositeStateEndToEnd proves a composite-keyed account spends through
// the full consensus path, a composite proposer signs a block header, and
// forged / scheme-confused composite transactions are rejected.
func TestCompositeStateEndToEnd(t *testing.T) {
	s, reg, suite, sk := newCompositeState(t)
	sender := senderAddr(t, s)
	recipient := protocol.Address{9}
	s.Accounts[recipient] = &Account{}

	tx := &protocol.Transaction{
		Sender: sender, Nonce: 0, Kind: protocol.TxTransfer,
		To: recipient, Amount: 5 * MinStake, Fee: 2 * BaseFee,
		SigScheme: protocol.SchemeCompositeMLDSA87SLHDSA128s,
	}
	signedTxBy(t, suite, sk, tx)
	if err := VerifyTransaction(s, reg, tx); err != nil {
		t.Fatalf("composite verify: %v", err)
	}
	next, err := s.ApplyTransaction(tx)
	if err != nil {
		t.Fatalf("composite apply: %v", err)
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

	// Forged composite signature (an unrelated composite key): rejected.
	_, forgedSK, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	forged := &protocol.Transaction{
		Sender: sender, Nonce: 1, Kind: protocol.TxTransfer,
		To: recipient, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeCompositeMLDSA87SLHDSA128s,
	}
	signedTxBy(t, suite, forgedSK, forged)
	if err := VerifyTransaction(next, reg, forged); err == nil {
		t.Fatal("forged composite signature accepted")
	}

	// Scheme confusion: a composite signature riding an ML-DSA-65 tag must be
	// rejected (address/scheme binding + key-length mismatch).
	confused := &protocol.Transaction{
		Sender: sender, Nonce: 1, Kind: protocol.TxTransfer,
		To: recipient, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeMLDSA65,
	}
	signedTxBy(t, suite, sk, confused)
	if err := VerifyTransaction(next, reg, confused); err == nil {
		t.Fatal("composite signature riding an ML-DSA scheme tag accepted")
	}
}

// TestCompositeApplyBlock exercises the composite hedge at block level: a
// composite proposer signs the header and a composite account signs a
// transaction in the same block as an ordinary ML-DSA-65 account, proving
// dual-family verification and fee routing on one chain.
func TestCompositeApplyBlock(t *testing.T) {
	s, reg, compSuite, compSK := newCompositeState(t)
	compSender := senderAddr(t, s)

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

	// Composite staked proposer.
	propPK, propSK, err := compSuite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	proposer, err := crypto.DeriveAddress(protocol.SchemeCompositeMLDSA87SLHDSA128s, propPK)
	if err != nil {
		t.Fatal(err)
	}
	s.Accounts[proposer] = &Account{Balance: 100 * MinStake, Staked: MinStake}
	if err := registerByScheme(s, proposer, propPK, protocol.SchemeCompositeMLDSA87SLHDSA128s); err != nil {
		t.Fatal(err)
	}

	parent := &protocol.BlockHeader{Version: 1, Height: 1, Proposer: proposer}
	s.LastBlockHash = parent.Hash()
	s.Height = 1

	rec1 := protocol.Address{9}
	rec2 := protocol.Address{10}
	s.Accounts[rec1] = &Account{}
	s.Accounts[rec2] = &Account{}

	txComp := &protocol.Transaction{
		Sender: compSender, Nonce: 0, Kind: protocol.TxTransfer,
		To: rec1, Amount: 3 * MinStake, Fee: 5 * BaseFee,
		SigScheme: protocol.SchemeCompositeMLDSA87SLHDSA128s,
	}
	signedTxBy(t, compSuite, compSK, txComp)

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
		Transactions: []*protocol.Transaction{txComp, txML},
	}
	block.Header.TxRoot = block.ComputeTxRoot()
	sig, err := compSuite.Sign(propSK, block.Header.SignBytes())
	if err != nil {
		t.Fatal(err)
	}
	block.Header.ProposerSig = sig

	next, err := ApplyBlock(s, reg, block)
	if err != nil {
		t.Fatalf("apply mixed-family block: %v", err)
	}
	if got := next.Accounts[compSender].Balance; got != 10_000*MinStake-3*MinStake-5*BaseFee {
		t.Fatalf("composite sender balance = %d", got)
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
		t.Fatalf("composite proposer fees = %d", got)
	}

	// Tampered composite header signature must be rejected. Flip a byte in
	// each component half to prove both halves are load-bearing on-chain.
	for _, idx := range []int{0, len(sig) - 1} {
		bad := *block
		bad.Header = block.Header
		bad.Header.ProposerSig = append([]byte(nil), block.Header.ProposerSig...)
		bad.Header.ProposerSig[idx] ^= 0x01
		if _, err := ApplyBlock(s, reg, &bad); err == nil {
			t.Fatalf("tampered composite proposer signature (byte %d) accepted", idx)
		}
	}
}

// TestCompositeEnrollment registers a fresh account with a composite key
// through the first-registration path and confirms ordinary transfers are
// refused before enrollment.
func TestCompositeEnrollment(t *testing.T) {
	s, reg, suite, _ := newCompositeState(t)
	freshPK, freshSK, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(protocol.SchemeCompositeMLDSA87SLHDSA128s, freshPK)
	if err != nil {
		t.Fatal(err)
	}
	s.Accounts[addr] = &Account{Balance: 100 * MinStake}

	premature := &protocol.Transaction{
		Sender: addr, Nonce: 0, Kind: protocol.TxTransfer,
		To: protocol.Address{9}, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeCompositeMLDSA87SLHDSA128s,
	}
	signedTxBy(t, suite, freshSK, premature)
	if err := VerifyTransaction(s, reg, premature); err == nil {
		t.Fatal("transfer from unregistered composite account accepted")
	}

	enroll := &protocol.Transaction{
		Sender: addr, Nonce: 0, Kind: protocol.TxRegisterKey,
		Fee: BaseFee, Payload: freshPK, SigScheme: protocol.SchemeCompositeMLDSA87SLHDSA128s,
	}
	signedTxBy(t, suite, freshSK, enroll)
	next, err := s.ApplyTransaction(enroll)
	if err != nil {
		t.Fatalf("composite enrollment: %v", err)
	}
	if !next.Accounts[addr].Registered() {
		t.Fatal("account not registered after composite enrollment")
	}

	tx := &protocol.Transaction{
		Sender: addr, Nonce: 1, Kind: protocol.TxTransfer,
		To: protocol.Address{9}, Amount: MinStake, Fee: BaseFee,
		SigScheme: protocol.SchemeCompositeMLDSA87SLHDSA128s,
	}
	signedTxBy(t, suite, freshSK, tx)
	if err := VerifyTransaction(next, reg, tx); err != nil {
		t.Fatalf("post-enrollment composite transfer: %v", err)
	}
}
