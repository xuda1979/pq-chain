package crypto

import (
	"bytes"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// TestCompositeRoundTrip proves the composite suite signs and verifies,
// reports the expected scheme, and produces the exact concatenated sizes
// (ML-DSA-87 || SLH-DSA-128s) that the consensus checks assume.
func TestCompositeRoundTrip(t *testing.T) {
	s := NewComposite()
	if s.Scheme() != protocol.SchemeCompositeMLDSA87SLHDSA128s {
		t.Fatalf("scheme = %s", s.Scheme())
	}
	pk, sk, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	// Pin the exact byte sizes the consensus encoding assumes.
	if len(pk) != 2624 || compositePkLen != 2624 {
		t.Fatalf("composite pk = %d (const %d), want 2624", len(pk), compositePkLen)
	}
	if len(sk) != 96 || compositeSkLen != 96 {
		t.Fatalf("composite sk = %d (const %d), want 96", len(sk), compositeSkLen)
	}
	if got, err := PublicKeySize(protocol.SchemeCompositeMLDSA87SLHDSA128s); err != nil || got != compositePkLen {
		t.Fatalf("PublicKeySize = %d, %v", got, err)
	}
	if err := ValidatePublicKey(protocol.SchemeCompositeMLDSA87SLHDSA128s, pk); err != nil {
		t.Fatalf("ValidatePublicKey: %v", err)
	}

	msg := []byte("composite message v1")
	sig, err := s.Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 12483 || compositeSigLen != 12483 {
		t.Fatalf("composite sig = %d (const %d), want 12483", len(sig), compositeSigLen)
	}
	if len(sig) > protocol.MaxSignatureSize {
		t.Fatalf("composite sig %d exceeds MaxSignatureSize %d", len(sig), protocol.MaxSignatureSize)
	}
	if err := s.Verify(pk, msg, sig); err != nil {
		t.Fatalf("composite verify: %v", err)
	}

	// Wrong message rejected.
	if err := s.Verify(pk, []byte("tampered"), sig); err == nil {
		t.Fatal("verify accepted a different message")
	}
}

// TestCompositeRequiresBothFamilies is the security core of the hedge: a
// signature that authenticates under only ONE of the two component
// families must be rejected. We forge by replacing one component with a
// signature from an unrelated key while leaving the other valid.
func TestCompositeRequiresBothFamilies(t *testing.T) {
	s := NewComposite()
	pk, sk, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("both families required")
	sig, err := s.Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}

	// Break the ML-DSA half: valid SLH-DSA, a foreign ML-DSA signature.
	other := NewMLDSA87()
	_, otherSK, err := other.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherMLSig, err := other.Sign(otherSK, msg)
	if err != nil {
		t.Fatal(err)
	}
	mlBroken := make([]byte, 0, compositeSigLen)
	mlBroken = append(mlBroken, otherMLSig...)
	mlBroken = append(mlBroken, sig[mldsa87SigLen:]...)
	if err := s.Verify(pk, msg, mlBroken); err == nil {
		t.Fatal("composite accepted a signature whose ML-DSA half is foreign")
	}

	// Break the SLH-DSA half: valid ML-DSA, a foreign SLH-DSA signature.
	slh := NewSLHDSA128s()
	_, otherSLHSK, err := slh.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherSLHSig, err := slh.Sign(otherSLHSK, msg)
	if err != nil {
		t.Fatal(err)
	}
	slhBroken := make([]byte, 0, compositeSigLen)
	slhBroken = append(slhBroken, sig[:mldsa87SigLen]...)
	slhBroken = append(slhBroken, otherSLHSig...)
	if err := s.Verify(pk, msg, slhBroken); err == nil {
		t.Fatal("composite accepted a signature whose SLH-DSA half is foreign")
	}

	// A single bit flip anywhere in the signature must reject.
	for _, idx := range []int{0, mldsa87SigLen - 1, mldsa87SigLen, compositeSigLen - 1} {
		bad := append([]byte(nil), sig...)
		bad[idx] ^= 0x01
		if err := s.Verify(pk, msg, bad); err == nil {
			t.Fatalf("composite accepted a signature tampered at byte %d", idx)
		}
	}

	// Truncated / oversized signatures rejected.
	if err := s.Verify(pk, msg, sig[:compositeSigLen-1]); err == nil {
		t.Fatal("composite accepted a truncated signature")
	}
	if err := s.Verify(pk, msg, append(append([]byte(nil), sig...), 0)); err == nil {
		t.Fatal("composite accepted an oversized signature")
	}
}

// TestCompositeKeyValidation rejects malformed composite keys: wrong
// length, and a valid-length concat with a corrupted component.
func TestCompositeKeyValidation(t *testing.T) {
	s := NewComposite()
	pk, _, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(pk[:compositePkLen-1], []byte("x"), nil); err == nil {
		t.Fatal("accepted short composite key")
	}
	// Corrupt the ML-DSA component (invalid point): must fail validation.
	bad := append([]byte(nil), pk...)
	for i := 0; i < mldsa87PkLen; i++ {
		bad[i] = 0xFF
	}
	if err := s.Verify(bad, []byte("x"), make([]byte, compositeSigLen)); err == nil {
		t.Fatal("accepted composite key with corrupt ML-DSA half")
	}
}

// TestCompositeCallerKeyUntouched proves Sign never aliases or mutates
// the caller's private key (F4 hygiene contract extended to the composite
// suite).
func TestCompositeCallerKeyUntouched(t *testing.T) {
	s := NewComposite()
	_, sk, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), sk...)
	if _, err := s.Sign(sk, []byte("msg")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, sk) {
		t.Fatal("Sign mutated the caller's private key")
	}
}
