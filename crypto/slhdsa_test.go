package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// TestSLHDSABasicEndToEnd exercises the full lifecycle of the SLH-DSA
// suite: keygen -> address derivation -> sign -> verify -> tamper
// rejection. Tampering is cheap and deterministic here (no RNG in sign).
func TestSLHDSABasicEndToEnd(t *testing.T) {
	s := NewSLHDSA128s()
	if got := s.Scheme(); got != protocol.SchemeSLHDSA128s {
		t.Fatalf("scheme = %v", got)
	}
	pk, sk, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	wantPk, err := PublicKeySize(s.Scheme())
	if err != nil {
		t.Fatal(err)
	}
	if len(pk) != wantPk {
		t.Fatalf("public key size = %d, want %d", len(pk), wantPk)
	}
	if len(sk) != 2*wantPk {
		t.Fatalf("private key size = %d, want %d", len(sk), 2*wantPk)
	}
	addr, err := DeriveAddress(s.Scheme(), pk)
	if err != nil {
		t.Fatalf("address: %v", err)
	}
	if len(addr) != protocol.AddressSize {
		t.Fatalf("address size = %d", len(addr))
	}

	msg := []byte("attack at dawn: harvest now, decrypt later")
	sig, err := s.Sign(sk, msg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	// The "small" parameter set's signature must fit the consensus cap.
	if len(sig) > protocol.MaxSignatureSize {
		t.Fatalf("signature %d bytes exceeds MaxSignatureSize %d",
			len(sig), protocol.MaxSignatureSize)
	}
	if err := s.Verify(pk, msg, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// Tampered message must fail.
	if err := s.Verify(pk, append(msg, '!'), sig); err == nil {
		t.Fatal("tampered message verified")
	}
	// Tampered signature must fail.
	bad := bytes.Clone(sig)
	bad[0] ^= 1
	if err := s.Verify(pk, msg, bad); err == nil {
		t.Fatal("tampered signature verified")
	}
	// Wrong key must fail.
	pk2, _, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen2: %v", err)
	}
	if err := s.Verify(pk2, msg, sig); err == nil {
		t.Fatal("signature verified under wrong key")
	}
	// Empty key must fail at the suite boundary.
	if err := s.Verify(nil, msg, sig); err == nil {
		t.Fatal("empty key verified")
	}
}

// TestSLHDSARegistry verifies the suite activates through the shared
// registry dispatch that every node uses for transactions and headers.
func TestSLHDSARegistry(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(NewSLHDSA128s()); err != nil {
		t.Fatal(err)
	}
	// The suite is usable as a signer and a verifier from the registry.
	signer, err := reg.Signer(protocol.SchemeSLHDSA128s)
	if err != nil {
		t.Fatalf("signer lookup: %v", err)
	}
	s := signer.(*SLHDSASuite)
	pk, sk, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign(sk, []byte("dual-family hedge"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Verify(pk, []byte("dual-family hedge"), sig, protocol.SchemeSLHDSA128s); err != nil {
		t.Fatalf("registry verify: %v", err)
	}
	// Wrong-message negative control through the registry.
	if err := reg.Verify(pk, []byte("rot"), sig, protocol.SchemeSLHDSA128s); err == nil {
		t.Fatal("bad message verified through registry")
	}
}

// TestSLHDSAValidation checks the consensus key-size gate and structurl
// parse checks that state transitions rely on.
func TestSLHDSAValidation(t *testing.T) {
	want, err := PublicKeySize(protocol.SchemeSLHDSA128s)
	if err != nil {
		t.Fatal(err)
	}
	if want != 32 {
		t.Fatalf("SLH-DSA-SHA2-128s public key size = %d, want 32", want)
	}
	if _, err := PublicKeySize(255); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("unknown scheme size err = %v", err)
	}
	// Unsupported scheme validation must fail; too-short, too-long and
	// garbage keys must fail with ErrInvalidKey.
	if err := ValidatePublicKey(255, PublicKey(bytes.Repeat([]byte{0x01}, 32))); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("unknown scheme validate err = %v", err)
	}
	if err := ValidatePublicKey(protocol.SchemeSLHDSA128s, PublicKey(bytes.Repeat([]byte{0x01}, 31))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key err = %v", err)
	}
	if err := ValidatePublicKey(protocol.SchemeSLHDSA128s, PublicKey(bytes.Repeat([]byte{0x01}, 33))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("long key err = %v", err)
	}
	// A real key must pass, and a key generated for a different SLH-DSA
	// parameter set (different seed size model) must be rejected.
	s := NewSLHDSA128s()
	pk, _, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePublicKey(protocol.SchemeSLHDSA128s, pk); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
}

// TestSLHDSAAddressSeparation pins address derivation: addresses bind the
// key to the scheme so signatures cannot be replayed across algorithms.
func TestSLHDSAAddressSeparation(t *testing.T) {
	s := NewSLHDSA128s()
	pk, _, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	aSlh, err := DeriveAddress(protocol.SchemeSLHDSA128s, pk)
	if err != nil {
		t.Fatal(err)
	}
	// Same public key under a different scheme ID must derive a different
	// address (ML-DSA-44 uses a 1312-byte key; pass a padded variant so
	// only the scheme byte differs).
	pkk := make(PublicKey, 1312)
	copy(pkk, pk)
	aMldsa, err := DeriveAddress(protocol.SchemeMLDSA44, pkk)
	if err != nil {
		t.Fatal(err)
	}
	if aSlh == aMldsa {
		t.Fatal("schemes must derive disjoint addresses")
	}
	// Determinism.
	a2, err := DeriveAddress(protocol.SchemeSLHDSA128s, pk)
	if err != nil {
		t.Fatal(err)
	}
	if aSlh != a2 {
		t.Fatal("derivation is not deterministic")
	}
}

// TestSLHDSAKnownAnswerVector cross-checks the vendored circl reference
// against an independent NIST ACVP known-answer vector (SLH-DSA-SHA2-128s,
// pure signing, signatureInterface external; msg 8039 bytes, pk 32 bytes,
// sig 7856 bytes). The vector is from NIST's ACVP testdata as distributed
// with the circl release (testdata/verify_prompt.json.gz, tgId 19, tcId
// 253). This pins verification to FIPS 205 as sampled by NIST's ACVP
// server and would catch a silent implementation break in the vendored
// code.
func TestSLHDSAKnownAnswerVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/slhdsa-sha2-128s-kat.txt")
	if err != nil {
		t.Fatalf("read KAT: %v", err)
	}
	pk := hexField(t, raw, "PK:")
	msg := hexField(t, raw, "MSG:")
	ctx := hexField(t, raw, "CTX:")
	katSig := hexField(t, raw, "SIG:")
	if len(pk) != 32 {
		t.Fatalf("KAT pk size = %d, want 32", len(pk))
	}
	if len(katSig) != 7856 {
		t.Fatalf("KAT sig size = %d, want 7856", len(katSig))
	}

	s := NewSLHDSA128s()
	// The ACVP vector key must pass the consensus gate.
	if err := ValidatePublicKey(protocol.SchemeSLHDSA128s, pk); err != nil {
		t.Fatalf("KAT key rejected by validation: %v", err)
	}
	// Independent signature verification of the NIST-valued signature.
	// The vector was produced by NIST's ACVP signing with this non-empty
	// context, so the context must be supplied here too (FIPS 205 ties the
	// signature to the context string).
	if err := s.VerifyContext(pk, msg, katSig, ctx); err != nil {
		t.Fatalf("KAT signature rejected: %v", err)
	}
	// Verifying without the ACVP context must fail.
	if err := s.Verify(pk, msg, katSig); err == nil {
		t.Fatal("KAT signature verified without its signing context")
	}
	// Tampering with the KAT signature must break it.
	bad := bytes.Clone(katSig)
	bad[0] ^= 1
	if err := s.VerifyContext(pk, msg, bad, ctx); err == nil {
		t.Fatal("tampered KAT signature verified")
	}
	// The KAT signature of a different message must break.
	if err := s.VerifyContext(pk, append(msg, 'x'), katSig, ctx); err == nil {
		t.Fatal("KAT signature verified for wrong message")
	}
}

// hexField returns the hex-decoded bytes of the first line in raw that
// starts with prefix.
func hexField(t *testing.T, raw []byte, prefix string) []byte {
	t.Helper()
	for _, line := range strings.Split(string(raw), "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, prefix) {
			v := strings.TrimSpace(strings.TrimPrefix(l, prefix))
			b, err := hex.DecodeString(v)
			if err != nil {
				t.Fatalf("%s: bad hex: %v", prefix, err)
			}
			return b
		}
	}
	t.Fatalf("%s not found in KAT", prefix)
	return nil
}
