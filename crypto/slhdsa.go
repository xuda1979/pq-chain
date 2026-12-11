package crypto

import (
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/xuda1979/pq-chain/protocol"
)

// SLHDSASuite is the open-source implementation of SLH-DSA-SHA2-128s
// (FIPS 205, Stateless Hash-Based Digital Signature Algorithm, NIST
// security level 1) for one parameter set.
//
// It is the second signature family on the chain (dual-family hedge):
// SLH-DSA's security rests on hash functions and has no lattice
// structure, so a lattice cryptanalytic breakthrough against ML-DSA
// would not compromise keys bound to this scheme. It is intended for
// long-lived accounts (validators, treasury) that want to survive an
// ML-DSA weakening: the tip-of-chain hedge binds an SLH-DSA key to the
// account while the chain still verifies ML-DSA.
//
// Only the SHA2-128s "small" parameter set fits the consensus signature
// cap (7856 bytes < MaxSignatureSize 8192); the "fast" variant and all
// category 3/5 parameter sets have larger signatures.
type SLHDSASuite struct {
	scheme protocol.SignatureScheme
	id     slhdsa.ID
}

// NewSLHDSA128s returns the SLH-DSA-SHA2-128s suite (NIST level 1).
func NewSLHDSA128s() *SLHDSASuite {
	return &SLHDSASuite{scheme: protocol.SchemeSLHDSA128s, id: slhdsa.SHA2_128s}
}

// Scheme implements Signer/Verifier.
func (s *SLHDSASuite) Scheme() protocol.SignatureScheme { return s.scheme }

// GenerateKeyPair implements Signer. Keys are generated with the OS CSPRNG.
// The marshaled public key is 32 bytes (seed || root); the private key is
// 64 bytes (seed || prf || public key).
func (s *SLHDSASuite) GenerateKeyPair() (PublicKey, PrivateKey, error) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, s.id)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: SLH-DSA keygen: %w", err)
	}
	pk, err := pub.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: SLH-DSA public key marshal: %w", err)
	}
	sk, err := priv.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: SLH-DSA private key marshal: %w", err)
	}
	return PublicKey(pk), PrivateKey(sk), nil
}

// Sign implements Signer using the deterministic reference implementation
// with an empty context (pure signature, no prehash). Deterministic
// signing is what a blockchain needs: it cannot fail on a short RNG and
// is reproducible.
func (s *SLHDSASuite) Sign(sk PrivateKey, msg []byte) (Signature, error) {
	if len(sk) == 0 {
		return nil, ErrInvalidKey
	}
	priv := new(slhdsa.PrivateKey)
	priv.ID = s.id // UnmarshalBinary requires the ID to be preset.
	if err := priv.UnmarshalBinary(sk); err != nil {
		return nil, fmt.Errorf("crypto: SLH-DSA private key: %w", err)
	}
	sig, err := slhdsa.SignDeterministic(priv, slhdsa.NewMessage(msg), nil)
	if err != nil {
		return nil, fmt.Errorf("crypto: SLH-DSA sign: %w", err)
	}
	return Signature(sig), nil
}

// Verify implements Verifier. It is fully self-contained and open source:
// every node runs this code to validate signatures bound to SLH-DSA keys.
// On-chain signatures are pure: ctx is the empty context (nil).
func (s *SLHDSASuite) Verify(pk PublicKey, msg, sig Signature) error {
	return s.VerifyContext(pk, msg, sig, nil)
}

// VerifyContext verifies a signature under an explicit FIPS 205 context
// string. Consensus uses the empty context through Verify; the context
// form exists so tools and the ACVP cross-check can exercise FIPS 205's
// domain-separation context feature, which binds a signature to its
// intended application.
func (s *SLHDSASuite) VerifyContext(pk PublicKey, msg, sig Signature, ctx []byte) error {
	if len(pk) == 0 {
		return ErrInvalidKey
	}
	pub := new(slhdsa.PublicKey)
	pub.ID = s.id // UnmarshalBinary requires the ID to be preset.
	if err := pub.UnmarshalBinary(pk); err != nil {
		return fmt.Errorf("%w: bad public key", ErrInvalidSignature)
	}
	if !slhdsa.Verify(pub, slhdsa.NewMessage(msg), sig, ctx) {
		return ErrInvalidSignature
	}
	return nil
}

// validateSLHDSAKey checks that pk parses as a well-formed SLH-DSA
// public key for the suite's parameter set. State transitions use it so
// an account can never bind a key that would brick it.
func (s *SLHDSASuite) validateKey(pk PublicKey) error {
	if want := 2 * n128s; len(pk) != want {
		return fmt.Errorf("%w: public key size %d, want %d", ErrInvalidKey, len(pk), want)
	}
	pub := new(slhdsa.PublicKey)
	pub.ID = s.id
	if err := pub.UnmarshalBinary(pk); err != nil {
		return fmt.Errorf("%w: unparseable public key", ErrInvalidKey)
	}
	return nil
}

// n128s is the SLH-DSA parameter n for a category-1 "small" parameter
// set (16 bytes). The public key is 2*n bytes (seed || root).
const n128s = 16
