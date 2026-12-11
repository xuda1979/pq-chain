package crypto

import (
	"fmt"

	"github.com/xuda1979/pq-chain/protocol"
)

// CompositeSchemeMLDSA87SLHDSA128s is the on-chain scheme ID for the
// composite hybrid signature. It is the AND of ML-DSA-87 (FIPS 204,
// lattice) and SLH-DSA-SHA2-128s (FIPS 205, hash-based) over the same
// message: a composite signature is valid only if BOTH component
// signatures verify. An account keyed this way therefore stays secure
// unless BOTH the lattice and the hash-based hardness assumptions are
// broken at the same time — the strongest post-quantum posture the chain
// offers, and the IETF hybrid-signature / NIST SP 800-227 construction.
const CompositeSchemeMLDSA87SLHDSA128s = protocol.SchemeCompositeMLDSA87SLHDSA128s

// Component sizes fixed by the FIPS parameter sets. The composite
// encoding is a plain concatenation in this order:
//
//	public key = ML-DSA-87 pk (2592) || SLH-DSA-128s pk (32)  = 2624
//	private key = ML-DSA-87 sk (32)  || SLH-DSA-128s sk (64)  = 96
//	signature  = ML-DSA-87 sig (4627) || SLH-DSA sig (7856)   = 12483
//
// Concatenation is unambiguous because every component has a fixed size
// for its parameter set, so one encoding decodes to exactly one key/sig.
const (
	mldsa87PkLen  = 2592
	mldsa87SkLen  = 32
	mldsa87SigLen = 4627
	slhdsaPkLen   = 2 * n128s // 32 (seed || root)
	slhdsaSkLen   = 64        // seed || prf || pk
	slhdsaSigLen  = 7856

	compositePkLen  = mldsa87PkLen + slhdsaPkLen  // 2624
	compositeSkLen  = mldsa87SkLen + slhdsaSkLen  // 96
	compositeSigLen = mldsa87SigLen + slhdsaSigLen // 12483
)

// CompositeSuite is the FullSuite implementation of the composite hybrid
// scheme. It owns an ML-DSA-87 suite and an SLH-DSA-128s suite and
// composes them; all verification is the open-source reference path.
type CompositeSuite struct {
	scheme protocol.SignatureScheme
	ml     *MLDSASuite
	slh    *SLHDSASuite
}

// NewComposite returns the composite ML-DSA-87 + SLH-DSA-SHA2-128s suite.
func NewComposite() *CompositeSuite {
	return &CompositeSuite{
		scheme: CompositeSchemeMLDSA87SLHDSA128s,
		ml:     NewMLDSA87(),
		slh:    NewSLHDSA128s(),
	}
}

// Scheme implements Signer/Verifier.
func (s *CompositeSuite) Scheme() protocol.SignatureScheme { return s.scheme }

// GenerateKeyPair generates both component key pairs with the OS CSPRNG
// and concatenates them into the composite encodings.
func (s *CompositeSuite) GenerateKeyPair() (PublicKey, PrivateKey, error) {
	mlPK, mlSK, err := s.ml.GenerateKeyPair()
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: composite ML-DSA keygen: %w", err)
	}
	slhPK, slhSK, err := s.slh.GenerateKeyPair()
	if err != nil {
		Wipe(mlSK)
		return nil, nil, fmt.Errorf("crypto: composite SLH-DSA keygen: %w", err)
	}
	pk := make([]byte, 0, compositePkLen)
	pk = append(pk, mlPK...)
	pk = append(pk, slhPK...)
	sk := make([]byte, 0, compositeSkLen)
	sk = append(sk, mlSK...)
	sk = append(sk, slhSK...)
	// The component marshals are now duplicated inside pk/sk; wipe the
	// transient originals (composite pk is public, but wiping is harmless).
	Wipe(mlSK)
	Wipe(slhSK)
	return PublicKey(pk), PrivateKey(sk), nil
}

// Sign produces a composite signature by signing msg with BOTH component
// keys and concatenating the two signatures. It is caller-key-safe: it
// never aliases or mutates sk.
func (s *CompositeSuite) Sign(sk PrivateKey, msg []byte) (Signature, error) {
	if len(sk) != compositeSkLen {
		return nil, ErrInvalidKey
	}
	mlSK := sk[:mldsa87SkLen]
	slhSK := sk[mldsa87SkLen:]
	mlSig, err := s.ml.Sign(mlSK, msg)
	if err != nil {
		return nil, fmt.Errorf("crypto: composite ML-DSA sign: %w", err)
	}
	slhSig, err := s.slh.Sign(slhSK, msg)
	if err != nil {
		return nil, fmt.Errorf("crypto: composite SLH-DSA sign: %w", err)
	}
	sig := make([]byte, 0, compositeSigLen)
	sig = append(sig, mlSig...)
	sig = append(sig, slhSig...)
	return Signature(sig), nil
}

// Verify accepts only if BOTH component signatures verify over the same
// message. Any length mismatch or single component failure rejects the
// whole signature, so a break in either family alone cannot forge.
func (s *CompositeSuite) Verify(pk PublicKey, msg, sig Signature) error {
	if err := s.validateKey(pk); err != nil {
		return err
	}
	if len(sig) != compositeSigLen {
		return ErrInvalidSignature
	}
	mlPK := pk[:mldsa87PkLen]
	slhPK := pk[mldsa87PkLen:]
	mlSig := sig[:mldsa87SigLen]
	slhSig := sig[mldsa87SigLen:]
	// Evaluate both; the AND means success requires both to pass. Both
	// are always checked so timing does not depend on which failed.
	mlErr := s.ml.Verify(mlPK, msg, mlSig)
	slhErr := s.slh.Verify(slhPK, msg, slhSig)
	if mlErr != nil || slhErr != nil {
		return ErrInvalidSignature
	}
	return nil
}

// validateKey checks the composite public key is the exact concatenation
// of a well-formed ML-DSA-87 key and a well-formed SLH-DSA-128s key.
func (s *CompositeSuite) validateKey(pk PublicKey) error {
	if len(pk) != compositePkLen {
		return fmt.Errorf("%w: composite public key size %d, want %d", ErrInvalidKey, len(pk), compositePkLen)
	}
	if err := s.ml.validateKey(pk[:mldsa87PkLen]); err != nil {
		return err
	}
	return s.slh.validateKey(pk[mldsa87PkLen:])
}
