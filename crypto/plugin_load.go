package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/xuda1979/pq-chain/plugin"
	"github.com/xuda1979/pq-chain/protocol"
)

// PluginSignatureFile is the detached signature over the plugin binary
// (full bytes for post-quantum signatures, SHA-256 for legacy Ed25519).
const PluginSignatureFile = "binary.sig"

// ErrPluginIntegrity is returned when a plugin binary fails hash or
// signature verification. Loading untrusted native code into a node is a
// supply-chain risk, so this is deliberately strict.
var ErrPluginIntegrity = errors.New("crypto: plugin integrity check failed")

// VendorReleaseKey is an optional legacy Ed25519 pin. Leave nil on new nodes.
// Configure global pins at startup only, before concurrent loads.
var VendorReleaseKey ed25519.PublicKey

// ReleaseKey is an independently authenticated vendor release key.
type ReleaseKey struct {
	// Scheme selects the ML-DSA / SLH-DSA algorithm for this release key.
	Scheme protocol.SignatureScheme
	// PublicKey is the raw release verification key for Scheme.
	PublicKey PublicKey
}

// VendorPQReleaseKeys contains independently provisioned keys. Never set
// these from an untrusted manifest. Prefer explicit pins on new deployments.
var VendorPQReleaseKeys []ReleaseKey

type releaseTrust struct {
	pq     []ReleaseKey
	legacy ed25519.PublicKey
}

// VerifyPluginPackage verifies the executable against explicit PQ pins without
// running it. The manifest metadata (including version) is not authenticated.
// To execute, use LoadPQAcceleratedSigner, which verifies its own snapshot.
func VerifyPluginPackage(dir string, keys []ReleaseKey) error {
	_, err := (releaseTrust{pq: keys}).readVerified(dir)
	return err
}

// LoadPQAcceleratedSigner accepts only PQ releases under the supplied pins,
// even when another caller has configured a global legacy key. wantScheme is
// the plugin's signing capability, independent of the release key scheme.
func LoadPQAcceleratedSigner(dir string, wantScheme protocol.SignatureScheme, keys []ReleaseKey) (Signer, func(), error) {
	return (releaseTrust{pq: keys}).load(dir, wantScheme)
}

// LoadAcceleratedSigner preserves the global trust configuration for existing
// fleets, including legacy Ed25519 if explicitly configured.
// Deprecated: use LoadPQAcceleratedSigner with independent PQ pins.
func LoadAcceleratedSigner(dir string, wantScheme protocol.SignatureScheme) (Signer, func(), error) {
	return (releaseTrust{pq: VendorPQReleaseKeys, legacy: VendorReleaseKey}).load(dir, wantScheme)
}

func (trust releaseTrust) readVerified(dir string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPluginNotFound, err)
	}
	defer root.Close()
	m, err := loadManifest(root)
	if err != nil {
		return nil, err
	}
	bin, err := readPackageFile(root, m.Binary, 128<<20)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPluginNotFound, err)
	}
	sum := sha256.Sum256(bin)
	if m.SHA256 != hex.EncodeToString(sum[:]) {
		return nil, fmt.Errorf("%w: binary hash mismatch", ErrPluginIntegrity)
	}
	if err := trust.verify(m, root, bin, sum[:]); err != nil {
		return nil, err
	}
	return bin, nil
}

func (trust releaseTrust) load(dir string, wantScheme protocol.SignatureScheme) (Signer, func(), error) {
	bin, err := trust.readVerified(dir)
	if err != nil {
		return nil, nil, err
	}
	// Execute exactly the verified bytes: stage a private temp copy
	// (0700, not in the plugin dir, which may be a read-only mount) and
	// run that. The copy is removed once the plugin has started — the
	// kernel keeps the inode alive for the running process — so a
	// concurrent swap of the original path cannot change what runs.
	staged, err := stageVerifiedBinary(bin)
	if err != nil {
		return nil, nil, err
	}
	defer os.Remove(staged)

	// Handshake via the plugin protocol (stdout handshake line, then
	// JSON-RPC over inherited pipes or a legacy Unix socket).
	client, err := plugin.Dial(staged)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: plugin dial: %w", err)
	}
	signer, err := NewPluginSigner(client, wantScheme)
	if err != nil {
		client.Close()
		return nil, nil, err
	}
	return signer, func() { signer.Close() }, nil
}

func (trust releaseTrust) verify(m *PluginManifest, root *os.Root, bin, digest []byte) error {
	sig, err := readPackageFile(root, PluginSignatureFile, protocol.MaxSignatureSize)
	if err != nil {
		return fmt.Errorf("%w: missing %s", ErrPluginIntegrity, PluginSignatureFile)
	}

	if m.ReleaseScheme != 0 {
		// PQC-signed package.
		if m.ReleasePubKey == "" {
			return fmt.Errorf("%w: release_scheme set but no release_pubkey", ErrPluginIntegrity)
		}
		keyBytes, err := hex.DecodeString(m.ReleasePubKey)
		if err != nil {
			return fmt.Errorf("%w: release_pubkey is not hex", ErrPluginIntegrity)
		}
		// The node only trusts release keys it was configured with.
		var rk *ReleaseKey
		for i := range trust.pq {
			if trust.pq[i].Scheme == m.ReleaseScheme &&
				bytes.Equal(trust.pq[i].PublicKey, keyBytes) {
				rk = &trust.pq[i]
				break
			}
		}
		if rk == nil {
			return fmt.Errorf("%w: release key not configured", ErrPluginIntegrity)
		}
		// Registry of the open-source reference suites: verification for
		// PQC release signatures stays consensus-independent of plugins.
		reg := NewRegistry()
		for _, suite := range []FullSuite{
			NewMLDSA44(), NewMLDSA65(), NewMLDSA87(), NewSLHDSA128s(), NewComposite(),
		} {
			if err := reg.Register(suite); err != nil {
				return fmt.Errorf("%w: %v", ErrPluginIntegrity, err)
			}
		}
		v, err := reg.Verifier(m.ReleaseScheme)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrPluginIntegrity, err)
		}
		if err := v.Verify(rk.PublicKey, bin, sig); err != nil {
			return fmt.Errorf("%w: bad PQC release signature", ErrPluginIntegrity)
		}
		return nil
	}

	// Classic Ed25519 fleet key over the digest.
	if m.ReleasePubKey != "" || len(trust.legacy) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: no vendor release key configured", ErrPluginIntegrity)
	}
	if !ed25519.Verify(trust.legacy, digest, sig) {
		return fmt.Errorf("%w: bad signature", ErrPluginIntegrity)
	}
	return nil
}

// stageVerifiedBinary writes the verified plugin bytes to a fresh private
// executable file in the system temp dir and returns its path.
func stageVerifiedBinary(bin []byte) (string, error) {
	tmp, err := os.CreateTemp("", "pqc-plugin-verified-")
	if err != nil {
		return "", fmt.Errorf("crypto: stage verified plugin: %w", err)
	}
	path := tmp.Name()
	// Best-effort removal if anything below fails.
	ok := false
	defer func() {
		if !ok {
			os.Remove(path)
		}
	}()
	if _, err := tmp.Write(bin); err != nil {
		tmp.Close()
		return "", fmt.Errorf("crypto: stage verified plugin: %w", err)
	}
	if err := tmp.Chmod(0o700); err != nil {
		tmp.Close()
		return "", fmt.Errorf("crypto: stage verified plugin: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("crypto: stage verified plugin: %w", err)
	}
	ok = true
	return path, nil
}
