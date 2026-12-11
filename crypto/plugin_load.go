package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/xuda1979/pq-chain/plugin"
	"github.com/xuda1979/pq-chain/protocol"
)

// PluginSignatureFile is the detached signature over the plugin binary
// (SHA-256 over the binary, signed with the vendor Ed25519 release key).
const PluginSignatureFile = "binary.sig"

// ErrPluginIntegrity is returned when a plugin binary fails hash or
// signature verification. Loading untrusted native code into a node is a
// supply-chain risk, so this is deliberately strict.
var ErrPluginIntegrity = errors.New("crypto: plugin integrity check failed")

// VendorReleaseKey is the Ed25519 public key that signs official plugin
// binaries. In production this is distributed with the node software and
// rotated via on-chain governance. Replace before mainnet.
var VendorReleaseKey ed25519.PublicKey

// ReleaseKey is a PQC (FIPS 204/205) vendor release-signing key. Only
// plugin packages whose detached binary.sig verifies under the classic
// Ed25519 fleet key OR under a configured PQC release key can load.
type ReleaseKey struct {
	// Scheme selects the ML-DSA / SLH-DSA algorithm for this release key.
	Scheme protocol.SignatureScheme
	// PublicKey is the raw release verification key for Scheme.
	PublicKey PublicKey
}

// VendorPQReleaseKeys are the PQC release-signing keys trusted by this
// node. New releases are signed with a pure FIPS 204/205 signature over
// the full plugin binary; the Ed25519 fleet key (VendorReleaseKey)
// remains accepted so already-shipped packages keep loading. Populate
// from the release public keys published with each plugin package's
// manifest.json (release_pubkey). Replace before mainnet.
var VendorPQReleaseKeys []ReleaseKey

// LoadAcceleratedSigner loads a vendor-signed accelerated signer plugin
// and returns its Signer handle plus a closer. It verifies:
//  1. the binary hash matches manifest.SHA256,
//  2. the detached release signature: classic Ed25519 over the SHA-256
//     digest, or a configured PQC release key (ML-DSA/SLH-DSA) over the
//     FULL binary bytes,
//  3. the plugin handshake reports the expected ABI version and scheme.
//
// To close the TOCTOU gap between verification and execution, the exact
// verified bytes are copied to a private temporary file and executed from
// there — a concurrent swap of the original path cannot change what runs.
// It never loads unsigned plugins. Verify paths always stay in open-source
// code; plugins only accelerate signing.
func LoadAcceleratedSigner(dir string, wantScheme protocol.SignatureScheme) (Signer, func(), error) {
	manifest, err := LoadPluginManifest(dir)
	if err != nil {
		return nil, nil, err
	}
	binPath := filepath.Join(dir, manifest.Binary)
	bin, err := os.ReadFile(binPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPluginNotFound, err)
	}

	// 1. Hash check against manifest.
	sum := sha256.Sum256(bin)
	if manifest.SHA256 != hex.EncodeToString(sum[:]) {
		return nil, nil, fmt.Errorf("%w: binary hash mismatch", ErrPluginIntegrity)
	}

	// 2. Detached release signature (Ed25519 fleet key over the digest,
	// or a configured PQC release key over the full binary).
	if err := verifyPluginSignature(manifest, dir, bin, sum[:]); err != nil {
		return nil, nil, err
	}

	// 3. Execute exactly the verified bytes: stage a private temp copy
	// (0700, not in the plugin dir, which may be a read-only mount) and
	// run that. The copy is removed once the plugin has started — the
	// kernel keeps the inode alive for the running process — so a
	// concurrent swap of the original path cannot change what runs.
	staged, err := stageVerifiedBinary(bin)
	if err != nil {
		return nil, nil, err
	}
	defer os.Remove(staged)

	// 4. Handshake via the plugin protocol (stdout handshake line, then
	// JSON-RPC over a unix socket).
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

// verifyPluginSignature checks the detached binary.sig for a plugin
// package. Two formats are accepted, mirroring the release tooling:
//
//   - Classic: manifest carries no release scheme; binary.sig is the
//     Ed25519 fleet-key signature over the SHA-256 digest (the existing
//     fleet contract, kept so already-shipped packages keep loading).
//   - PQC: manifest declares release_scheme + release_pubkey; binary.sig
//     is a pure FIPS 204/205 signature (ML-DSA/SLH-DSA) over the FULL
//     binary bytes. A SHA-256 collision can therefore never frame a
//     different binary under a PQC-signed release. Verification is
//     open-source (crypto.Registry) and the key must be one the node was
//     configured with — a package self-declaring an unknown key is
//     rejected even if its bytes match.
func verifyPluginSignature(m *PluginManifest, dir string, bin, digest []byte) error {
	sig, err := os.ReadFile(filepath.Join(dir, PluginSignatureFile))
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
		for i := range VendorPQReleaseKeys {
			if VendorPQReleaseKeys[i].Scheme == m.ReleaseScheme &&
				string(VendorPQReleaseKeys[i].PublicKey) == string(keyBytes) {
				rk = &VendorPQReleaseKeys[i]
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
			NewMLDSA44(), NewMLDSA65(), NewMLDSA87(), NewSLHDSA128s(),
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
	if VendorReleaseKey == nil {
		return fmt.Errorf("%w: no vendor release key configured", ErrPluginIntegrity)
	}
	if !ed25519.Verify(VendorReleaseKey, digest, sig) {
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
