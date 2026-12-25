package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// TestPluginPQCReleaseSignature exercises the PQC release-signature path of
// verifyPluginSignature end to end: a package declaring release_scheme +
// release_pubkey must verify under a CONFIGURED PQC release key over the
// FULL binary bytes, and must be rejected when the key is unconfigured,
// the signature is over the digest, the binary is tampered, or the
// manifest is inconsistent.
func TestPluginPQCReleaseSignature(t *testing.T) {
	bin := []byte("accelerated plugin payload")
	sum := sha256.Sum256(bin)

	// Configure a trusted ML-DSA-65 release key.
	suite := NewMLDSA65()
	pub, priv, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	old := VendorPQReleaseKeys
	VendorPQReleaseKeys = []ReleaseKey{{Scheme: protocol.SchemeMLDSA65, PublicKey: pub}}
	defer func() { VendorPQReleaseKeys = old }()

	writeManifest := func(t *testing.T, dir string, sch protocol.SignatureScheme, pubHex string) {
		t.Helper()
		m := `{"name":"t","version":"1","vendor":"T","schemes":["ML-DSA-65"],"binary":"p",` +
			`"sha256":"` + hex.EncodeToString(sum[:]) + `","release_scheme":` +
			itoa(int(sch)) + `,"release_pubkey":"` + pubHex + `"}`
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(m), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	load := func(t *testing.T, dir string) error {
		t.Helper()
		m, err := LoadPluginManifest(dir)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(dir, m.Binary))
		if err != nil {
			return err
		}
		return verifyPluginSignature(m, dir, raw, sum[:])
	}

	// Positive: pure ML-DSA-65 signature over the FULL binary bytes.
	sigFull, err := suite.Sign(priv, bin)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeManifest(t, dir, protocol.SchemeMLDSA65, hex.EncodeToString(pub))
	if err := os.WriteFile(filepath.Join(dir, PluginSignatureFile), sigFull, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := load(t, dir); err != nil {
		t.Fatalf("valid PQC-signed package rejected: %v", err)
	}

	// Negative: signature over the digest instead of the full bytes.
	// The loader must NOT accept the Ed25519-style digest contract here.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "p"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeManifest(t, dir2, protocol.SchemeMLDSA65, hex.EncodeToString(pub))
	sigDigest, err := suite.Sign(priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, PluginSignatureFile), sigDigest, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := load(t, dir2); err == nil {
		t.Fatal("digest-wrapped PQC signature accepted; release sig must cover full binary")
	}

	// Negative: same scheme, but the key is NOT configured on the node.
	dir3 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir3, "p"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	otherPub, otherPriv, err := NewMLDSA65().GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	writeManifest(t, dir3, protocol.SchemeMLDSA65, hex.EncodeToString(otherPub))
	sigOther, err := NewMLDSA65().Sign(otherPriv, bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir3, PluginSignatureFile), sigOther, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := load(t, dir3); err == nil || !errors.Is(err, ErrPluginIntegrity) {
		t.Fatalf("package self-declaring an unconfigured key accepted (err=%v)", err)
	}

	// Negative: tampered binary with a valid signature for the original.
	dir4 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir4, "p"), append(append([]byte(nil), bin...), 'x'), 0o755); err != nil {
		t.Fatal(err)
	}
	writeManifest(t, dir4, protocol.SchemeMLDSA65, hex.EncodeToString(pub))
	if err := os.WriteFile(filepath.Join(dir4, PluginSignatureFile), sigFull, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := load(t, dir4); err == nil {
		t.Fatal("tampered PQC-signed binary accepted")
	}

	// Negative: no signature file.
	dir5 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir5, "p"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeManifest(t, dir5, protocol.SchemeMLDSA65, hex.EncodeToString(pub))
	if err := load(t, dir5); err == nil {
		t.Fatal("missing binary.sig accepted for PQC package")
	}

	// Negative: release_scheme set but no release_pubkey.
	dir6 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir6, "p"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir6, "manifest.json"),
		[]byte(`{"name":"t","version":"1","vendor":"T","schemes":["ML-DSA-65"],"binary":"p",`+
			`"sha256":"`+hex.EncodeToString(sum[:])+`","release_scheme":2}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := load(t, dir6); err == nil {
		t.Fatal("manifest with release_scheme but no release_pubkey accepted")
	}

	// Negative: unconfigured release SCHEME (node knows no verifier for 99).
	dir7 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir7, "p"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeManifest(t, dir7, 99, hex.EncodeToString(pub))
	if err := os.WriteFile(filepath.Join(dir7, PluginSignatureFile), sigFull, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := load(t, dir7); err == nil {
		t.Fatal("unconfigured release scheme accepted")
	}
}

// TestPluginPQCSLHDSAAcceptance proves the second release-signing family
// (hash-based FIPS 205) verifies through the same loader path, keeping the
// release-signing hedge independent of lattice structure.
func TestPluginPQCSLHDSAAcceptance(t *testing.T) {
	bin := []byte("slh-dsa-signed plugin")
	sum := sha256.Sum256(bin)

	suite := NewSLHDSA128s()
	pub, priv, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	old := VendorPQReleaseKeys
	VendorPQReleaseKeys = []ReleaseKey{{Scheme: protocol.SchemeSLHDSA128s, PublicKey: pub}}
	defer func() { VendorPQReleaseKeys = old }()

	sig, err := suite.Sign(priv, bin)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	m := `{"name":"t","version":"1","vendor":"T","schemes":["SLH-DSA-SHA2-128s"],"binary":"p",` +
		`"sha256":"` + hex.EncodeToString(sum[:]) + `","release_scheme":4,"release_pubkey":"` +
		hex.EncodeToString(pub) + `"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(m), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PluginSignatureFile), sig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyPluginSignature(&PluginManifest{
		Name: "t", Version: "1", Vendor: "T", Binary: "p",
		SHA256:        hex.EncodeToString(sum[:]),
		ReleaseScheme: protocol.SchemeSLHDSA128s,
		ReleasePubKey: hex.EncodeToString(pub),
	}, dir, bin, sum[:]); err != nil {
		t.Fatalf("SLH-DSA release-signed package rejected: %v", err)
	}
}

// TestPluginClassicStillAccepted pins the dual-acceptance contract: a
// classic Ed25519-signed package (no release_scheme) keeps loading even
// with PQC release keys configured, so the existing fleet is not broken.
func TestPluginClassicStillAcceptedWithPQCConfigured(t *testing.T) {
	bin := []byte("classic fleet payload")
	sum := sha256.Sum256(bin)

	vendorPub, vendorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldPQ := VendorReleaseKey, VendorPQReleaseKeys
	VendorReleaseKey = vendorPub
	pqcPub, _, err := NewMLDSA65().GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	VendorPQReleaseKeys = []ReleaseKey{{Scheme: protocol.SchemeMLDSA65, PublicKey: pqcPub}}
	defer func() { VendorReleaseKey, VendorPQReleaseKeys = oldKey, oldPQ }()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	m := `{"name":"t","version":"1","vendor":"T","schemes":["ML-DSA-65"],"binary":"p",` +
		`"sha256":"` + hex.EncodeToString(sum[:]) + `"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(m), 0o644); err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(vendorPriv, sum[:])
	if err := os.WriteFile(filepath.Join(dir, PluginSignatureFile), sig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyPluginSignature(&PluginManifest{
		Name: "t", Version: "1", Vendor: "T", Binary: "p", SHA256: hex.EncodeToString(sum[:]),
	}, dir, bin, sum[:]); err != nil {
		t.Fatalf("classic Ed25519 package rejected while PQC keys configured: %v", err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [3]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}

// Exercise the legacy global configuration with a separately provided manifest.
func verifyPluginSignature(m *PluginManifest, dir string, bin, digest []byte) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return (releaseTrust{pq: VendorPQReleaseKeys, legacy: VendorReleaseKey}).verify(m, root, bin, digest)
}
