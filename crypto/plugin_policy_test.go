package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

func TestExplicitReleasePins(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("signed executable fixture")
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])
	pub, legacy := mustVendorKey(t)
	old, oldPQ := VendorReleaseKey, VendorPQReleaseKeys
	defer func() { VendorReleaseKey, VendorPQReleaseKeys = old, oldPQ }()
	VendorReleaseKey = pub
	writePkg(t, dir, "p", payload, hash, ed25519.Sign(legacy, sum[:]))
	suite := NewMLDSA87()
	pk, sk, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(sk)
	pins := []ReleaseKey{{suite.Scheme(), pk}}
	VendorPQReleaseKeys = pins
	if err := VerifyPluginPackage(dir, pins); !errors.Is(err, ErrPluginIntegrity) {
		t.Fatalf("legacy package with explicit PQ policy: %v", err)
	}
	if _, _, err := LoadPQAcceleratedSigner(dir, protocol.SchemeMLDSA65, pins); !errors.Is(err, ErrPluginIntegrity) {
		t.Fatalf("unexpected execution path: %v", err)
	}
	VendorReleaseKey = ed25519.PublicKey{1}
	if _, _, err := LoadAcceleratedSigner(dir, protocol.SchemeMLDSA65); !errors.Is(err, ErrPluginIntegrity) {
		t.Fatalf("malformed legacy pin: %v", err)
	}

	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := PluginManifest{Name: "fixture", Binary: "p", SHA256: hash, ReleaseScheme: suite.Scheme(), ReleasePubKey: hex.EncodeToString(pk)}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	write("manifest.json", raw)
	sig, err := suite.Sign(sk, payload)
	if err != nil {
		t.Fatal(err)
	}
	write(PluginSignatureFile, sig)
	if err := VerifyPluginPackage(dir, pins); err != nil {
		t.Fatal(err)
	}
	for _, keys := range [][]ReleaseKey{nil, {{protocol.SchemeMLDSA65, pk}}, {{suite.Scheme(), pk[:1]}}} {
		if err := VerifyPluginPackage(dir, keys); !errors.Is(err, ErrPluginIntegrity) {
			t.Fatalf("global fallback or wrong pin: %v", err)
		}
	}
	write(PluginSignatureFile, make([]byte, protocol.MaxSignatureSize+1))
	if err := VerifyPluginPackage(dir, pins); !errors.Is(err, ErrPluginIntegrity) {
		t.Fatalf("oversized signature: %v", err)
	}
	write(PluginSignatureFile, sig)
	write("p", append(payload, '!'))
	if err := VerifyPluginPackage(dir, pins); !errors.Is(err, ErrPluginIntegrity) {
		t.Fatalf("changed bytes: %v", err)
	}
}

func TestPackageFiles(t *testing.T) {
	dir := t.TempDir()
	other := t.TempDir()
	for _, name := range []string{"manifest.json", "binary.sig", "p"} {
		if err := os.WriteFile(filepath.Join(other, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(other, name), filepath.Join(dir, name)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"manifest.json", "binary.sig", "p"} {
		if _, err := readPackageFile(root, name, 100); err == nil {
			t.Fatalf("followed symlink for %s", name)
		}
	}
}
