package crypto

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/xuda1979/pq-chain/protocol"
)

// PluginManifest describes an optional accelerated crypto plugin. The
// manifest is unsigned metadata. Only the executable is authenticated.
// Loading is strictly opt-in: without a plugin, nodes use the
// open-source reference implementations for everything.
type PluginManifest struct {
	// Name is a human-readable plugin name.
	Name string `json:"name"`
	// Version is the plugin version string.
	Version string `json:"version"`
	// Vendor identifies the publisher.
	Vendor string `json:"vendor"`
	// Schemes lists the on-chain signature schemes the plugin accelerates.
	Schemes []string `json:"schemes"`
	// Binary is the plugin file name relative to the manifest.
	Binary string `json:"binary"`
	// SHA256 is the hex-encoded SHA-256 of the binary, for integrity.
	SHA256 string `json:"sha256"`
	// ReleaseScheme, when non-zero, selects the PQC (FIPS 204/205)
	// algorithm whose key produced binary.sig. Absent (zero) means the
	// package is signed with the classic Ed25519 fleet key over the
	// SHA-256 digest below.
	ReleaseScheme protocol.SignatureScheme `json:"release_scheme,omitempty"`
	// ReleasePubKey is the hex-encoded raw public key of the PQC
	// release-signing key that produced binary.sig. Required (with
	// ReleaseScheme) for PQC-signed packages; absent for Ed25519 ones.
	// The loader only trusts keys it has been configured with.
	ReleasePubKey string `json:"release_pubkey,omitempty"`
}

// ErrPluginNotFound is returned when a manifest or binary is missing.
var ErrPluginNotFound = errors.New("crypto: plugin not found")

// ErrBadManifest is returned when a manifest is malformed or references
// files outside the plugin directory.
var ErrBadManifest = errors.New("crypto: bad plugin manifest")

// LoadPluginManifest reads and validates a plugin manifest (manifest.json)
// from dir. It does not load code; it only parses metadata.
func LoadPluginManifest(dir string) (*PluginManifest, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPluginNotFound, err)
	}
	defer root.Close()
	return loadManifest(root)
}

func loadManifest(root *os.Root) (*PluginManifest, error) {
	data, err := readPackageFile(root, "manifest.json", 64<<10)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPluginNotFound, err)
	}
	var m PluginManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadManifest, err)
	}
	if m.Name == "" || m.Binary == "" {
		return nil, fmt.Errorf("%w: missing name/binary", ErrBadManifest)
	}
	// The manifest names the binary relative to the plugin dir; reject
	// anything that escapes it (absolute paths, "..", separators).
	if !filepath.IsLocal(m.Binary) || m.Binary == "." || strings.ContainsAny(m.Binary, "/\\:\x00") {
		return nil, fmt.Errorf("%w: binary %q must be a plain file name", ErrBadManifest, m.Binary)
	}
	if len(m.SHA256) != 64 {
		return nil, fmt.Errorf("%w: sha256 must be 64 hex chars", ErrBadManifest)
	}
	if _, err := hex.DecodeString(m.SHA256); err != nil {
		return nil, fmt.Errorf("%w: sha256 is not hex: %w", ErrBadManifest, err)
	}
	if (m.ReleaseScheme == 0) != (m.ReleasePubKey == "") {
		return nil, fmt.Errorf("%w: release scheme and key must appear together", ErrBadManifest)
	}
	return &m, nil
}

// Keep reads under the supplied package root and bound allocations even if
// a regular file grows after stat. Package directories must be locally staged.
func readPackageFile(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("expected a regular file of at most %d bytes", limit)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, actual) || !actual.Mode().IsRegular() {
		return nil, errors.New("package file changed during open")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit || len(raw) == 0 {
		return nil, errors.New("invalid package file size")
	}
	return raw, nil
}
