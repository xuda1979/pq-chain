//go:build openssl

package crypto

import (
	"bytes"
	"encoding/asn1"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// Run with go test -tags openssl ./crypto on OpenSSL 3.5+. Require actual
// support when requested, so a missing provider can't silently skip this gate.
func TestOpenSSLInteroperability(t *testing.T) {
	// SubjectPublicKeyInfo with absent algorithm parameters.
	type spki struct {
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Key       asn1.BitString
	}
	tx := protocol.Transaction{Kind: protocol.TxTransfer, Amount: 42,
		SigScheme: protocol.SchemeCompositeMLDSA87SLHDSA128s}
	msg := tx.SignBytes()
	var externalPK, externalSig []byte
	comp := NewComposite()
	compPK, compSK, err := comp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer Wipe(compSK)
	compSig, err := comp.Sign(compSK, msg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		oid   int
		suite FullSuite
	}{
		{"ML-DSA-44", 17, NewMLDSA44()},
		{"ML-DSA-65", 18, NewMLDSA65()},
		{"ML-DSA-87", 19, NewMLDSA87()},
		{"SLH-DSA-SHA2-128s", 20, NewSLHDSA128s()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name string, raw []byte) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			run := func(args ...string) []byte {
				t.Helper()
				c := exec.Command("openssl", args...)
				c.Dir = dir
				var stderr bytes.Buffer
				c.Stderr = &stderr
				out, err := c.Output()
				if err != nil {
					t.Fatalf("openssl %s: %v (%s)", args[0], err, stderr.String())
				}
				return out
			}
			write("message", msg)
			run("genpkey", "-algorithm", tc.name, "-out", "key.pem")
			der := run("pkey", "-in", "key.pem", "-pubout", "-outform", "DER")
			var pub spki
			rest, err := asn1.Unmarshal(der, &pub)
			oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, tc.oid}
			if err != nil || len(rest) != 0 || !pub.Algorithm.OID.Equal(oid) || pub.Key.BitLength != len(pub.Key.Bytes)*8 {
				t.Fatalf("unexpected external public key: %v", err)
			}
			sig := run("pkeyutl", "-sign", "-rawin", "-inkey", "key.pem", "-in", "message")
			if err := tc.suite.Verify(pub.Key.Bytes, msg, sig); err != nil {
				t.Fatal(err)
			}
			var pk, localSig []byte
			switch tc.suite.Scheme() {
			case protocol.SchemeMLDSA87:
				pk, localSig = compPK[:mldsa87PkLen], compSig[:mldsa87SigLen]
			case protocol.SchemeSLHDSA128s:
				pk, localSig = compPK[mldsa87PkLen:], compSig[mldsa87SigLen:]
			default:
				key, sk, err := tc.suite.GenerateKeyPair()
				if err != nil {
					t.Fatal(err)
				}
				defer Wipe(sk)
				pk = key
				localSig, err = tc.suite.Sign(sk, msg)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.suite.Scheme() == protocol.SchemeMLDSA87 || tc.suite.Scheme() == protocol.SchemeSLHDSA128s {
				externalPK = append(externalPK, pub.Key.Bytes...)
				externalSig = append(externalSig, sig...)
			}
			pub.Key = asn1.BitString{Bytes: pk, BitLength: len(pk) * 8}
			der, err = asn1.Marshal(pub)
			if err != nil {
				t.Fatal(err)
			}
			write("local.der", der)
			write("local.sig", localSig)
			run("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "local.der", "-keyform", "DER", "-in", "message", "-sigfile", "local.sig")
		})
	}
	if err := comp.Verify(externalPK, msg, externalSig); err != nil {
		t.Fatal(err)
	}
}
