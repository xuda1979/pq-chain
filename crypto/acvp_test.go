//go:build acvp

package crypto

import (
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestMLDSAReferenceVectors exercises the external pure-signature interface
// in NIST's FIPS 204 sample set, including non-empty context strings. These
// are implementation checks, not an ACVP validation certificate.
func TestMLDSAReferenceVectors(t *testing.T) {
	type vector struct {
		TcID                            int
		PK, Message, Context, Signature string
		TestPassed                      bool
	}
	type group struct {
		TgID                                      int
		ParameterSet, SignatureInterface, PreHash string
		Tests                                     []vector
	}
	read := func(name string) []group {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(os.Getenv("ACVP_DIR"), name))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct{ TestGroups []group }
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		return doc.TestGroups
	}
	raw := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	groups, expected := read("prompt.json"), read("expectedResults.json")
	if len(groups) != len(expected) {
		t.Fatal("mismatched test groups")
	}
	suites := map[string]*MLDSASuite{"ML-DSA-44": NewMLDSA44(), "ML-DSA-65": NewMLDSA65(), "ML-DSA-87": NewMLDSA87()}
	for i, g := range groups {
		if g.SignatureInterface != "external" || g.PreHash != "pure" {
			continue
		}
		suite, ok := suites[g.ParameterSet]
		if !ok || expected[i].TgID != g.TgID || len(g.Tests) != 15 || len(expected[i].Tests) != len(g.Tests) {
			t.Fatalf("unexpected group %d", g.TgID)
		}
		delete(suites, g.ParameterSet)
		for j, tc := range g.Tests {
			answer := expected[i].Tests[j]
			if answer.TcID != tc.TcID {
				t.Fatal("mismatched vector IDs")
			}
			t.Run(g.ParameterSet+"/"+strconv.Itoa(tc.TcID), func(t *testing.T) {
				pk, msg, sig, ctx := raw(tc.PK), raw(tc.Message), raw(tc.Signature), raw(tc.Context)
				pub, err := mldsa.NewPublicKey(suite.params, pk)
				if err != nil {
					t.Fatal(err)
				}
				err = mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: string(ctx)})
				if (err == nil) != answer.TestPassed {
					t.Fatalf("expected valid=%t, got %v", answer.TestPassed, err)
				}
				// The chain always uses an empty context. It must agree for
				// empty-context vectors and reject valid foreign contexts.
				if len(ctx) == 0 || answer.TestPassed {
					got := suite.Verify(pk, msg, sig) == nil
					if got != (answer.TestPassed && len(ctx) == 0) {
						t.Fatal("unexpected on-chain context result")
					}
				}
			})
		}
	}
	if len(suites) != 0 {
		t.Fatal("missing parameter sets")
	}
}
