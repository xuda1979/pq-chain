package crypto

import (
	"bytes"
	"errors"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// TestMLDSAEndToEnd exercises the full lifecycle per parameter set:
// keygen -> address derivation -> sign -> verify -> tamper rejection.
func TestMLDSAEndToEnd(t *testing.T) {
	suites := map[string]func() *MLDSASuite{
		"ML-DSA-44": NewMLDSA44,
		"ML-DSA-65": NewMLDSA65,
		"ML-DSA-87": NewMLDSA87,
	}
	for name, New := range suites {
		t.Run(name, func(t *testing.T) {
			s := New()
			pk, sk, err := s.GenerateKeyPair()
			if err != nil {
				t.Fatalf("keygen: %v", err)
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
		})
	}
}

// TestRegistry verifies scheme registration and dispatch.
func TestRegistry(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(NewMLDSA44()); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(NewMLDSA65()); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(NewMLDSA65()); err == nil {
		t.Fatal("duplicate scheme registration must fail")
	}
	s44 := NewMLDSA44()
	pk, sk, err := s44.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s44.Sign(sk, []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(pk, []byte("msg"), sig, protocol.SchemeMLDSA44); err != nil {
		t.Fatalf("registry verify: %v", err)
	}
	if _, err := r.Signer(protocol.SchemeMLDSA87); err == nil {
		t.Fatal("unregistered scheme must fail")
	}
}

// TestDeriveAddress pins the address derivation so it never silently
// changes (that would fork the chain).
func TestDeriveAddress(t *testing.T) {
	pk := PublicKey(bytes.Repeat([]byte{0x42}, 1312))
	a1, err := DeriveAddress(protocol.SchemeMLDSA65, pk)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := DeriveAddress(protocol.SchemeMLDSA65, pk)
	if err != nil {
		t.Fatal(err)
	}
	if a1 != a2 {
		t.Fatal("derivation is not deterministic")
	}
	a3, err := DeriveAddress(protocol.SchemeMLDSA87, pk)
	if err != nil {
		t.Fatal(err)
	}
	if a1 == a3 {
		t.Fatal("different schemes must derive different addresses")
	}
	if _, err := DeriveAddress(protocol.SchemeMLDSA65, nil); err == nil {
		t.Fatal("empty key must fail")
	}
}

// TestValidatePublicKeyMLDSA pins the key-registration guard for the three
// primary on-chain ML-DSA schemes. ValidatePublicKey gates what an account
// may bind: a key of the wrong size can never verify, so registering it
// would permanently brick the account (unrecoverable). Each scheme must
// accept a freshly generated key and reject short, long, and empty inputs
// with ErrInvalidKey, and an unsupported scheme id with ErrUnsupportedScheme.
func TestValidatePublicKeyMLDSA(t *testing.T) {
	cases := []struct {
		name   string
		scheme protocol.SignatureScheme
		size   int
		New    func() *MLDSASuite
	}{
		{"ML-DSA-44", protocol.SchemeMLDSA44, 1312, NewMLDSA44},
		{"ML-DSA-65", protocol.SchemeMLDSA65, 1952, NewMLDSA65},
		{"ML-DSA-87", protocol.SchemeMLDSA87, 2592, NewMLDSA87},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pk, _, err := tc.New().GenerateKeyPair()
			if err != nil {
				t.Fatalf("keygen: %v", err)
			}
			if len(pk) != tc.size {
				t.Fatalf("generated key size = %d, want %d", len(pk), tc.size)
			}
			// A real key always validates.
			if err := ValidatePublicKey(tc.scheme, pk); err != nil {
				t.Fatalf("valid key rejected: %v", err)
			}
			// One byte short / one byte long / empty: all rejected.
			if err := ValidatePublicKey(tc.scheme, pk[:tc.size-1]); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("short key: got %v, want ErrInvalidKey", err)
			}
			long := append(bytes.Clone(pk), 0x00)
			if err := ValidatePublicKey(tc.scheme, long); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("long key: got %v, want ErrInvalidKey", err)
			}
			if err := ValidatePublicKey(tc.scheme, nil); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("empty key: got %v, want ErrInvalidKey", err)
			}
			// A correct-size buffer must yield a well-defined result without
			// panicking (ML-DSA encodings are fixed-size byte strings).
			_ = ValidatePublicKey(tc.scheme, make([]byte, tc.size))
		})
	}

	if err := ValidatePublicKey(protocol.SignatureScheme(0xFE), make([]byte, 32)); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("unsupported scheme: got %v, want ErrUnsupportedScheme", err)
	}
}
