package xmss

import (
	"crypto"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign"
)

// Compile-time interface satisfaction.
var (
	_ sign.Scheme     = (*scheme)(nil)
	_ sign.Scheme     = (*schemeMT)(nil)
	_ sign.PublicKey  = (*PublicKey)(nil)
	_ sign.PublicKey  = (*PublicKeyMT)(nil)
	_ sign.PrivateKey = (*schemePrivKey)(nil)
	_ sign.PrivateKey = (*schemePrivKeyMT)(nil)
)

func mustPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: expected panic, got none", name)
		}
	}()
	f()
}

func TestSchemeNil(t *testing.T) {
	if Scheme(ParamID(0x99999999)) != nil {
		t.Error("Scheme(invalid) should be nil")
	}
	if SchemeMT(ParamID(0x99999999)) != nil {
		t.Error("SchemeMT(invalid) should be nil")
	}
	// XMSS_SHA2_20_256 is a single-tree set, absent from the MT registry.
	if SchemeMT(XMSS_SHA2_20_256) != nil {
		t.Error("SchemeMT(single-tree id) should be nil")
	}
}

func TestSchemeMetadata(t *testing.T) {
	id := XMSS_SHA2_10_256
	s := Scheme(id)
	if s.Name() != id.Name() {
		t.Errorf("Name = %q, want %q", s.Name(), id.Name())
	}
	if s.SupportsContext() {
		t.Error("XMSS must not support context")
	}
	if s.PublicKeySize() != id.PublicKeySize() ||
		s.PrivateKeySize() != id.PrivateKeySize() ||
		s.SignatureSize() != id.SignatureSize() ||
		s.SeedSize() != id.SeedSize() {
		t.Error("scheme size metadata disagrees with the ParamID")
	}
}

// TestSchemeVerifyBridge is the core story: sign through the reuse-safe
// Store-backed Signer, verify through the stateless sign.Scheme.
func TestSchemeVerifyBridge(t *testing.T) {
	id := XMSS_SHA2_10_256
	s := Scheme(id)
	pk, sk, err := GenerateKeyForParam(id, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := NewSigner(sk, NewMemoryStore(0, uint64(1)<<uint(id.Height())))
	msg := []byte("sign stateful, verify via sign.Scheme")
	sig, err := signer.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Verify(pk, msg, sig, nil) {
		t.Error("Scheme.Verify rejected a valid signature")
	}
	bad := append([]byte(nil), sig...)
	bad[len(bad)/2] ^= 0xff
	if s.Verify(pk, msg, bad, nil) {
		t.Error("Scheme.Verify accepted a tampered signature")
	}
	if s.Verify(pk, []byte("different message"), sig, nil) {
		t.Error("Scheme.Verify accepted a wrong-message signature")
	}
}

func TestSchemeMarshalRoundTrip(t *testing.T) {
	id := XMSS_SHA2_10_256
	s := Scheme(id)
	pk, _ := s.DeriveKey(make([]byte, s.SeedSize()))
	b, err := pk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pk2, err := s.UnmarshalBinaryPublicKey(b)
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Equal(pk2) {
		t.Error("public key did not round-trip through the scheme")
	}
}

func TestSchemePanics(t *testing.T) {
	id := XMSS_SHA2_10_256
	s := Scheme(id)
	pk, sk, err := GenerateKeyForParam(id, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "scheme.Sign", func() { s.Sign(&schemePrivKey{sk}, []byte("m"), nil) })
	wrapped := &schemePrivKey{sk}
	mustPanic(t, "privkey.Sign", func() { _, _ = wrapped.Sign(rand.Reader, []byte("m"), crypto.Hash(0)) })

	sig, err := NewSigner(sk, NewMemoryStore(0, uint64(1)<<uint(id.Height()))).Sign([]byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	mustPanic(t, "Verify+context", func() {
		s.Verify(pk, []byte("m"), sig, &sign.SignatureOpts{Context: "x"})
	})
}

func TestSchemeMTBridge(t *testing.T) {
	id := XMSSMT_SHA2_20_2_256
	s := SchemeMT(id)
	pk, sk, err := GenerateKeyMTForParam(id, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := NewSignerMT(sk, NewMemoryStore(0, uint64(1)<<uint(MTHeight(id))))
	msg := []byte("xmssmt bridge")
	sig, err := signer.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Verify(pk, msg, sig, nil) {
		t.Error("SchemeMT.Verify rejected a valid signature")
	}
	bad := append([]byte(nil), sig...)
	bad[len(bad)/2] ^= 0xff
	if s.Verify(pk, msg, bad, nil) {
		t.Error("SchemeMT.Verify accepted a tampered signature")
	}
	mustPanic(t, "schemeMT.Sign", func() { s.Sign(&schemePrivKeyMT{sk}, msg, nil) })
}
