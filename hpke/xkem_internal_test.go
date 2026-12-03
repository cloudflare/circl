package hpke

import (
	"bytes"
	"testing"
)

// TestXKEMUnmarshalPrivateKeyCachesPublicKey checks that a private key returned
// by UnmarshalBinaryPrivateKey already holds its public key, so that its first
// use does not write to it. Unlike TestXKEMConcurrentFirstUse, this does not
// depend on goroutine scheduling.
func TestXKEMUnmarshalPrivateKeyCachesPublicKey(t *testing.T) {
	for _, id := range []KEM{
		KEM_X25519_HKDF_SHA256,
		KEM_X448_HKDF_SHA512,
		KEM_X25519_KYBER768_DRAFT00,
	} {
		scheme := id.Scheme()
		pk, sk, err := scheme.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		skBytes, err := sk.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := scheme.UnmarshalBinaryPrivateKey(skBytes)
		if err != nil {
			t.Fatal(err)
		}

		var xsk *xKEMPrivKey
		switch k := parsed.(type) {
		case *xKEMPrivKey:
			xsk = k
		case *hybridKEMPrivKey:
			xsk = k.privA.(*xKEMPrivKey)
		default:
			t.Fatalf("%s: unexpected private key type %T", scheme.Name(), parsed)
		}
		if xsk.pub == nil {
			t.Fatalf("%s: public key not computed by UnmarshalBinaryPrivateKey", scheme.Name())
		}

		want, err := pk.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		got, err := parsed.Public().MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: wrong public key", scheme.Name())
		}
	}
}
