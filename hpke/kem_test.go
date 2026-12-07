package hpke_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem"
)

var kemIDs = []hpke.KEM{
	hpke.KEM_P256_HKDF_SHA256,
	hpke.KEM_P384_HKDF_SHA384,
	hpke.KEM_P521_HKDF_SHA512,
	hpke.KEM_X25519_HKDF_SHA256,
	hpke.KEM_X448_HKDF_SHA512,
	hpke.KEM_X25519_KYBER768_DRAFT00,
}

func TestKemKeysExactLength(t *testing.T) {
	for _, kemID := range kemIDs {
		checkExactLengthUnmarshal(t, kemID)
	}
}

func TestKemKeysScheme(t *testing.T) {
	for _, kemID := range kemIDs {
		checkKeysScheme(t, kemID)
	}
}

func genKeyPair(t *testing.T, kemID hpke.KEM) (kem.Scheme, kem.PublicKey, kem.PrivateKey) {
	t.Helper()
	scheme := kemID.Scheme()
	pk, sk, err := scheme.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return scheme, pk, sk
}

func checkExactLengthUnmarshal(t *testing.T, kemID hpke.KEM) {
	scheme, pk, sk := genKeyPair(t, kemID)
	skBytes, err := sk.MarshalBinary()
	test.CheckNoErr(t, err, "marshal private key")
	pkBytes, err := pk.MarshalBinary()
	test.CheckNoErr(t, err, "marshal public key")

	t.Run(fmt.Sprintf("%v/PrivateKey", scheme.Name()), func(t *testing.T) {
		n := scheme.PrivateKeySize()
		buffer := make([]byte, n+1)
		copy(buffer, skBytes)

		_, err := scheme.UnmarshalBinaryPrivateKey(buffer[:n+1])
		test.CheckIsErr(t, err, "oversized private key must fail")

		gotSk, err := scheme.UnmarshalBinaryPrivateKey(buffer[:n])
		test.CheckNoErr(t, err, "exact-size private key must succeed")
		test.CheckOk(sk.Equal(gotSk), "private keys must match", t)
	})

	t.Run(fmt.Sprintf("%v/PublicKey", scheme.Name()), func(t *testing.T) {
		n := scheme.PublicKeySize()
		buffer := make([]byte, n+1)
		copy(buffer, pkBytes)

		_, err := scheme.UnmarshalBinaryPublicKey(buffer[:n+1])
		test.CheckIsErr(t, err, "oversized public key must fail")

		gotPk, err := scheme.UnmarshalBinaryPublicKey(buffer[:n])
		test.CheckNoErr(t, err, "exact-size public key must succeed")
		test.CheckOk(pk.Equal(gotPk), "public keys must match", t)
	})
}

func checkKeysScheme(t *testing.T, kemID hpke.KEM) {
	scheme, pk, sk := genKeyPair(t, kemID)

	t.Run(scheme.Name(), func(t *testing.T) {
		test.CheckOk(sk.Scheme().Name() == scheme.Name(), "private key scheme must match", t)
		test.CheckOk(pk.Scheme().Name() == scheme.Name(), "public key scheme must match", t)
		test.CheckOk(sk.Public().Scheme().Name() == scheme.Name(), "derived public key scheme must match", t)

		skBytes, err := sk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal private key")
		gotSk, err := scheme.UnmarshalBinaryPrivateKey(skBytes)
		test.CheckNoErr(t, err, "unmarshal private key")
		test.CheckOk(gotSk.Scheme().Name() == scheme.Name(), "unmarshaled private key scheme must match", t)

		pkBytes, err := pk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal public key")
		gotPk, err := scheme.UnmarshalBinaryPublicKey(pkBytes)
		test.CheckNoErr(t, err, "unmarshal public key")
		test.CheckOk(gotPk.Scheme().Name() == scheme.Name(), "unmarshaled public key scheme must match", t)
	})
}

func TestKemKeysWrongScheme(t *testing.T) {
	dhKEMs := []hpke.KEM{
		hpke.KEM_P256_HKDF_SHA256,
		hpke.KEM_P384_HKDF_SHA384,
		hpke.KEM_P521_HKDF_SHA512,
		hpke.KEM_X25519_HKDF_SHA256,
		hpke.KEM_X448_HKDF_SHA512,
	}

	for _, idA := range dhKEMs {
		for _, idB := range dhKEMs {
			if idA == idB {
				continue
			}
			checkWrongSchemeKeys(t, idA, idB)
		}
	}
}

func checkWrongSchemeKeys(t *testing.T, idA, idB hpke.KEM) {
	schemeA, pkA, skA := genKeyPair(t, idA)
	schemeB, pkB, skB := genKeyPair(t, idB)
	authA := schemeA.(kem.AuthScheme)

	// calcDH names the key it rejects, except between two NIST curves:
	// there both keys have the KEM's own type and crypto/ecdh reports the
	// curve mismatch instead.
	wantPub, wantPriv := hpke.ErrInvalidKEMPublicKey, hpke.ErrInvalidKEMPrivateKey
	if isShortKEM(idA) && isShortKEM(idB) {
		wantPub, wantPriv = nil, nil
	}

	t.Run(schemeA.Name()+"/"+schemeB.Name(), func(t *testing.T) {
		ct, _, err := schemeA.Encapsulate(pkA)
		test.CheckNoErr(t, err, "encapsulate")

		_, _, err = schemeA.Encapsulate(pkB)
		checkWrongSchemeErr(t, err, wantPub, "encapsulate to a foreign public key must fail")

		_, err = schemeA.Decapsulate(skB, ct)
		checkWrongSchemeErr(t, err, wantPriv, "decapsulate with a foreign private key must fail")

		_, _, err = authA.AuthEncapsulate(pkA, skB)
		checkWrongSchemeErr(t, err, wantPriv, "auth encapsulate with a foreign private key must fail")

		_, err = authA.AuthDecapsulate(skA, ct, pkB)
		checkWrongSchemeErr(t, err, wantPub, "auth decapsulate with a foreign public key must fail")
	})
}

// checkWrongSchemeErr fails if err is nil, or if it is not want. A nil want
// means only that some error is required.
func checkWrongSchemeErr(t *testing.T, err, want error, msg string) {
	t.Helper()
	test.CheckIsErr(t, err, msg)
	if want != nil && !errors.Is(err, want) {
		test.ReportError(t, err, want, msg)
	}
}

func isShortKEM(id hpke.KEM) bool {
	switch id {
	case hpke.KEM_P256_HKDF_SHA256, hpke.KEM_P384_HKDF_SHA384, hpke.KEM_P521_HKDF_SHA512:
		return true
	default:
		return false
	}
}

func TestKemEncapsulateDeterministicallySeedSize(t *testing.T) {
	// kemIDs does not list X-Wing, which also implements EncapsulateDeterministically.
	for _, kemID := range append([]hpke.KEM{hpke.KEM_XWING}, kemIDs...) {
		scheme, pk, sk := genKeyPair(t, kemID)
		n := scheme.EncapsulationSeedSize()

		t.Run(scheme.Name(), func(t *testing.T) {
			for _, size := range []int{0, n - 1, n + 1} {
				seed := make([]byte, size)

				_, _, err := scheme.EncapsulateDeterministically(pk, seed)
				if err != kem.ErrSeedSize {
					t.Fatalf("EncapsulateDeterministically: seed of %v bytes: got %v, want %v", size, err, kem.ErrSeedSize)
				}

				authScheme, ok := scheme.(kem.AuthScheme)
				if !ok || kemID == hpke.KEM_X25519_KYBER768_DRAFT00 {
					continue
				}
				_, _, err = authScheme.AuthEncapsulateDeterministically(pk, sk, seed)
				if err != kem.ErrSeedSize {
					t.Fatalf("AuthEncapsulateDeterministically: seed of %v bytes: got %v, want %v", size, err, kem.ErrSeedSize)
				}
			}
		})
	}
}
