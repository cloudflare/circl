package mlkem

import (
	"crypto/mlkem"
	"crypto/subtle"
	"testing"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

// TestStdlibInterop exchanges only encoded public keys and ciphertexts between
// CIRCL and crypto/mlkem. Each implementation generates its own key pair.
func TestStdlibInterop(t *testing.T) {
	t.Run("ML-KEM-768", func(t *testing.T) {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		testStdlibInterop(t, mlkem768.Scheme(), dk.EncapsulationKey().Bytes(),
			dk.Decapsulate, mlkem.NewEncapsulationKey768)
	})
	t.Run("ML-KEM-1024", func(t *testing.T) {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			t.Fatal(err)
		}
		testStdlibInterop(t, mlkem1024.Scheme(), dk.EncapsulationKey().Bytes(),
			dk.Decapsulate, mlkem.NewEncapsulationKey1024)
	})
}

func testStdlibInterop[K interface {
	Encapsulate() (sharedKey, ciphertext []byte)
}](
	t *testing.T, scheme kem.Scheme, stdPublic []byte,
	stdDecapsulate func([]byte) ([]byte, error), stdParse func([]byte) (K, error),
) {
	t.Helper()
	t.Run("CIRCLToGo", func(t *testing.T) {
		pk, err := scheme.UnmarshalBinaryPublicKey(stdPublic)
		if err != nil {
			t.Fatal(err)
		}
		ct, want, err := scheme.Encapsulate(pk)
		if err != nil {
			t.Fatal(err)
		}
		got, err := stdDecapsulate(ct)
		if err != nil {
			t.Fatal(err)
		}
		if subtle.ConstantTimeCompare(got, want) != 1 {
			t.Fatal("shared keys differ")
		}
	})

	t.Run("GoToCIRCL", func(t *testing.T) {
		pk, sk, err := scheme.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := pk.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		ek, err := stdParse(encoded)
		if err != nil {
			t.Fatal(err)
		}
		want, ct := ek.Encapsulate()
		got, err := scheme.Decapsulate(sk, ct)
		if err != nil {
			t.Fatal(err)
		}
		if subtle.ConstantTimeCompare(got, want) != 1 {
			t.Fatal("shared keys differ")
		}
	})
}
