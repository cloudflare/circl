package hybrid

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/cloudflare/circl/kem"
)

// Sizes of the TLS key_exchange values and the shared secret, from
// RFC 10024, Section 4.
func TestRFC10024Sizes(t *testing.T) {
	for _, tc := range []struct {
		scheme             kem.Scheme
		pk, ct, sharedSize int
	}{
		{X25519MLKEM768(), 1216, 1120, 64},
		{SecP256r1MLKEM768(), 1249, 1153, 64},
		{SecP384r1MLKEM1024(), 1665, 1665, 80},
	} {
		t.Run(tc.scheme.Name(), func(t *testing.T) {
			if got := tc.scheme.PublicKeySize(); got != tc.pk {
				t.Fatalf("public key size: got %d, want %d", got, tc.pk)
			}
			if got := tc.scheme.CiphertextSize(); got != tc.ct {
				t.Fatalf("ciphertext size: got %d, want %d", got, tc.ct)
			}
			if got := tc.scheme.SharedKeySize(); got != tc.sharedSize {
				t.Fatalf("shared secret size: got %d, want %d", got, tc.sharedSize)
			}
		})
	}
}

// The ciphertexts and shared secrets in testdata/rfc10024_openssl.json were
// produced by OpenSSL 3.5.10, an independent implementation, against public
// keys derived here from the listed seeds.
func TestRFC10024OpenSSLVectors(t *testing.T) {
	buf, err := os.ReadFile("testdata/rfc10024_openssl.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			Scheme       string `json:"scheme"`
			Seed         string `json:"seed"`
			Ciphertext   string `json:"ciphertext"`
			SharedSecret string `json:"sharedSecret"`
		} `json:"vectors"`
	}
	if err = json.Unmarshal(buf, &doc); err != nil {
		t.Fatal(err)
	}
	byName := map[string]kem.Scheme{
		SecP256r1MLKEM768().Name():  SecP256r1MLKEM768(),
		SecP384r1MLKEM1024().Name(): SecP384r1MLKEM1024(),
	}
	if len(doc.Vectors) != len(byName) {
		t.Fatalf("got %d vectors, want %d", len(doc.Vectors), len(byName))
	}
	for _, v := range doc.Vectors {
		t.Run(v.Scheme, func(t *testing.T) {
			sch, ok := byName[v.Scheme]
			if !ok {
				t.Fatalf("unknown scheme %q", v.Scheme)
			}
			_, sk := sch.DeriveKeyPair(mustDecodeString(v.Seed))
			ss, decErr := sch.Decapsulate(sk, mustDecodeString(v.Ciphertext))
			if decErr != nil {
				t.Fatal(decErr)
			}
			if want := mustDecodeString(v.SharedSecret); !bytes.Equal(ss, want) {
				t.Fatalf("shared secret: got %x, want %x", ss, want)
			}
		})
	}
}

// An ECDH share that is not a valid uncompressed point must be rejected
// with an error, in public keys and in ciphertexts, and so must an ML-KEM
// encapsulation key that fails the FIPS 203 modulus check (RFC 10024,
// Section 4.2).
func TestRFC10024InvalidShares(t *testing.T) {
	for _, sch := range []kem.Scheme{SecP256r1MLKEM768(), SecP384r1MLKEM1024()} {
		t.Run(sch.Name(), func(t *testing.T) {
			pk, sk, err := sch.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			ct, _, err := sch.Encapsulate(pk)
			if err != nil {
				t.Fatal(err)
			}
			packed, err := pk.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			// The ECDH share leads both encodings. 0x04 followed by zero
			// coordinates is not a point on the curve.
			shareSize := len(packed) - sch.(*scheme).second.PublicKeySize()
			invalid := append([]byte{0x04}, make([]byte, shareSize-1)...)

			badPk := append([]byte{}, packed...)
			copy(badPk, invalid)
			if _, err = sch.UnmarshalBinaryPublicKey(badPk); err == nil {
				t.Fatal("public key with an invalid ECDH share was accepted")
			}

			badCt := append([]byte{}, ct...)
			copy(badCt, invalid)
			if _, err = sch.Decapsulate(sk, badCt); err == nil {
				t.Fatal("ciphertext with an invalid ECDH share was accepted")
			}

			// Set the first 12-bit coefficient of the ML-KEM encapsulation
			// key to 4095, which is not reduced modulo q = 3329.
			badMLKEM := append([]byte{}, packed...)
			badMLKEM[shareSize] = 0xff
			badMLKEM[shareSize+1] |= 0x0f
			if _, err = sch.UnmarshalBinaryPublicKey(badMLKEM); err == nil {
				t.Fatal("public key with an unreduced ML-KEM coefficient was accepted")
			}
		})
	}
}
