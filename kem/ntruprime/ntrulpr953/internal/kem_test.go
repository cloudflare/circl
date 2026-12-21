// Code generated from sntrup761/internal/kem_test.go by gen.go

package internal

import (
	"testing"

	"github.com/cloudflare/circl/internal/nist"
)

// TestGenerateKeyPairMatchesUnpack checks that GenerateKeyPair, which skips
// validation, returns exactly the decoded state that Unpack accepts and
// produces for the same encodings.
func TestGenerateKeyPairMatchesUnpack(t *testing.T) {
	for i := range 8 {
		var seed [48]byte
		seed[0] = byte(i)
		g := nist.NewDRBG(&seed)
		pk, sk, err := GenerateKeyPair(drbgReader{&g})
		if err != nil {
			t.Fatal(err)
		}

		var sk2 PrivateKey
		if err := sk2.Unpack(&sk.packed); err != nil {
			t.Fatalf("seed %d: Unpack rejected a generated private key: %v", i, err)
		}
		if *sk != sk2 {
			t.Fatalf("seed %d: generated private key differs from Unpack of its encoding", i)
		}
		var pk2 PublicKey
		if err := pk2.Unpack(&pk.packed); err != nil {
			t.Fatalf("seed %d: Unpack rejected a generated public key: %v", i, err)
		}
		if *pk != pk2 {
			t.Fatalf("seed %d: generated public key differs from Unpack of its encoding", i)
		}
	}
}
