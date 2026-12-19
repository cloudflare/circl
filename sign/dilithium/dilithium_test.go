package dilithium

import (
	"encoding/hex"
	"testing"

	"github.com/cloudflare/circl/sign/schemes"

	"github.com/cloudflare/circl/internal/sha3"
)

func hexHash(in []byte) string {
	var ret [16]byte
	h := sha3.NewShake256()
	_, _ = h.Write(in[:])
	_, _ = h.Read(ret[:])
	return hex.EncodeToString(ret[:])
}

func TestNewKeyFromSeed(t *testing.T) {
	// Test vectors generated from reference implementation
	for _, tc := range []struct {
		name string
		esk  string
		epk  string
	}{
		{
			"Dilithium2", "afe2e91f5f5899354230744c18410498",
			"7522162619f3329b5312322d3ee45b87",
		},
		{
			"Dilithium3", "8ad3142e08b718b33f7c2668cd9d053c",
			"3562fc184dce1a10aad099051705b5d3",
		},
		{
			"Dilithium5", "3956d812a7961af6e5dad16af15c736c",
			"665388291aa01e12e7f94bdc7769db18",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode := schemes.ByName(tc.name)
			if mode == nil {
				t.Fatal()
			}
			var seed [32]byte
			pk, sk := mode.DeriveKey(seed[:])

			ppk, err := pk.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			psk, err := sk.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}

			pkh := hexHash(ppk)
			skh := hexHash(psk)
			if pkh != tc.epk {
				t.Fatalf("%s expected pk %s, got %s", tc.name, tc.epk, pkh)
			}
			if skh != tc.esk {
				t.Fatalf("%s expected pk %s, got %s", tc.name, tc.esk, skh)
			}
		})
	}
}

func TestUnmarshalInconsistentPrivateKey(t *testing.T) {
	for _, name := range []string{
		"Dilithium2", "Dilithium3", "Dilithium5",
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
	} {
		t.Run(name, func(t *testing.T) {
			scheme := schemes.ByName(name)
			if scheme == nil {
				t.Fatal()
			}
			var seed [32]byte
			_, sk := scheme.DeriveKey(seed[:])
			good, err := sk.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = scheme.UnmarshalBinaryPrivateKey(good); err != nil {
				t.Fatalf("valid key: %v", err)
			}

			// Flip a byte of the stored tr = CRH(pk).
			bad := append([]byte(nil), good...)
			bad[64] ^= 1
			if _, err = scheme.UnmarshalBinaryPrivateKey(bad); err == nil {
				t.Fatal("UnmarshalBinaryPrivateKey accepted an inconsistent key")
			}

			// UnmarshalBinary rejects it too and leaves the receiver as it was.
			u, ok := sk.(interface{ UnmarshalBinary([]byte) error })
			if !ok {
				t.Fatal("no UnmarshalBinary")
			}
			if err = u.UnmarshalBinary(bad); err == nil {
				t.Fatal("UnmarshalBinary accepted an inconsistent key")
			}
			after, err := sk.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(good) {
				t.Fatal("failed UnmarshalBinary modified the key")
			}
		})
	}
}
