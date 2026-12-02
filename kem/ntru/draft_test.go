package ntru

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem"
)

// draftVectorsFile holds the 10 test vectors (2 per parameter set) of
// draft-fluhrer-cfrg-ntru-04 §9, extracted from
//
//	https://www.ietf.org/archive/id/draft-fluhrer-cfrg-ntru-04.txt
//	sha256 200095d473004f01282380f234cb662ca02c476eb3085d606dcfc86e703e4538
//
// with page breaks and the whitespace inside hex blocks removed. Fields are
// hex encoded; set is the package name of the parameter set, and r and m are
// the pack_S3 encodings of R_(shared,3) and M_(shared,3).
const draftVectorsFile = "testdata/draft-fluhrer-cfrg-ntru-04.json.gz"

type draftVector struct {
	Set string        `json:"set"`
	Pk  test.HexBytes `json:"pk"`
	Sk  test.HexBytes `json:"sk"`
	R   test.HexBytes `json:"r"`
	M   test.HexBytes `json:"m"`
	Ct  test.HexBytes `json:"ct"`
	Ss  test.HexBytes `json:"ss"`
}

func TestDraftVectors(t *testing.T) {
	buf, err := test.ReadGzip(draftVectorsFile)
	test.CheckNoErr(t, err, "read draft vectors")
	var vectors []draftVector
	err = json.Unmarshal(buf, &vectors)
	test.CheckNoErr(t, err, "decode draft vectors")

	schemes := map[string]kem.Scheme{}
	counts := map[string]int{}
	for _, s := range allSchemes {
		// The package name is the scheme name in lowercase without dashes.
		pkg := strings.ToLower(strings.ReplaceAll(s.scheme.Name(), "-", ""))
		schemes[pkg] = s.scheme
	}
	for i, v := range vectors {
		scheme, ok := schemes[v.Set]
		if !ok {
			t.Fatalf("vector %d: unknown set %q", i, v.Set)
		}
		counts[v.Set]++
		t.Run(v.Set, func(t *testing.T) {
			testDraftVector(t, scheme, &v)
		})
	}
	for pkg := range schemes {
		if counts[pkg] != 2 {
			t.Errorf("%s: got %d draft vectors, want 2", pkg, counts[pkg])
		}
	}
}

func testDraftVector(t *testing.T, scheme kem.Scheme, v *draftVector) {
	sk, err := scheme.UnmarshalBinaryPrivateKey(v.Sk)
	test.CheckNoErr(t, err, "unmarshal private key")
	psk, err := sk.MarshalBinary()
	test.CheckNoErr(t, err, "marshal private key")
	if !bytes.Equal(psk, v.Sk) {
		t.Fatal("private key does not round-trip")
	}

	ppk, err := sk.Public().MarshalBinary()
	test.CheckNoErr(t, err, "marshal recovered public key")
	if !bytes.Equal(ppk, v.Pk) {
		t.Fatal("public key recovered from private key differs")
	}

	pk, err := scheme.UnmarshalBinaryPublicKey(v.Pk)
	test.CheckNoErr(t, err, "unmarshal public key")
	if !pk.Equal(sk.Public()) {
		t.Fatal("unmarshaled public key differs from recovered public key")
	}

	ss, err := scheme.Decapsulate(sk, v.Ct)
	test.CheckNoErr(t, err, "decapsulate")
	if !bytes.Equal(ss, v.Ss) {
		t.Fatalf("shared secret: got %x, want %x", ss, v.Ss)
	}
}
