// Code generated from ntruhps2048677/internal/draft_test.go by gen.go

package internal

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/internal/test"
)

// TestDraftVectors checks owcpaEnc against the R_(shared,3) and
// M_(shared,3) values of the draft-fluhrer-cfrg-ntru-04 §9 test vectors for
// this parameter set (see kem/ntru/draft_test.go for the file's provenance).
func TestDraftVectors(t *testing.T) {
	buf, err := test.ReadGzip("../../testdata/draft-fluhrer-cfrg-ntru-04.json.gz")
	test.CheckNoErr(t, err, "read draft vectors")
	var vectors []struct {
		Set string        `json:"set"`
		Pk  test.HexBytes `json:"pk"`
		R   test.HexBytes `json:"r"`
		M   test.HexBytes `json:"m"`
		Ct  test.HexBytes `json:"ct"`
		Ss  test.HexBytes `json:"ss"`
	}
	err = json.Unmarshal(buf, &vectors)
	test.CheckNoErr(t, err, "decode draft vectors")

	n := 0
	for i, v := range vectors {
		if v.Set != Name {
			continue
		}
		n++
		if len(v.Pk) != PublicKeySize || len(v.Ct) != CiphertextSize ||
			len(v.R) != PackTrinaryBytes || len(v.M) != PackTrinaryBytes ||
			len(v.Ss) != 32 {
			t.Fatalf("vector %d: unexpected field lengths", i)
		}

		var pk PublicKey
		if err = pk.Unpack((*[PublicKeySize]byte)(v.Pk)); err != nil {
			t.Fatalf("vector %d: unpack public key: %v", i, err)
		}

		var r, m Poly
		s3FromBytes(&r, v.R)
		s3FromBytes(&m, v.M)

		var packed [PackTrinaryBytes]byte
		s3ToBytes(packed[:], &r)
		if !bytes.Equal(packed[:], v.R) {
			t.Fatalf("vector %d: r does not round-trip through S3 packing", i)
		}
		s3ToBytes(packed[:], &m)
		if !bytes.Equal(packed[:], v.M) {
			t.Fatalf("vector %d: m does not round-trip through S3 packing", i)
		}

		z3ToZq(&r)
		var ct [CiphertextSize]byte
		owcpaEnc(&ct, &r, &m, &pk.h)
		if !bytes.Equal(ct[:], v.Ct) {
			t.Fatalf("vector %d: ciphertext mismatch", i)
		}

		var rm [OwcpaMsgBytes]byte
		copy(rm[:], v.R)
		copy(rm[PackTrinaryBytes:], v.M)
		if ss := sha3.Sum256(rm[:]); !bytes.Equal(ss[:], v.Ss) {
			t.Fatalf("vector %d: shared secret mismatch", i)
		}
	}
	if n != 2 {
		t.Fatalf("got %d draft vectors for %s, want 2", n, Name)
	}
}
