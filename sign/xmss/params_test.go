package xmss

import "testing"

// TestWotsLenTable pins the WOTS+ chain counts for the two security levels so a
// future table edit that breaks len2 is caught (len1=2n, len2=3 for w=16).
func TestWotsLenTable(t *testing.T) {
	cases := []struct {
		n, len1, len2, wotsLen int
	}{
		{32, 64, 3, 67},
		{24, 48, 3, 51},
	}
	for _, c := range cases {
		p := &params{n: c.n, height: 10, alg: hashSHA2}
		if got := p.len1(); got != c.len1 {
			t.Errorf("n=%d len1=%d want %d", c.n, got, c.len1)
		}
		if got := p.len2(); got != c.len2 {
			t.Errorf("n=%d len2=%d want %d", c.n, got, c.len2)
		}
		if got := p.wotsLen(); got != c.wotsLen {
			t.Errorf("n=%d wotsLen=%d want %d", c.n, got, c.wotsLen)
		}
	}
}

// TestParamSetSelfConsistency exercises the generic pipeline end-to-end for the
// four height-10 parameter sets (SHA-256 and SHAKE256, n=32 and n=24). This is
// a SELF-CONSISTENCY check (sign→verify, tamper rejection, serialize round-trip
// with the correct oid), NOT a cross-implementation KAT: only XMSS-SHA2_10_256
// is byte-matched to go-xmssmt elsewhere. The SHAKE256 and n=24 wire outputs
// still need a go-xmssmt KAT before being treated as standardized-correct.
// Height 16/20 sets are intentionally skipped (they need the BDS traversal; the
// full-tree build cannot materialize 2^20 leaves).
func TestParamSetSelfConsistency(t *testing.T) {
	ids := []ParamID{
		XMSS_SHA2_10_256,
		XMSS_SHA2_10_192,
		XMSS_SHAKE256_10_256,
		XMSS_SHAKE256_10_192,
	}
	for _, id := range ids {
		t.Run(idName(id), func(t *testing.T) {
			p := paramTable[id]
			if p.height != 10 {
				t.Skipf("skipping height-%d set (needs BDS traversal)", p.height)
			}
			skSeed := fill(p.n, 0x01)
			skPrf := fill(p.n, 0x02)
			pubSeed := fill(p.n, 0x03)
			pk, sk := generateKeyFromSeeds(p, skSeed, skPrf, pubSeed)
			if len(pk.Root) != p.n || len(pk.PubSeed) != p.n {
				t.Fatalf("root/seed length != n=%d", p.n)
			}

			msg := []byte("parameter-set self-consistency vector")
			sig, err := sk.Sign(msg)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if len(sig) != p.sigSize() {
				t.Fatalf("sig size = %d, want %d", len(sig), p.sigSize())
			}
			if !Verify(pk, msg, sig) {
				t.Fatalf("valid signature rejected")
			}
			if Verify(pk, append([]byte("x"), msg...), sig) {
				t.Fatalf("tampered message accepted")
			}

			// Serialize round-trip must carry this set's oid and still verify.
			enc, err := pk.MarshalBinary()
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if len(enc) != 4+2*p.n {
				t.Fatalf("encoded len = %d, want %d", len(enc), 4+2*p.n)
			}
			pk2, err := ParsePublicKey(enc)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if pk2.p.id != id {
				t.Fatalf("round-tripped oid = %#x, want %#x", pk2.p.id, id)
			}
			if !Verify(pk2, msg, sig) {
				t.Fatalf("verify failed under parsed key")
			}
		})
	}
}

// TestDistinctParamsDiffer confirms the four height-10 sets are genuinely
// distinct: the same seeds must yield different roots across hash/n variants
// (a weak guard against a table entry collapsing to another set).
func TestDistinctParamsDiffer(t *testing.T) {
	roots := map[string]bool{}
	for _, id := range []ParamID{XMSS_SHA2_10_256, XMSS_SHA2_10_192, XMSS_SHAKE256_10_256, XMSS_SHAKE256_10_192} {
		p := paramTable[id]
		pk, _ := generateKeyFromSeeds(p, fill(p.n, 0x07), fill(p.n, 0x08), fill(p.n, 0x09))
		key := hx(pk.Root)
		if roots[key] {
			t.Fatalf("param set %s produced a duplicate root", idName(id))
		}
		roots[key] = true
	}
}

func idName(id ParamID) string {
	switch id {
	case XMSS_SHA2_10_256:
		return "XMSS-SHA2_10_256"
	case XMSS_SHA2_10_192:
		return "XMSS-SHA2_10_192"
	case XMSS_SHAKE256_10_256:
		return "XMSS-SHAKE256_10_256"
	case XMSS_SHAKE256_10_192:
		return "XMSS-SHAKE256_10_192"
	default:
		return "unknown"
	}
}
