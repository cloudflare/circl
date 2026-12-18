package xmss

import (
	"encoding/hex"
	"os"
	"testing"
)

// XMSS^MT KATs cross-checked against bwesterb/go-xmssmt for three H=20, d=2
// hypertree sets (SHA2/256, SHA2/192, SHAKE256/256). For each, the hypertree
// root and full signatures at seqNo 0 and a deep index (700000) are compared
// byte-for-byte. Our signature is identical to go-xmssmt's marshaled signature
// with the leading 4-byte oid removed — both are seqNo(indexBytes)‖R(n)‖
// [WOTS+‖authPath]×d — so the whole signature is compared, not just a body.
//
// Fixed inputs: pubSeed[i]=i+1 ; skSeed[i]=0x40+i ; skPrf[i]=0x80+i ;
// msg = "CIRCL #513 XMSS^MT SP 800-208 KAT".
func TestMTKATvsGoXmssmt(t *testing.T) {
	msg := []byte("CIRCL #513 XMSS^MT SP 800-208 KAT")
	readHex := func(name string) []byte {
		raw, err := os.ReadFile("testdata/" + name) //nolint:gosec // G304: fixed test vectors
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		b, err := hex.DecodeString(string(raw))
		if err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
		return b
	}

	cases := []struct {
		id  ParamID
		tag string
	}{
		{XMSSMT_SHA2_20_2_256, "sha2_20_2_256"},
		{XMSSMT_SHA2_20_2_192, "sha2_20_2_192"},
		{XMSSMT_SHAKE256_20_2_256, "shake256_20_2_256"},
	}

	for _, c := range cases {
		p := mtParamTable[c.id]
		n := p.n
		pubSeed := make([]byte, n)
		skSeed := make([]byte, n)
		skPrf := make([]byte, n)
		for i := 0; i < n; i++ {
			pubSeed[i] = byte(i + 1)
			skSeed[i] = byte(0x40 + i)
			skPrf[i] = byte(0x80 + i)
		}

		pk, sk, err := GenerateKeyMTFromSeeds(c.id, skSeed, skPrf, pubSeed)
		if err != nil {
			t.Fatalf("%s: generate: %v", c.tag, err)
		}

		wantRoot := readHex("mt_" + c.tag + "_root.hex")
		if !bytesEqualMT(pk.Root, wantRoot) {
			t.Errorf("%s root:\n got %x\nwant %x", c.tag, pk.Root, wantRoot)
		}

		for _, seq := range []uint64{0, 700000} {
			sk.idx = seq
			sig, serr := sk.Sign(msg)
			if serr != nil {
				t.Fatalf("%s sign @%d: %v", c.tag, seq, serr)
			}
			want := readHex(hexNameMT(c.tag, seq))
			if !bytesEqualMT(sig, want) {
				t.Errorf("%s seq %d signature mismatch (len got %d want %d)",
					c.tag, seq, len(sig), len(want))
			}
			if !VerifyMT(pk, msg, sig) {
				t.Errorf("%s seq %d: our signature failed VerifyMT", c.tag, seq)
			}
		}

		// Public-key marshal round-trip.
		blob, _ := pk.MarshalBinary()
		pk2, perr := ParsePublicKeyMT(blob)
		if perr != nil || !bytesEqualMT(pk2.Root, pk.Root) {
			t.Errorf("%s pk round-trip failed: %v", c.tag, perr)
		}
	}
}

func TestMTVerifyRejectsTamper(t *testing.T) {
	id := XMSSMT_SHA2_20_2_256
	p := mtParamTable[id]
	n := p.n
	skSeed := make([]byte, n)
	skPrf := make([]byte, n)
	pubSeed := make([]byte, n)
	for i := 0; i < n; i++ {
		skSeed[i] = byte(i)
		skPrf[i] = byte(0x20 + i)
		pubSeed[i] = byte(0x40 + i)
	}
	pk, sk, _ := GenerateKeyMTFromSeeds(id, skSeed, skPrf, pubSeed)
	sig, _ := sk.Sign([]byte("hello mt"))
	if !VerifyMT(pk, []byte("hello mt"), sig) {
		t.Fatal("valid signature rejected")
	}
	if VerifyMT(pk, []byte("hello MT"), sig) {
		t.Fatal("wrong message accepted")
	}
	bad := append([]byte(nil), sig...)
	bad[len(bad)-1] ^= 0xff
	if VerifyMT(pk, []byte("hello mt"), bad) {
		t.Fatal("tampered signature accepted")
	}
	if VerifyMT(pk, []byte("hello mt"), sig[:len(sig)-1]) {
		t.Fatal("truncated signature accepted")
	}
}

func hexNameMT(tag string, seq uint64) string {
	switch seq {
	case 0:
		return "mt_" + tag + "_sig_0.hex"
	case 700000:
		return "mt_" + tag + "_sig_700000.hex"
	}
	panic("unexpected seq")
}

func bytesEqualMT(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
