package xmss

import (
	"encoding/hex"
	"os"
	"testing"
)

// Height-16 KAT cross-checked against bwesterb/go-xmssmt for XMSS-SHA2_16_256.
// This proves the hash/WOTS+/L-tree/Merkle pipeline is height-general: the same
// full-tree build and auth-path logic that the h=10 KATs pin produce the exact
// reference root and signatures for a 2^16-leaf tree, at both the first leaf
// (seqNo 0) and a deep interior leaf (seqNo 40000, exercising a full-length
// auth path). The reference vectors in testdata/ were dumped from go-xmssmt via
// Derive() + DangerousSetSeqNo() + Sign().MarshalBinary() for the fixed inputs:
//
//	pubSeed[i]=i+1 ; skSeed[i]=0x40+i ; skPrf[i]=0x80+i
//	msg = "CIRCL #513 XMSS SP 800-208 height-16 KAT"
//
// go-xmssmt's single-tree marshaled signature is oid(4)‖seqNo(4)‖R(n)‖body;
// "body" (= wotsSig ‖ authPath) and R are stored here and compared byte-for-byte
// against our signature's R (sig[4:4+n]) and body (sig[4+n:]).
//
// Skipped under -short: the 2^16-leaf full-tree build takes tens of seconds.
func TestH16KATvsGoXmssmt(t *testing.T) {
	if testing.Short() {
		t.Skip("h=16 full-tree build is slow; skipped under -short")
	}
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

	p := paramTable[XMSS_SHA2_16_256]
	n := p.n
	pubSeed := make([]byte, n)
	skSeed := make([]byte, n)
	skPrf := make([]byte, n)
	for i := 0; i < n; i++ {
		pubSeed[i] = byte(i + 1)
		skSeed[i] = byte(0x40 + i)
		skPrf[i] = byte(0x80 + i)
	}
	msg := []byte("CIRCL #513 XMSS SP 800-208 height-16 KAT")

	pk, sk := generateKeyFromSeeds(p, skSeed, skPrf, pubSeed)

	wantRoot := readHex("testdata_h16_root.hex")
	if !bytesEqual(pk.Root, wantRoot) {
		t.Fatalf("root mismatch:\n got %x\nwant %x", pk.Root, wantRoot)
	}

	for _, seq := range []uint64{0, 40000} {
		sk.idx = seq
		sig, err := sk.Sign(msg)
		if err != nil {
			t.Fatalf("sign @%d: %v", seq, err)
		}
		gotR := sig[4 : 4+n]
		gotBody := sig[4+n:]
		wantR := readHex(hexName("R", seq))
		wantBody := readHex(hexName("body", seq))
		if !bytesEqual(gotR, wantR) {
			t.Errorf("seq %d R mismatch:\n got %x\nwant %x", seq, gotR, wantR)
		}
		if !bytesEqual(gotBody, wantBody) {
			t.Errorf("seq %d body (wotsSig‖authPath) mismatch (len got %d want %d)",
				seq, len(gotBody), len(wantBody))
		}
		// And the signature must verify under the public key.
		if !Verify(pk, msg, sig) {
			t.Errorf("seq %d: our signature failed to verify", seq)
		}
	}
}

func hexName(kind string, seq uint64) string {
	switch seq {
	case 0:
		return "testdata_h16_" + kind + "_0.hex"
	case 40000:
		return "testdata_h16_" + kind + "_40000.hex"
	}
	panic("unexpected seq")
}

func bytesEqual(a, b []byte) bool {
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
