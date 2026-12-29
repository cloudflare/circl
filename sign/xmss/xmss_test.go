package xmss

import (
	"bytes"
	"testing"
)

// Oracle values captured from bwesterb/go-xmssmt for XMSS-SHA2_10_256,
// skSeed = 0x40..0x5f, pubSeed = 0x00..0x1f.
const (
	katLeaf3        = "3cc979925393468a141f8511f23fc3497e752c8d6f1b70c712c180460c973b74"
	katRoot         = "191717ec2c24c0fa19a450173b181d104605cd8ba01e73b0ce1c7260c16c9292"
	katAuthPath3Sha = "e78e5509e6aa01ab2d5c8e022290201bfacd159f3802ca1425c1acb516d06caf"
)

func TestLeafKAT(t *testing.T) {
	pubSeed := fill(32, 0x00)
	skSeed := fill(32, 0x40)
	eq(t, "leaf3", hx(std.genLeaf(skSeed, pubSeed, 3)), katLeaf3)
}

func TestRootKAT(t *testing.T) {
	pubSeed := fill(32, 0x00)
	skSeed := fill(32, 0x40)
	levels := std.buildTree(skSeed, pubSeed)
	eq(t, "root", hx(treeRoot(levels)), katRoot)
	ap := std.authPath(levels, 3)
	if len(ap) != std.height*std.n {
		t.Fatalf("authpath len = %d, want %d", len(ap), std.height*std.n)
	}
	eq(t, "authpath3", shaHex(ap), katAuthPath3Sha)
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pubSeed := fill(32, 0x00)
	skSeed := fill(32, 0x40)
	skPrf := fill(32, 0x20)
	pk, sk := GenerateKeyFromSeeds(skSeed, skPrf, pubSeed)
	if !bytes.Equal(sk.Root(), mustHex(katRoot)) {
		t.Fatalf("keygen root mismatch")
	}
	msg := []byte("post-quantum stateful signature test vector")
	sig, err := sk.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != std.sigSize() {
		t.Fatalf("sig size = %d, want %d", len(sig), std.sigSize())
	}
	if !Verify(pk, msg, sig) {
		t.Fatal("valid signature rejected")
	}
	// Tampered message must be rejected.
	if Verify(pk, append([]byte("x"), msg...), sig) {
		t.Fatal("tampered message accepted")
	}
	// Flipped signature byte must be rejected.
	bad := append([]byte(nil), sig...)
	bad[100] ^= 0xff
	if Verify(pk, msg, bad) {
		t.Fatal("tampered signature accepted")
	}
}

func TestMultipleIndices(t *testing.T) {
	pubSeed := fill(32, 0x11)
	skSeed := fill(32, 0x22)
	skPrf := fill(32, 0x33)
	pk, sk := GenerateKeyFromSeeds(skSeed, skPrf, pubSeed)
	for i := 0; i < 8; i++ {
		msg := []byte{byte(i), byte(i * 7)}
		sig, err := sk.Sign(msg)
		if err != nil {
			t.Fatal(err)
		}
		// index must advance and be encoded in the signature
		if got := uint32(sig[0])<<24 | uint32(sig[1])<<16 | uint32(sig[2])<<8 | uint32(sig[3]); got != uint32(i) {
			t.Fatalf("sig idx = %d, want %d", got, i)
		}
		if !Verify(pk, msg, sig) {
			t.Fatalf("sig %d rejected", i)
		}
		// a signature must not verify a different message at this index
		if Verify(pk, []byte("other"), sig) {
			t.Fatalf("sig %d verified wrong message", i)
		}
	}
}

func mustHex(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := 0; i < len(b); i++ {
		var hi, lo byte
		c := s[2*i]
		switch {
		case c >= '0' && c <= '9':
			hi = c - '0'
		case c >= 'a' && c <= 'f':
			hi = c - 'a' + 10
		}
		c = s[2*i+1]
		switch {
		case c >= '0' && c <= '9':
			lo = c - '0'
		case c >= 'a' && c <= 'f':
			lo = c - 'a' + 10
		}
		b[i] = hi<<4 | lo
	}
	return b
}
