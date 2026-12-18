package xmss

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// Known answers captured from the RFC 8391 / SP 800-208 validated
// bwesterb/go-xmssmt implementation for XMSS-SHA2_10_256 (n=32, w=16),
// with pubSeed = 0x00..0x1f, skSeed = 0x40..0x5f, msg = 0x80..0x9f,
// base OTS address {type=OTS, ots=5}. This pins our independent
// implementation to the same wire format as a cross-checked impl.
const (
	katPRF     = "12be55d143be562a5663b629b2c17b3002608854abf4f5f282a5d6dab2c5c19b"
	katSKEL0   = "fb2026d2ad26747e002fd043afc1b55c0ff6a2ac7f3c1c18e689a5473a508ad4"
	katF       = "636bcfcc74d9293339f334b3e75db1dfa182cfea713e3a7549e10dcec476bcbc"
	katH       = "7661cf5b30b58ea833449cafebf1c6ed16c8e34aa288e6b7f51fbd6717829e39"
	katWPKSha  = "d4e6b07f996f2a7fed9d4b35eed8063a2de9b8847486c121b7df3c1488be4e21"
	katWPKfst  = "fd7483fcd828d77ff4e1fab968db3b8fad8dd48e9a3691eb92f22de0eb1b9f69"
	katWSIGSha = "30edc67809d08cf52ba7279efe55108a2a64131be706fd9fde111c06914d2384"
	katWSIGfst = "c081b26f8ae30ebb37ff81990dfbad81bdf318bee11c2fb4dc1b10b7267ed127"
)

func fill(size int, base byte) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = base + byte(i)
	}
	return b
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func shaHex(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

func baseOTS() adrs {
	var a adrs
	a.setType(typeOTS)
	a.setOTS(5)
	return a
}

func eq(t *testing.T, name, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s mismatch:\n got=%s\nwant=%s", name, got, want)
	}
}

func TestPRFKAT(t *testing.T) {
	pubSeed := fill(32, 0x00)
	a := baseOTS()
	a.setChain(0)
	a.setHash(0)
	a.setKeyAndMask(0)
	eq(t, "PRF", hx(std.prf(pubSeed, a)), katPRF)
}

func TestPRFKeyGenKAT(t *testing.T) {
	pubSeed := fill(32, 0x00)
	skSeed := fill(32, 0x40)
	a := baseOTS()
	a.setChain(0)
	a.setHash(0)
	a.setKeyAndMask(0)
	eq(t, "PRFKeyGen", hx(std.prfKeyGen(skSeed, pubSeed, a)), katSKEL0)
}

func TestFKAT(t *testing.T) {
	pubSeed := fill(32, 0x00)
	msg := fill(32, 0x80)
	a := baseOTS()
	a.setChain(0)
	a.setHash(0)
	eq(t, "F", hx(std.f(msg, pubSeed, a)), katF)
}

func TestHKAT(t *testing.T) {
	pubSeed := fill(32, 0x00)
	msg := fill(32, 0x80)
	skSeed := fill(32, 0x40)
	var a adrs
	a.setType(typeHashTree)
	a.setTreeHeight(0)
	a.setTreeIndex(0)
	eq(t, "H", hx(std.h(msg, skSeed, pubSeed, a)), katH)
}

func TestWotsPkGenKAT(t *testing.T) {
	pubSeed := fill(32, 0x00)
	skSeed := fill(32, 0x40)
	pk := std.wotsPkGen(skSeed, pubSeed, baseOTS())
	eq(t, "WPK sha", shaHex(pk), katWPKSha)
	eq(t, "WPK first", hx(pk[:32]), katWPKfst)
}

func TestWotsSignKAT(t *testing.T) {
	pubSeed := fill(32, 0x00)
	skSeed := fill(32, 0x40)
	msg := fill(32, 0x80)
	sig := std.wotsSign(msg, skSeed, pubSeed, baseOTS())
	eq(t, "WSIG sha", shaHex(sig), katWSIGSha)
	eq(t, "WSIG first", hx(sig[:32]), katWSIGfst)
}

func TestWotsRoundTrip(t *testing.T) {
	pubSeed := fill(32, 0x00)
	skSeed := fill(32, 0x40)
	msg := fill(32, 0x80)
	sig := std.wotsSign(msg, skSeed, pubSeed, baseOTS())
	gotPk := std.wotsPkFromSig(sig, msg, pubSeed, baseOTS())
	wantPk := std.wotsPkGen(skSeed, pubSeed, baseOTS())
	eq(t, "pkFromSig==pkGen", shaHex(gotPk), shaHex(wantPk))
	// and it must match the oracle public key too
	eq(t, "pkFromSig==oracle", shaHex(gotPk), katWPKSha)
}
