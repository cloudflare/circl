package xmss

// Keyed hash functions of RFC 8391 / NIST SP 800-208. Each is domain-separated
// by a toByte(prefix, prefixLen) tag so F, H, H_msg, PRF and PRF_keygen never
// collide. prefixLen is n for the RFC (256-bit) sets and 4 for the SP 800-208
// 192-bit sets; see params.prefixLen().
// The underlying primitive (SHA-256-truncated or SHAKE256) and the output
// length n come from the *params receiver; see params.go. Zero external
// dependencies — only crypto/sha256 and the stdlib crypto/sha3.

// Domain-separation prefixes (RFC 8391 section 5.1, SP 800-208 section 5).
const (
	prefixF         uint64 = 0
	prefixH         uint64 = 1
	prefixHashMsg   uint64 = 2
	prefixPRF       uint64 = 3
	prefixPRFKeyGen uint64 = 4 // SP 800-208 pseudorandom key generation
)

// toByte returns x as an outlen-byte big-endian string (RFC 8391 section 2.4).
func toByte(x uint64, outlen int) []byte {
	b := make([]byte, outlen)
	for i := outlen - 1; i >= 0; i-- {
		b[i] = byte(x)
		x >>= 8
	}
	return b
}

func xorBytes(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// prf = HASH( toByte(3,prefixLen) || key || ADRS ).
func (p *params) prf(key []byte, a adrs) []byte {
	return p.coreHash(toByte(prefixPRF, p.prefixLen()), key, a.bytes())
}

// prfKeyGen = HASH( toByte(4,prefixLen) || skSeed || pubSeed || ADRS ).
// This is the SP 800-208 secret-key derivation (multi-target hardened).
func (p *params) prfKeyGen(skSeed, pubSeed []byte, a adrs) []byte {
	return p.coreHash(toByte(prefixPRFKeyGen, p.prefixLen()), skSeed, pubSeed, a.bytes())
}

// f is the WOTS+ chaining function:
// HASH( toByte(0,n) || KEY || (in XOR BM) ), where
// KEY = PRF(pubSeed, ADRS.keyAndMask=0) and BM = PRF(pubSeed, ADRS.keyAndMask=1).
func (p *params) f(in, pubSeed []byte, a adrs) []byte {
	a0 := a
	a0.setKeyAndMask(0)
	key := p.prf(pubSeed, a0)
	a1 := a
	a1.setKeyAndMask(1)
	bm := p.prf(pubSeed, a1)
	return p.coreHash(toByte(prefixF, p.prefixLen()), key, xorBytes(in, bm))
}

// h is the tree hash (RAND_HASH):
// HASH( toByte(1,n) || KEY || (left XOR BM0) || (right XOR BM1) ).
func (p *params) h(left, right, pubSeed []byte, a adrs) []byte {
	a0 := a
	a0.setKeyAndMask(0)
	key := p.prf(pubSeed, a0)
	a1 := a
	a1.setKeyAndMask(1)
	bm0 := p.prf(pubSeed, a1)
	a2 := a
	a2.setKeyAndMask(2)
	bm1 := p.prf(pubSeed, a2)
	return p.coreHash(toByte(prefixH, p.prefixLen()), key, xorBytes(left, bm0), xorBytes(right, bm1))
}

// hashMsg = HASH( toByte(2,prefixLen) || R || root || toByte(idx,n) || M ).
// The index is always encoded in n bytes (RFC 8391 / SP 800-208); only the
// leading domain-separation prefix uses prefixLen.
func (p *params) hashMsg(r, root []byte, idx uint64, m []byte) []byte {
	return p.coreHash(toByte(prefixHashMsg, p.prefixLen()), r, root, toByte(idx, p.n), m)
}
