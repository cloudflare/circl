package xmss

// Winternitz One-Time Signature Plus (WOTS+), w=16, parameterized by n via the
// *params receiver (RFC 8391 section 3). len1 = 2n message chains, len2 = 3
// checksum chains for every SP 800-208 set.

// baseW expands a byte string into outlen base-w (4-bit) digits, most-
// significant nibble first (RFC 8391 Algorithm 1).
func baseW(in []byte, outlen int) []uint8 {
	out := make([]uint8, outlen)
	var total byte
	var bits uint8
	inIdx := 0
	for i := 0; i < outlen; i++ {
		if bits == 0 {
			total = in[inIdx]
			inIdx++
			bits = 8
		}
		bits -= wotsLogW
		out[i] = (total >> bits) & (wotsW - 1)
	}
	return out
}

// chainLengths converts an n-byte message into wotsLen chain lengths,
// message digits followed by the checksum digits (RFC 8391 Algorithm 5/6).
func (p *params) chainLengths(msg []byte) []uint8 {
	len1, len2 := p.len1(), p.len2()
	lengths := make([]uint8, p.wotsLen())
	copy(lengths, baseW(msg, len1))

	var csum uint32
	for i := 0; i < len1; i++ {
		csum += wotsW - 1 - uint32(lengths[i])
	}
	csum <<= (8 - (len2*wotsLogW)%8) % 8
	csumBytes := toByte(uint64(csum), (len2*wotsLogW+7)/8)
	copy(lengths[len1:], baseW(csumBytes, len2))
	return lengths
}

// chain applies f steps times starting at chain position start (RFC 8391
// Algorithm 2). The caller sets the OTS/chain fields of a; chain sets the hash.
func (p *params) chain(in []byte, start, steps uint32, pubSeed []byte, a adrs) []byte {
	out := make([]byte, p.n)
	copy(out, in)
	for i := start; i < start+steps && i < wotsW; i++ {
		a.setHash(i)
		out = p.f(out, pubSeed, a)
	}
	return out
}

// wotsGenSk derives the wotsLen secret chain-starts via SP 800-208 PRF_keygen.
func (p *params) wotsGenSk(skSeed, pubSeed []byte, a adrs) [][]byte {
	a.setHash(0)
	a.setKeyAndMask(0)
	wotsLen := p.wotsLen()
	sk := make([][]byte, wotsLen)
	for i := 0; i < wotsLen; i++ {
		a.setChain(uint32(i))
		sk[i] = p.prfKeyGen(skSeed, pubSeed, a)
	}
	return sk
}

// wotsPkGen computes the wotsLen*n byte WOTS+ public key.
func (p *params) wotsPkGen(skSeed, pubSeed []byte, a adrs) []byte {
	sk := p.wotsGenSk(skSeed, pubSeed, a)
	wotsLen := p.wotsLen()
	pk := make([]byte, wotsLen*p.n)
	for i := 0; i < wotsLen; i++ {
		ca := a
		ca.setChain(uint32(i))
		copy(pk[i*p.n:], p.chain(sk[i], 0, wotsW-1, pubSeed, ca))
	}
	return pk
}

// wotsSign produces a wotsLen*n byte WOTS+ signature of an n-byte message.
func (p *params) wotsSign(msg, skSeed, pubSeed []byte, a adrs) []byte {
	lengths := p.chainLengths(msg)
	sk := p.wotsGenSk(skSeed, pubSeed, a)
	wotsLen := p.wotsLen()
	sig := make([]byte, wotsLen*p.n)
	for i := 0; i < wotsLen; i++ {
		ca := a
		ca.setChain(uint32(i))
		copy(sig[i*p.n:], p.chain(sk[i], 0, uint32(lengths[i]), pubSeed, ca))
	}
	return sig
}

// wotsPkFromSig recovers the WOTS+ public key from a signature and message.
func (p *params) wotsPkFromSig(sig, msg, pubSeed []byte, a adrs) []byte {
	lengths := p.chainLengths(msg)
	wotsLen := p.wotsLen()
	pk := make([]byte, wotsLen*p.n)
	for i := 0; i < wotsLen; i++ {
		ca := a
		ca.setChain(uint32(i))
		start := uint32(lengths[i])
		copy(pk[i*p.n:], p.chain(sig[i*p.n:(i+1)*p.n], start, wotsW-1-start, pubSeed, ca))
	}
	return pk
}
