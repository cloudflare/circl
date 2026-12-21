// Code generated from ntruhps2048677/internal/owcpa.go by gen.go

package internal

// nonZero returns 1 if x != 0 and 0 otherwise, in constant time.
func nonZero(x uint32) uint32 {
	return (x | -x) >> 31
}

// ctEq returns 1 if a == b and 0 otherwise, in constant time.
func ctEq(a, b uint16) uint32 {
	return 1 ^ nonZero(uint32(a^b))
}

// A packed public key or ciphertext is LogQ*PackDeg bits long, which does not
// fill the final byte for some parameter sets. padMask selects the unused
// high bits of that byte.
const (
	usedBitsOfLastByte = (LogQ*PackDeg-1)%8 + 1
	padMask            = (0xff << usedBitsOfLastByte) & 0xff
)

// paddingBits returns the unused high bits of the final byte of the packed
// polynomial in buf: 0 if buf is canonically encoded.
func paddingBits(buf *[PublicKeySize]byte) uint32 {
	return uint32(buf[PublicKeySize-1] & padMask)
}

// owcpaCheckCiphertext returns 0 if the unused bits of the final byte of ct
// are zero, and 1 otherwise.
func owcpaCheckCiphertext(ct *[CiphertextSize]byte) int {
	return int(nonZero(paddingBits(ct)))
}

// owcpaCheckR returns 0 if r has coefficients in {0, 1, q-1} (modulo q) and
// r[N-1] = 0, and 1 otherwise.
func owcpaCheckR(r *Poly) int {
	// A valid r has coefficients in {0,1,q-1} and has r[N-1] = 0.
	// Only the low LogQ bits of each coefficient are inspected, so r only
	// needs to be correct modulo q.
	var t uint32
	for i := range N - 1 {
		c := r[i]
		// 0 iff c is in {-1,0,1,2}
		t |= uint32((c + 1) & (Q - 4))
		// 1 if c = 2, 0 if c is in {-1,0,1}
		t |= uint32((c + 2) & 4)
	}
	// Coefficient N-1 must be zero.
	t |= uint32(r[N-1])

	// Return 0 on success (t=0), 1 on failure.
	return int(nonZero(t))
}

// owcpaCheckM returns 0 if m (with coefficients in {0, 1, 2}) lies in the
// NTRU-HPS message space, and 1 otherwise.
func owcpaCheckM(m *Poly) int {
	// Check that m is in message space, i.e.
	//  (1)  |{i : m[i] = 1}| = |{i : m[i] = 2}|, and
	//  (2)  |{i : m[i] != 0}| = Weight.
	var t uint32
	var ps, ms uint16
	for i := range N {
		ps += m[i] & 1
		ms += m[i] & 2
	}
	// 0 if (1) holds
	t |= uint32(ps ^ (ms >> 1))
	// 0 if (1) and (2) hold
	t |= uint32(ms ^ Weight)

	// Return 0 on success (t=0), 1 on failure.
	return int(nonZero(t))
}

// owcpaKeypair generates an OW-CPA key pair from seed. It returns f and
// fp = f^-1 in S3 form (coefficients in {0, 1, 2}), invh = h^-1 in Sq and
// the public polynomial h in Rq.
func owcpaKeypair(seed *[SampleFgBytes]byte) (f, fp, invh, h Poly) {
	var fq, g, gf, invgf, tmp Poly

	sampleFg(&f, &g, seed)

	s3Inv(&fp, &f)

	// Lift coeffs of f and g from Z_p to Z_q.
	fq = f
	z3ToZq(&fq)
	z3ToZq(&g)

	if HPS {
		// g = 3*g
		for i := range N {
			g[i] = 3 * g[i]
		}
	} else {
		// g = 3*(x-1)*g
		for i := N - 1; i > 0; i-- {
			g[i] = 3 * (g[i-1] - g[i])
		}
		g[0] = -(3 * g[0])
	}

	rqMul(&gf, &g, &fq)

	rqInv(&invgf, &gf)

	rqMul(&tmp, &invgf, &fq)
	sqMul(&invh, &tmp, &fq)

	rqMul(&tmp, &invgf, &g)
	rqMul(&h, &tmp, &g)

	return f, fp, invh, h
}

// owcpaEnc encrypts m with randomness r under the public polynomial h and
// packs the ciphertext into c. r must already be lifted to Zq (z3ToZq) and
// m must be in S3 form; m is lifted internally.
func owcpaEnc(c *[CiphertextSize]byte, r, m, h *Poly) {
	var ct, liftm Poly

	rqMul(&ct, r, h)

	lift(&liftm, m)
	for i := range N {
		ct[i] += liftm[i]
	}

	rqSumZeroToBytes(c[:], &ct)
}

// owcpaDec decrypts ct with sk, writing the packed (r, m) to rm. It returns
// 0 if ct is a valid encryption of (r, m), and 1 otherwise.
func owcpaDec(rm *[OwcpaMsgBytes]byte, ct *[CiphertextSize]byte, sk *PrivateKey) (fail int) {
	var c, cf, mf, m, liftm, b, r Poly

	rqSumZeroFromBytes(&c, ct[:])

	rqMul(&cf, &c, &sk.f)
	rqToS3(&mf, &cf)

	s3Mul(&m, &mf, &sk.fp)
	s3ToBytes(rm[PackTrinaryBytes:], &m)

	// Check that the unused bits of the last byte of the ciphertext are zero.
	fail = owcpaCheckCiphertext(ct)

	// For the IND-CCA2 KEM we must ensure that c = Enc(h, (r,m)).
	// We can avoid re-computing r*h + Lift(m) as long as we check that
	// r (defined as b/h mod (q, Phi_n)) and m are in the message space.
	// (m can take any value in S3 in NTRU-HRSS.)
	if HPS {
		fail |= owcpaCheckM(&m)
	}

	// b = c - Lift(m) mod (q, x^n - 1)
	lift(&liftm, &m)
	for i := range N {
		b[i] = c[i] - liftm[i]
	}

	// r = b / h mod (q, Phi_n)
	sqMul(&r, &b, &sk.invh)

	// Proposition 1 of [Sch18] (https://eprint.iacr.org/2018/1174) shows
	// that re-encryption with (r,m) yields c if and only if fail == 0 after
	// the following call to owcpaCheckR. The procedure given in Fig. 8 of
	// [Sch18] can be skipped because we have c(1) = 0 due to the use of
	// rqSumZero{To,From}Bytes.
	fail |= owcpaCheckR(&r)

	trinaryZqToZ3(&r)
	s3ToBytes(rm[:PackTrinaryBytes], &r)

	return fail
}
