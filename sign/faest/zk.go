package faest

// This file implements the zero-knowledge proof of FAEST (specification
// v3.0, Section 7): the signer proves that it knows a key k such that the
// one-way function maps (k, x) to y, without revealing k.
//
// The proof system is QuickSilver. Every bit of the witness is committed
// with a VOLE correlation: the signer holds the polynomial v + w*X and the
// verifier holds its value q = v + w*Δ at a secret point Δ. More generally
// a commitment of degree d to a value is a polynomial of degree d whose top
// coefficient is the value, held by the signer, and its evaluation at Δ,
// held by the verifier. Commitments can be added and multiplied: the signer
// adds or multiplies the polynomials, the verifier the evaluations.
//
// The AES circuit is turned into constraints: commitments to values that are
// zero when the witness is right. The signer then knows polynomials of
// degree below the nominal degree dZK, and reveals a random linear
// combination of them, masked by a commitment to a random value. The
// verifier checks that it agrees with the same combination of its own
// evaluations. A wrong witness leaves a non-zero top coefficient, and the
// signer would have to guess Δ to pass.
//
// The witness holds the key and the output of every S-box of the key
// schedule (Section 7.6). For the encryption it only holds the state of
// every second round: from one committed state the circuit is evaluated one
// round forward and from the next one round backward, and the two must meet
// at the inputs of the S-boxes in between. Inverting in GF(2^8) is raising to
// the power 254, a product of seven conjugates x^2, x^4, ..., x^128, each of
// which is linear in the bits of x. This is what makes the constraints of
// degree seven.

// com is a VOLE commitment. For the signer it is the polynomial
// c[0] + c[1]*X + ... + c[deg]*X^deg, whose top coefficient is the committed
// value. For the verifier it is the evaluation of that polynomial at Δ,
// stored in c[0].
type com struct {
	c   [dZK + 1]gf
	deg int
}

// zkCtx evaluates the constraints, for the signer or for the verifier, and
// hashes them as they come with the universal hash ZKHash (Figure 4.4).
type zkCtx struct {
	p        *params
	f        *field
	verifier bool
	delta    [dZK + 1]gf // powers of Δ; only known to the verifier

	zeta [9]gf // coefficients of the affine layer of the S-box
	nu   [2]gf // images of the bytes 0x02 and 0x03

	// State of ZKHash. The signer hashes the dZK vectors of coefficients of
	// the constraints, the verifier the single vector of evaluations.
	sd     []byte
	s      gf
	t      uint64
	h0, h1 [dZK]gf
}

// newZK starts a proof with the seed chall2 for the hash. Δ is nil for the
// signer.
func (p *params) newZK(chall2 []byte, delta *gf) *zkCtx {
	n := p.lambdaBytes()
	z := &zkCtx{p: p, f: p.f, sd: chall2}
	z.s = p.f.load(chall2[2*n:])
	z.t = loadUint64(chall2[3*n:])
	if delta != nil {
		z.verifier = true
		z.delta[0] = gf{1}
		for i := 1; i <= dZK; i++ {
			p.f.mul(&z.delta[i], &z.delta[i-1], delta)
		}
	}
	// The affine layer of the S-box is linear over GF(2) but not over
	// GF(2^8). It is a combination of the conjugates of its input, with
	// these coefficients (Section 7.5).
	for i, chi := range [9]byte{0x05, 0x09, 0xf9, 0x25, 0xf4, 0x01, 0xb5, 0x8f, 0x63} {
		z.zeta[i] = p.f.byteCombineBits(chi)
	}
	z.nu = [2]gf{p.f.byteCombineBits(2), p.f.byteCombineBits(3)}
	return z
}

func loadUint64(b []byte) uint64 {
	var x uint64
	for i := 0; i < 8; i++ {
		x |= uint64(b[i]) << (8 * i)
	}
	return x
}

// add returns a commitment to the sum of the values of a and b. The one of
// lower degree is first multiplied by a power of X, so that the value stays
// in the top coefficient.
func (z *zkCtx) add(a, b *com) (r com) {
	if a.deg < b.deg {
		a, b = b, a
	}
	r = *a
	shift := a.deg - b.deg
	if !z.verifier {
		for i := 0; i <= b.deg; i++ {
			gfAdd(&r.c[i+shift], &r.c[i+shift], &b.c[i])
		}
		return r
	}
	t := b.c[0]
	if shift > 0 {
		z.f.mul(&t, &t, &z.delta[shift])
	}
	gfAdd(&r.c[0], &r.c[0], &t)
	return r
}

// addConst adds the public constant c to the value of a.
func (z *zkCtx) addConst(a *com, c *gf) {
	if !z.verifier {
		gfAdd(&a.c[a.deg], &a.c[a.deg], c)
		return
	}
	var t gf
	z.f.mul(&t, c, &z.delta[a.deg])
	gfAdd(&a.c[0], &a.c[0], &t)
}

// mul returns a commitment to the product of the values of a and b.
func (z *zkCtx) mul(a, b *com) (r com) {
	r.deg = a.deg + b.deg
	if z.verifier {
		z.f.mul(&r.c[0], &a.c[0], &b.c[0])
		return r
	}
	var t gf
	for i := 0; i <= a.deg; i++ {
		for j := 0; j <= b.deg; j++ {
			z.f.mul(&t, &a.c[i], &b.c[j])
			gfAdd(&r.c[i+j], &r.c[i+j], &t)
		}
	}
	return r
}

// scale returns a commitment to the value of a times the public constant c.
func (z *zkCtx) scale(a *com, c *gf) (r com) {
	r.deg = a.deg
	n := a.deg
	if z.verifier {
		n = 0
	}
	for i := 0; i <= n; i++ {
		z.f.mul(&r.c[i], &a.c[i], c)
	}
	return r
}

// constBit returns a commitment of degree one to a public bit
// (ConstantToVOLE, Figure 7.3).
func (z *zkCtx) constBit(bit byte) (r com) {
	r.deg = 1
	if z.verifier {
		r.c[0] = gfMulBit(&z.delta[1], uint64(bit&1))
	} else {
		r.c[1][0] = uint64(bit & 1)
	}
	return r
}

// constBits returns commitments to the first n bits of b.
func (z *zkCtx) constBits(b []byte, n int) []com {
	out := make([]com, n)
	for i := range out {
		out[i] = z.constBit(b[i/8] >> (i % 8))
	}
	return out
}

// constrain adds to the hash a commitment whose value must be zero. It is
// lifted to degree dZK by multiplying it by a power of X (DegLift).
func (z *zkCtx) constrain(c *com) {
	shift := dZK - c.deg
	n := dZK
	if z.verifier {
		n = 1
	}
	for j := 0; j < n; j++ {
		z.f.mul(&z.h0[j], &z.h0[j], &z.s)
		z.f.mul64(&z.h1[j], &z.h1[j], z.t)
	}
	if z.verifier {
		v := c.c[0]
		if shift > 0 {
			z.f.mul(&v, &v, &z.delta[shift])
		}
		gfAdd(&z.h0[0], &z.h0[0], &v)
		gfAdd(&z.h1[0], &z.h1[0], &v)
		return
	}
	for j := shift; j < dZK; j++ {
		gfAdd(&z.h0[j], &z.h0[j], &c.c[j-shift])
		gfAdd(&z.h1[j], &z.h1[j], &c.c[j-shift])
	}
}

// finish returns the hash of each vector of constraints together with the
// corresponding mask.
func (z *zkCtx) finish(masks []gf) []gf {
	n := z.p.lambdaBytes()
	r0, r1 := z.f.load(z.sd), z.f.load(z.sd[n:])
	out := make([]gf, len(masks))
	var t gf
	for j := range masks {
		z.f.mul(&out[j], &r0, &z.h0[j])
		z.f.mul(&t, &r1, &z.h1[j])
		gfAdd(&out[j], &out[j], &t)
		gfAdd(&out[j], &out[j], &masks[j])
	}
	return out
}

// combineBits returns the commitment x[0] + x[1]*k[0] + ... + x[7]*k[6],
// where x are commitments of degree one to the bits of a byte and k are
// public constants.
//
// The verifier's evaluations and the signer's tags are field elements, and
// each costs a multiplication. The signer's top coefficients are the bits
// themselves, so their products with the constants are selected by a mask.
func (z *zkCtx) combineBits(x []com, k *[7]gf) (r com) {
	r.deg = 1
	r.c[0] = x[0].c[0]
	var t gf
	for i := 1; i < 8; i++ {
		z.f.mul(&t, &x[i].c[0], &k[i-1])
		gfAdd(&r.c[0], &r.c[0], &t)
	}
	if z.verifier {
		return r
	}
	r.c[1] = x[0].c[1]
	for i := 1; i < 8; i++ {
		t = gfMulBit(&k[i-1], x[i].c[1][0])
		gfAdd(&r.c[1], &r.c[1], &t)
	}
	return r
}

// byteCombine lifts commitments to the eight bits of a byte to a commitment
// to its image in GF(2^λ) (Figure 7.4).
func (z *zkCtx) byteCombine(x []com) com {
	return z.combineBits(x, &z.f.alpha)
}

// byteCombineSqr lifts commitments to the eight bits of a byte to a
// commitment to the image of its square (Figure 7.5).
func (z *zkCtx) byteCombineSqr(x []com) com {
	return z.combineBits(x, &z.f.conj[1])
}

// conjugates maps commitments to the bits of a byte x to commitments to its
// conjugates x, x^2, x^4, ..., x^128 (Figure 7.5). Squaring is linear over
// GF(2), so the j-th conjugate is the combination of the same bits with the
// constants α^(i·2^j). The specification squares the bits j times and
// combines them with the powers of α, which gives the same value.
func (z *zkCtx) conjugates(x []com) (y [8]com) {
	for j := range y {
		y[j] = z.combineBits(x, &z.f.conj[j])
	}
	return y
}

// sboxEval maps commitments to the bits of a state to commitments of degree
// seven to the outputs of its S-boxes (Figure 7.7).
//
// With c_i = x^(2^i), the inverse of x is the product of c_1, ..., c_7, and
// its i-th conjugate is the product of all c_k but c_i. The S-box is the sum
// of the conjugates of the inverse weighted by zeta, plus a constant. The
// products are shared between the terms by splitting them in halves.
func (z *zkCtx) sboxEval(stateBits []com) []com {
	out := make([]com, len(stateBits)/8)
	for j := range out {
		c := z.conjugates(stateBits[8*j : 8*j+8])
		var p1, f1 [4]com
		for i := 0; i < 4; i++ {
			p1[i] = z.mul(&c[2*i], &c[2*i+1])
			a, b := z.scale(&c[2*i+1], &z.zeta[2*i]), z.scale(&c[2*i], &z.zeta[2*i+1])
			f1[i] = z.add(&a, &b)
		}
		var p2, f2 [2]com
		for i := 0; i < 2; i++ {
			p2[i] = z.mul(&p1[2*i], &p1[2*i+1])
			a, b := z.mul(&f1[2*i], &p1[2*i+1]), z.mul(&f1[2*i+1], &p1[2*i])
			f2[i] = z.add(&a, &b)
		}
		a, b := z.mul(&f2[0], &p2[1]), z.mul(&f2[1], &p2[0])
		out[j] = z.add(&a, &b)
		z.addConst(&out[j], &z.zeta[8])
	}
	return out
}

// inverseAffine applies the inverse of the affine layer of the S-box to
// commitments to the bits of n bytes (Figure 7.6).
func (z *zkCtx) inverseAffine(x []com) []com {
	one := gf{1}
	y := make([]com, len(x))
	for i := 0; i < len(x); i += 8 {
		for j := 0; j < 8; j++ {
			t := z.add(&x[i+(j+7)%8], &x[i+(j+5)%8])
			y[i+j] = z.add(&t, &x[i+(j+2)%8])
			if j == 0 || j == 2 {
				z.addConst(&y[i+j], &one)
			}
		}
	}
	return y
}

// inverseSboxEval maps commitments to the bits of the outputs of S-boxes to
// commitments of degree seven to their inputs (Figure 7.7): the inverse in
// GF(2^8) is the product of the seven conjugates other than the identity.
func (z *zkCtx) inverseSboxEval(stateBits []com) []com {
	s := z.inverseAffine(stateBits)
	out := make([]com, len(stateBits)/8)
	for j := range out {
		c := z.conjugates(s[8*j : 8*j+8])
		out[j] = c[1]
		for i := 2; i < 8; i++ {
			out[j] = z.mul(&out[j], &c[i])
		}
	}
	return out
}

// shiftRowsBytes applies ShiftRows to commitments to the bytes of a state
// (Figure 7.10).
func (z *zkCtx) shiftRowsBytes(s []com) []com {
	nst := len(s) / 4
	out := make([]com, len(s))
	for r := 0; r < 4; r++ {
		for c := 0; c < nst; c++ {
			out[4*c+r] = s[4*((c+shiftRowsOffset(nst, r))%nst)+r]
		}
	}
	return out
}

// inverseShiftRowsBits applies the inverse of ShiftRows to commitments to
// the bits of a state (Figure 7.11).
func (z *zkCtx) inverseShiftRowsBits(s []com) []com {
	nst := len(s) / 32
	out := make([]com, len(s))
	for r := 0; r < 4; r++ {
		for c := 0; c < nst; c++ {
			i := 4*((c+nst-shiftRowsOffset(nst, r))%nst) + r
			copy(out[8*(4*c+r):8*(4*c+r)+8], s[8*i:8*i+8])
		}
	}
	return out
}

// mixColumnsBytes applies MixColumns to commitments to the bytes of a state
// (Figure 7.8).
func (z *zkCtx) mixColumnsBytes(x []com) []com {
	y := make([]com, len(x))
	for c := 0; c < len(x); c += 4 {
		for r := 0; r < 4; r++ {
			a := z.scale(&x[c+r], &z.nu[0])
			b := z.scale(&x[c+(r+1)%4], &z.nu[1])
			t := z.add(&a, &b)
			t = z.add(&t, &x[c+(r+2)%4])
			y[c+r] = z.add(&t, &x[c+(r+3)%4])
		}
	}
	return y
}

// mixColumnsBits applies MixColumns to commitments to the bits of a state
// (Figure 7.9).
func (z *zkCtx) mixColumnsBits(s []com) []com {
	out := make([]com, len(s))
	for c := 0; c < len(s); c += 32 {
		// b[r] is the byte a[r] times the generator of GF(2^8).
		var a, b [4][]com
		for r := 0; r < 4; r++ {
			a[r] = s[c+8*r : c+8*r+8]
			x := a[r]
			b[r] = []com{
				x[7], z.add(&x[0], &x[7]), x[1], z.add(&x[2], &x[7]),
				z.add(&x[3], &x[7]), x[4], x[5], x[6],
			}
		}
		for r := 0; r < 4; r++ {
			for i := 0; i < 8; i++ {
				t := z.add(&b[r][i], &b[(r+1)%4][i])
				t = z.add(&t, &a[(r+1)%4][i])
				t = z.add(&t, &a[(r+2)%4][i])
				out[c+8*r+i] = z.add(&t, &a[(r+3)%4][i])
			}
		}
	}
	return out
}

// addBits adds two lists of commitments entry by entry (AddRoundKey, Figure
// 7.12).
func (z *zkCtx) addBits(a, b []com) []com {
	out := make([]com, len(a))
	for i := range out {
		out[i] = z.add(&a[i], &b[i])
	}
	return out
}

// addRoundKeyBytes adds commitments to the bits of a round key to
// commitments to the bytes of a state (Figure 7.12).
func (z *zkCtx) addRoundKeyBytes(s, k []com) []com {
	out := make([]com, len(s))
	for i := range out {
		b := z.byteCombine(k[8*i : 8*i+8])
		out[i] = z.add(&s[i], &b)
	}
	return out
}

// keyExpForward derives commitments to the bits of the round keys from the
// commitments to the witness (Figure 7.14). The words that come out of
// SubWord are in the witness; the others are sums of previous words.
func (z *zkCtx) keyExpForward(w []com) []com {
	p := z.p
	y := make([]com, 32*4*(p.rounds+1))
	copy(y, w[:p.lambda])
	iwd := p.lambda
	for j := p.nk; j < 4*(p.rounds+1); j++ {
		if j%p.nk == 0 || (p.nk > 6 && j%p.nk == 4) {
			copy(y[32*j:32*j+32], w[iwd:iwd+32])
			iwd += 32
		} else {
			copy(y[32*j:32*j+32], z.addBits(y[32*(j-p.nk):32*(j-p.nk)+32], y[32*(j-1):32*j]))
		}
	}
	return y
}

// keyExpBackward derives commitments to the bits of the inverses computed by
// the S-boxes of the key schedule (Figure 7.15): from each word that comes
// out of SubWord it removes the word and the round constant that were added
// to it, and then the affine layer of the S-box.
func (z *zkCtx) keyExpBackward(x, key []com) []com {
	p := z.p
	one := gf{1}
	y := make([]com, 8*p.ske)
	iwd := 0
	rconEvery := 4
	if p.lambda == 256 {
		rconEvery = 8
	}
	rcon := byte(1)
	for j := 0; j < p.ske; j++ {
		xt := z.addBits(x[8*j:8*j+8], key[iwd+8*(j%4):iwd+8*(j%4)+8])
		if j%rconEvery == 0 {
			for i := 0; i < 8; i++ {
				if rcon>>i&1 == 1 {
					z.addConst(&xt[i], &one)
				}
			}
			rcon = xtime(rcon)
		}
		copy(y[8*j:], z.inverseAffine(xt))
		if j%4 == 3 {
			if p.lambda == 192 {
				iwd += 192
			} else {
				iwd += 128
			}
		}
	}
	return y
}

// keyExpConstraints adds the constraints of the key schedule and returns
// commitments to the bits of the round keys (Figure 7.16). For every S-box
// with input k and inverse w it checks that k^2*w = k and k*w^2 = w, which
// holds exactly when w is the inverse of k, or both are zero.
func (z *zkCtx) keyExpConstraints(w []com) []com {
	p := z.p
	k := z.keyExpForward(w)
	wb := z.keyExpBackward(w[p.lambda:], k)
	iwd := 32 * (p.nk - 1)
	rotWord := true
	for j := 0; j < p.ske/4; j++ {
		var kh, ksq, wh, wsq [4]com
		for r := 0; r < 4; r++ {
			rp := r
			if rotWord {
				rp = (r + 3) % 4
			}
			kb, wbits := k[iwd+8*r:iwd+8*r+8], wb[32*j+8*r:32*j+8*r+8]
			kh[rp] = z.byteCombine(kb)
			ksq[rp] = z.byteCombineSqr(kb)
			wh[r] = z.byteCombine(wbits)
			wsq[r] = z.byteCombineSqr(wbits)
		}
		if p.lambda == 256 {
			rotWord = !rotWord
		}
		for r := 0; r < 4; r++ {
			c := z.mul(&ksq[r], &wh[r])
			c = z.add(&c, &kh[r])
			z.constrain(&c)
			c = z.mul(&kh[r], &wsq[r])
			c = z.add(&c, &wh[r])
			z.constrain(&c)
		}
		if p.lambda == 192 {
			iwd += 192
		} else {
			iwd += 128
		}
	}
	return k
}

// encConstraints adds the constraints of one encryption (Figure 7.17). in
// and out are commitments to the bits of the input and of the output, w to
// the bits of the states saved in the witness and k to the bits of the round
// keys.
func (z *zkCtx) encConstraints(in, out, w, k []com) {
	p := z.p
	nb := 32 * p.nst // bits in a state
	state := z.addBits(in, k[:nb])
	for r := 0; r < p.rounds/2; r++ {
		// One round forward from the committed state, up to the inputs of
		// the S-boxes of the next round.
		st := z.sboxEval(state)
		st = z.shiftRowsBytes(st)
		st = z.mixColumnsBytes(st)
		st = z.addRoundKeyBytes(st, k[(2*r+1)*nb:(2*r+2)*nb])

		// One round backward from the next committed state, or from the
		// output, to the same place.
		var next []com
		if r == p.rounds/2-1 {
			next = z.addBits(out, k[p.rounds*nb:(p.rounds+1)*nb])
		} else {
			next = w[r*nb : (r+1)*nb]
		}
		back := z.inverseSboxEval(z.inverseShiftRowsBits(next))
		for i := range st {
			c := z.add(&back[i], &st[i])
			z.constrain(&c)
		}

		if r != p.rounds/2-1 {
			state = z.addBits(z.mixColumnsBits(next), k[(2*r+2)*nb:(2*r+3)*nb])
		}
	}
}

// owfConstraints adds the constraints that the witness is made of bits and
// maps the public input x to the public output y (Figures 7.18 and 7.19).
func (z *zkCtx) owfConstraints(w []com, x, y []byte) {
	p := z.p
	one := z.constBit(1)

	// Every committed value is a bit: w*(1-w) = 0. The CRT-based
	// commitments do not ensure this by themselves.
	for i := range w {
		var c com
		if z.verifier {
			t := z.add(&one, &w[i])
			c = z.mul(&w[i], &t)
		} else {
			// The signer holds w = v + b*X with b a bit, so the product
			// (v + b*X)*(v + (b+1)*X) is v^2 + v*X: the general
			// multiplication would compute the same with four products.
			c.deg = 2
			z.f.sqr(&c.c[0], &w[i].c[0])
			c.c[1] = w[i].c[0]
		}
		z.constrain(&c)
	}

	// The two low bits of the key are not both one. Key generation ensures
	// this; it halves the number of keys, which the security proof uses.
	c := z.mul(&w[0], &w[1])
	z.constrain(&c)

	nb := 32 * p.nst
	var in, k []com
	out := make([][]com, p.beta)
	if p.em {
		// The public input is the cipher key and the secret is the block:
		// y = E_x(k) + k.
		rk := keyExpansion(x, p.nk, p.nst, p.rounds)
		k = z.constBits(rk, len(rk)*8)
		in = w[:p.lambda]
		out[0] = z.addBits(w[:p.lambda], z.constBits(y, nb))
	} else {
		in = z.constBits(x, nb)
		for b := range out {
			out[b] = z.constBits(y[b*nb/8:], nb)
		}
		k = z.keyExpConstraints(w[:p.lke])
	}
	for b := 0; b < p.beta; b++ {
		if b == 1 {
			// The second block is x with its first bit flipped.
			in = append([]com(nil), in...)
			in[0] = z.add(&in[0], &one)
		}
		z.encConstraints(in, out[b], w[p.lke+b*p.lenc:p.lke+(b+1)*p.lenc], k)
	}
}

// owfProve returns the signer's answers a_0, ..., a_(dZK-1) to the
// challenge chall2 (Figure 7.19). w is the witness, v the tags of its bits,
// and (uBar, vBar) the first dZK-1 mask correlations.
func (p *params) owfProve(w []byte, v []gf, uBar, vBar []gf, x, y, chall2 []byte) []gf {
	z := p.newZK(chall2, nil)
	wc := make([]com, p.l)
	for i := range wc {
		wc[i].deg = 1
		wc[i].c[0] = v[i]
		wc[i].c[1][0] = uint64(w[i/8] >> (i % 8) & 1)
	}
	z.owfConstraints(wc, x, y)
	clear(wc)

	// The masks hide the coefficients: they are those of the polynomial
	// sum of (vBar[j] + uBar[j]*X)*X^j.
	masks := make([]gf, dZK)
	masks[0] = vBar[0]
	for j := 1; j < dZK-1; j++ {
		gfAdd(&masks[j], &uBar[j-1], &vBar[j])
	}
	masks[dZK-1] = uBar[dZK-2]
	a := z.finish(masks)
	clear(masks)
	clear(z.h0[:])
	clear(z.h1[:])
	return a
}

// owfVerify returns the value that the signer's answer a_0 must have for
// the proof to be valid, given its other answers a[1..dZK) (Figure 7.19).
// d is the masked witness, q the keys of its bits and qBar the keys of the
// first dZK-1 mask correlations.
func (p *params) owfVerify(d []byte, q []gf, qBar []gf, x, y, chall2 []byte, delta *gf, a []gf) gf {
	z := p.newZK(chall2, delta)
	wc := make([]com, p.l)
	for i := range wc {
		// q = v + u*Δ and d = w + u, so q + d*Δ = v + w*Δ.
		wc[i].deg = 1
		t := gfMulBit(delta, uint64(d[i/8]>>(i%8)&1))
		gfAdd(&wc[i].c[0], &q[i], &t)
	}
	z.owfConstraints(wc, x, y)

	// The evaluation of the mask polynomial at Δ.
	var qStar, t gf
	for j := 0; j < dZK-1; j++ {
		p.f.mul(&t, &qBar[j], &z.delta[j])
		gfAdd(&qStar, &qStar, &t)
	}
	a0 := z.finish([]gf{qStar})[0]
	for j := 1; j < dZK; j++ {
		p.f.mul(&t, &a[j-1], &z.delta[j])
		gfAdd(&a0, &a0, &t)
	}
	return a0
}

// extendWitness returns the witness of the proof for the key k and the
// public input x (Figure 7.13): the key, the words of the key schedule that
// come out of SubWord, and the state after ShiftRows of every second round of
// each encryption.
func (p *params) extendWitness(k, x []byte) []byte {
	w := make([]byte, 0, p.l/8)
	bs := 4 * p.nst
	var rk []byte
	in := make([]byte, bs)
	if p.em {
		rk = keyExpansion(x, p.nk, p.nst, p.rounds)
		w = append(w, k...)
		copy(in, k)
	} else {
		rk = keyExpansion(k, p.nk, p.nst, p.rounds)
		w = append(w, rk[:4*p.nk]...)
		step := 4
		if p.lambda == 192 {
			step = 6
		}
		for j, ik := 0, p.nk; j < p.ske/4; j, ik = j+1, ik+step {
			w = append(w, rk[4*ik:4*ik+4]...)
		}
		copy(in, x)
	}
	state := make([]byte, bs)
	for b := 0; b < p.beta; b++ {
		copy(state, in)
		state[0] ^= byte(b)
		addRoundKey(state, rk)
		for j := 1; j < p.rounds-1; j++ {
			subBytes(state)
			shiftRows(state)
			if j%2 == 0 {
				w = append(w, state...)
			}
			mixColumns(state)
			addRoundKey(state, rk[bs*j:])
		}
	}
	clear(state)
	clear(in)
	if !p.em {
		clear(rk)
	}
	return w
}
