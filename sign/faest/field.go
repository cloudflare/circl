package faest

import (
	"encoding/binary"
	"math/bits"
)

// This file implements the binary fields used by FAEST (specification
// v3.0, Section 3.2): GF(2^8), GF(2^λ) and GF(2^3λ) for λ in {128,192,256}.
//
// Every field is GF(2)[x]/P(x) for a low-weight irreducible pentanomial
// P(x) = x^n + x^c + x^b + x^a + 1. Elements are stored as little-endian
// 64-bit limbs, so bit j of limb i is the coefficient of x^(64i+j). This
// matches the byte encoding of the specification (ToField, ToBits).
//
// All operations run in constant time: there are no branches, memory
// accesses or loop bounds that depend on the value of a field element.

// gf is an element of GF(2^λ). Limbs above λ/64 are always zero.
type gf [4]uint64

// field describes GF(2^λ) = GF(2)[x]/(x^λ + x^t3 + x^t2 + x^t1 + 1).
type field struct {
	words int // λ/64
	size  int // λ/8, the encoded size in bytes

	// Exponents of the middle terms of the reduction polynomial.
	t1, t2, t3 uint

	// Exponents of the middle terms of the reduction polynomial of the
	// cubic extension GF(2^3λ), used by the leaf commitments.
	w1, w2, w3 uint

	// alpha[i] = α^(i+1), where α generates the copy of GF(2^8) inside
	// GF(2^λ) (specification v3.0, Appendix A.1). ByteCombine maps the AES
	// byte b_0 + b_1 x + ... + b_7 x^7 to b_0 + b_1 α + ... + b_7 α^7.
	alpha [7]gf

	// conj[j][i] = α^((i+1)·2^j). Raising to the power 2^j is linear over
	// GF(2), so it maps the byte b_0 + b_1 α + ... + b_7 α^7 to the same
	// combination of its bits with these constants. conj[0] is alpha.
	conj [8][7]gf
}

var (
	field128 = newField(2, 1, 2, 7, 2, 3, 12, []byte{
		0x0d, 0xce, 0x60, 0x55, 0xac, 0xe8, 0x3f, 0xa1,
		0x1c, 0x9a, 0x97, 0xa9, 0x55, 0x85, 0x3d, 0x05,
	})
	field192 = newField(3, 1, 2, 7, 3, 4, 13, []byte{
		0x63, 0x97, 0x38, 0x6f, 0xd5, 0xa3, 0xc8, 0xcc,
		0xea, 0xbd, 0x6e, 0x96, 0x6c, 0xd7, 0x65, 0xe6,
		0x62, 0x36, 0x6b, 0x0e, 0x14, 0xc8, 0x0b, 0x31,
	})
	field256 = newField(4, 2, 5, 10, 4, 17, 19, []byte{
		0xe7, 0xfe, 0xde, 0x0b, 0x42, 0x88, 0x97, 0x96,
		0x67, 0x4e, 0x47, 0xa0, 0x38, 0x8d, 0xd6, 0xbe,
		0x6a, 0xe1, 0xf1, 0xf8, 0x45, 0x98, 0x22, 0xdf,
		0x33, 0x58, 0xc9, 0x20, 0xcf, 0xa8, 0xc9, 0x04,
	})
)

func newField(words int, t1, t2, t3, w1, w2, w3 uint, alpha []byte) *field {
	f := &field{words: words, size: 8 * words, t1: t1, t2: t2, t3: t3, w1: w1, w2: w2, w3: w3}
	f.alpha[0] = f.load(alpha)
	for i := 1; i < len(f.alpha); i++ {
		f.mul(&f.alpha[i], &f.alpha[i-1], &f.alpha[0])
	}
	f.conj[0] = f.alpha
	for j := 1; j < len(f.conj); j++ {
		for i := range f.conj[j] {
			f.sqr(&f.conj[j][i], &f.conj[j-1][i])
		}
	}
	return f
}

// load decodes a field element from the first f.size bytes of b.
func (f *field) load(b []byte) (x gf) {
	for i := 0; i < f.words; i++ {
		x[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	return x
}

// store encodes x into the first f.size bytes of b.
func (f *field) store(b []byte, x *gf) {
	for i := 0; i < f.words; i++ {
		binary.LittleEndian.PutUint64(b[8*i:], x[i])
	}
}

// gfAdd sets z = x + y.
func gfAdd(z, x, y *gf) {
	z[0] = x[0] ^ y[0]
	z[1] = x[1] ^ y[1]
	z[2] = x[2] ^ y[2]
	z[3] = x[3] ^ y[3]
}

// gfMulBit returns x if bit is 1 and zero if bit is 0. Any other value of
// bit is not allowed.
func gfMulBit(x *gf, bit uint64) (z gf) {
	m := -bit
	z[0] = x[0] & m
	z[1] = x[1] & m
	z[2] = x[2] & m
	z[3] = x[3] & m
	return z
}

// gfEqual returns 1 if x == y and 0 otherwise.
func gfEqual(x, y *gf) uint64 {
	d := (x[0] ^ y[0]) | (x[1] ^ y[1]) | (x[2] ^ y[2]) | (x[3] ^ y[3])
	return 1 ^ ((d | -d) >> 63)
}

// mul sets z = x * y.
func (f *field) mul(z, x, y *gf) {
	var p [8]uint64
	switch f.words {
	case 2:
		mul2(p[:4], x[:2], y[:2])
	case 3:
		mul3(p[:6], x[:3], y[:3])
	default:
		mul4(&p, x, y)
	}
	reduce(p[:2*f.words], f.words, f.t1, f.t2, f.t3)
	*z = gf{}
	copy(z[:f.words], p[:])
}

// sqr sets z = x * x.
func (f *field) sqr(z, x *gf) { f.mul(z, x, x) }

// mul64 sets z = x * y, where y is a polynomial of degree less than 64.
func (f *field) mul64(z, x *gf, y uint64) {
	var p [8]uint64
	for i, xi := range x[:f.words] {
		hi, lo := clmul64(xi, y)
		p[i] ^= lo
		p[i+1] ^= hi
	}
	reduce(p[:f.words+1], f.words, f.t1, f.t2, f.t3)
	*z = gf{}
	copy(z[:f.words], p[:])
}

// byteCombine returns x[0] + x[1] α + ... + x[7] α^7.
func (f *field) byteCombine(x *[8]gf) (z gf) {
	z = x[0]
	var t gf
	for i := 1; i < 8; i++ {
		f.mul(&t, &x[i], &f.alpha[i-1])
		gfAdd(&z, &z, &t)
	}
	return z
}

// byteCombineBits returns the image of the AES byte b in GF(2^λ).
func (f *field) byteCombineBits(b byte) (z gf) {
	z[0] = uint64(b & 1)
	for i := 1; i < 8; i++ {
		t := gfMulBit(&f.alpha[i-1], uint64(b>>i)&1)
		gfAdd(&z, &z, &t)
	}
	return z
}

// sqrBits takes the eight coordinates x[0..8) of a GF(2^8) element with
// respect to the basis 1, x, ..., x^7 and returns the coordinates of its
// square. Squaring is linear over GF(2), so this needs additions only and
// applies equally to bits and to their VOLE tags.
func sqrBits(x *[8]gf) (z [8]gf) {
	sum := func(i ...int) (r gf) {
		for _, j := range i {
			gfAdd(&r, &r, &x[j])
		}
		return r
	}
	z[0] = sum(0, 4, 6)
	z[1] = sum(4, 6, 7)
	z[2] = sum(1, 5)
	z[3] = sum(4, 5, 6, 7)
	z[4] = sum(2, 4, 7)
	z[5] = sum(5, 6)
	z[6] = sum(3, 5)
	z[7] = sum(6, 7)
	return z
}

// byteCombineSqr returns the image in GF(2^λ) of the square of the GF(2^8)
// element with coordinates x.
func (f *field) byteCombineSqr(x *[8]gf) gf {
	s := sqrBits(x)
	return f.byteCombine(&s)
}

// mulWide sets z = u * x in GF(2^3λ), where u and z have 3·f.words limbs and
// x is an element of GF(2^λ) viewed as a polynomial of degree less than λ.
func (f *field) mulWide(z, u []uint64, x *gf) {
	n := f.words
	var p [16]uint64
	var t [8]uint64
	for i := 0; i < 3; i++ {
		switch n {
		case 2:
			mul2(t[:4], u[2*i:2*i+2], x[:2])
		case 3:
			mul3(t[:6], u[3*i:3*i+3], x[:3])
		default:
			mul4(&t, (*gf)(u[4*i:4*i+4]), x)
		}
		for j := 0; j < 2*n; j++ {
			p[n*i+j] ^= t[j]
		}
	}
	reduce(p[:4*n], 3*n, f.w1, f.w2, f.w3)
	copy(z[:3*n], p[:])
}

// reduce reduces the polynomial p modulo x^(64n) + x^t3 + x^t2 + x^t1 + 1,
// leaving the result in p[:n]. The exponents must satisfy 0 < t1,t2,t3 < 64.
func reduce(p []uint64, n int, t1, t2, t3 uint) {
	for i := len(p) - 1; i >= n; i-- {
		w := p[i]
		p[i-n] ^= w ^ w<<t1 ^ w<<t2 ^ w<<t3
		p[i-n+1] ^= w>>(64-t1) ^ w>>(64-t2) ^ w>>(64-t3)
	}
}

// mul2 sets p[:4] to the product of the two-limb polynomials x and y, using
// one level of Karatsuba's method.
func mul2(p, x, y []uint64) {
	z0h, z0l := clmul64(x[0], y[0])
	z2h, z2l := clmul64(x[1], y[1])
	z1h, z1l := clmul64(x[0]^x[1], y[0]^y[1])
	z1h ^= z0h ^ z2h
	z1l ^= z0l ^ z2l
	p[0] = z0l
	p[1] = z0h ^ z1l
	p[2] = z2l ^ z1h
	p[3] = z2h
}

// mul3 sets p[:6] to the product of the three-limb polynomials x and y,
// using the three-way Karatsuba formula (six limb products).
func mul3(p, x, y []uint64) {
	a0h, a0l := clmul64(x[0], y[0])
	a1h, a1l := clmul64(x[1], y[1])
	a2h, a2l := clmul64(x[2], y[2])
	b01h, b01l := clmul64(x[0]^x[1], y[0]^y[1])
	b02h, b02l := clmul64(x[0]^x[2], y[0]^y[2])
	b12h, b12l := clmul64(x[1]^x[2], y[1]^y[2])
	b01h ^= a0h ^ a1h
	b01l ^= a0l ^ a1l
	b02h ^= a0h ^ a1h ^ a2h
	b02l ^= a0l ^ a1l ^ a2l
	b12h ^= a1h ^ a2h
	b12l ^= a1l ^ a2l
	p[0] = a0l
	p[1] = a0h ^ b01l
	p[2] = b01h ^ b02l
	p[3] = b02h ^ b12l
	p[4] = b12h ^ a2l
	p[5] = a2h
}

// mul4 sets p to the product of the four-limb polynomials x and y, using
// two levels of Karatsuba's method (nine limb products).
func mul4(p *[8]uint64, x, y *gf) {
	var lo, hi, mid [4]uint64
	xm := [2]uint64{x[0] ^ x[2], x[1] ^ x[3]}
	ym := [2]uint64{y[0] ^ y[2], y[1] ^ y[3]}
	mul2(lo[:], x[:2], y[:2])
	mul2(hi[:], x[2:], y[2:])
	mul2(mid[:], xm[:], ym[:])
	for i := range mid {
		mid[i] ^= lo[i] ^ hi[i]
	}
	copy(p[:4], lo[:])
	copy(p[4:], hi[:])
	for i := range mid {
		p[2+i] ^= mid[i]
	}
}

// clmul64 returns the 128-bit carry-less product of x and y.
//
// There is no portable carry-less multiplication instruction in Go, so this
// follows the approach of BearSSL (https://bearssl.org/constanttime.html):
// bmul64 computes the low half with integer multiplications, and the high
// half is the low half of the product of the bit-reversed operands. No table
// is indexed by an operand and no branch depends on one.
func clmul64(x, y uint64) (hi, lo uint64) {
	lo = bmul64(x, y)
	hi = bits.Reverse64(bmul64(bits.Reverse64(x), bits.Reverse64(y))) >> 1
	return hi, lo
}

// bmul64 returns the low 64 bits of the carry-less product of x and y.
//
// Each operand is split into four words holding every fourth bit. In an
// integer product of two such words at most 16 partial products meet at any
// bit position, and the only position where all 16 can meet is the top one,
// so no carry reaches a bit position that is kept.
func bmul64(x, y uint64) uint64 {
	const (
		m0 = 0x1111111111111111
		m1 = 0x2222222222222222
		m2 = 0x4444444444444444
		m3 = 0x8888888888888888
	)
	x0, x1, x2, x3 := x&m0, x&m1, x&m2, x&m3
	y0, y1, y2, y3 := y&m0, y&m1, y&m2, y&m3
	z0 := (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)
	z1 := (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)
	z2 := (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)
	z3 := (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)
	return z0&m0 | z1&m1 | z2&m2 | z3&m3
}

// gf8Mul returns a * b in GF(2^8) = GF(2)[x]/(x^8 + x^4 + x^3 + x + 1), the
// field of the AES S-box.
func gf8Mul(a, b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		r ^= a & -(b & 1)
		b >>= 1
		a = a<<1 ^ (0x1b & -(a >> 7))
	}
	return r
}

// gf8Inv returns the multiplicative inverse of a in GF(2^8), and 0 if a is 0.
// It computes a^254, since a^255 = 1 for every non-zero a.
func gf8Inv(a byte) byte {
	r := byte(1)
	for i := 0; i < 7; i++ {
		a = gf8Mul(a, a)
		r = gf8Mul(r, a)
	}
	return r
}
