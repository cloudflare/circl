// Code generated from ntruhps2048677/internal/poly.go by gen.go

package internal

import "github.com/cloudflare/circl/internal/polymul"

// Poly is a polynomial with N coefficients, stored as unsigned 16-bit
// integers. Depending on context, it represents an element of
// Z_q[x]/(x^N - 1) (coefficients mod 2^16, reduced mod q when needed) or of
// S3 (coefficients in {0, 1, 2}).
type Poly [N]uint16

// padN is N rounded up to a multiple of 32, the length of the zero-padded
// operands passed to the Karatsuba multiplier.
const padN = (N + 31) / 32 * 32

// modQ reduces x modulo q (port of the MODQ macro).
func modQ(x uint16) uint16 { return x & (Q - 1) }

// z3ToZq maps the coefficients {0, 1, 2} to {0, 1, q-1} in place.
func z3ToZq(r *Poly) {
	for i := range r {
		r[i] = r[i] | ((-(r[i] >> 1)) & (Q - 1))
	}
}

// trinaryZqToZ3 maps the coefficients {0, 1, q-1} to {0, 1, 2} in place.
func trinaryZqToZ3(r *Poly) {
	for i := range r {
		r[i] = modQ(r[i])
		r[i] = 3 & (r[i] ^ (r[i] >> (LogQ - 1)))
	}
}

// rqMul sets r to a*b in Z[x]/(x^N - 1) with coefficients modulo 2^16.
//
// It replaces the Toom-4 multiplier of PQClean, whose products are only
// exact modulo 2^13; the results thus agree with PQClean modulo q.
// r may alias a or b.
func rqMul(r, a, b *Poly) {
	var ap, bp [padN]uint16
	var prod [2 * padN]uint16
	var scratch [4 * padN]uint16
	copy(ap[:], a[:])
	copy(bp[:], b[:])
	polymul.Mul(prod[:], ap[:], bp[:], scratch[:])
	for i := range N {
		r[i] = prod[i] + prod[i+N]
	}
}

// sqMul sets r to a*b in Z_q[x]/(Phi_N).
func sqMul(r, a, b *Poly) {
	rqMul(r, a, b)
	modQPhiN(r)
}

// s3Mul sets r to a*b in S3 = Z_3[x]/(Phi_N). a and b must have
// coefficients in {0, 1, 2}.
//
// The integer product has coefficients of at most 4(N-1), and mod3PhiN
// reads at most three times that, which stays below 2^16, where rqMul is
// exact. The product is thus reduced mod 3 directly. Unlike PQClean, it is
// not first reduced mod q: that is lossy when 4(N-1) > q (ntruhps2048677
// and ntruhps40961229), since q is not a multiple of 3.
func s3Mul(r, a, b *Poly) {
	rqMul(r, a, b)
	mod3PhiN(r)
}

// r2InvToRqInv lifts the inverse ai of a modulo (2, Phi_N) to an inverse
// modulo (q, Phi_N) with four Newton iterations ai = ai*(2 - a*ai).
func r2InvToRqInv(r, ai, a *Poly) {
	var b, c, s Poly

	for i := range b {
		b[i] = -a[i]
	}
	*r = *ai

	// c = 2 - a*ai; s = ai*c
	rqMul(&c, r, &b)
	c[0] += 2
	rqMul(&s, &c, r)

	// c = 2 - a*s; r = s*c
	rqMul(&c, &s, &b)
	c[0] += 2
	rqMul(r, &c, &s)

	// c = 2 - a*r; s = r*c
	rqMul(&c, r, &b)
	c[0] += 2
	rqMul(&s, &c, r)

	// c = 2 - a*s; r = s*c
	rqMul(&c, &s, &b)
	c[0] += 2
	rqMul(r, &c, &s)
}

// rqInv sets r to the inverse of a modulo (q, Phi_N).
func rqInv(r, a *Poly) {
	var ai2 Poly
	r2Inv(&ai2, a)
	r2InvToRqInv(r, &ai2, a)
}

// mod3 reduces a modulo 3.
func mod3(a uint16) uint16 {
	// r mod 255 == a mod 255
	r := (a >> 8) + (a & 0xff)
	// r' mod 15 == r mod 15
	r = (r >> 4) + (r & 0xf)
	// r' mod 3 == r mod 3
	r = (r >> 2) + (r & 0x3)
	r = (r >> 2) + (r & 0x3)

	t := int16(r - 3)
	c := t >> 15

	return uint16((c & int16(r)) ^ (^c & t))
}

// mod3PhiN reduces r modulo (3, Phi_N) in place.
func mod3PhiN(r *Poly) {
	for i := range N {
		r[i] = mod3(r[i] + 2*r[N-1])
	}
}

// modQPhiN reduces r modulo Phi_N in place (coefficients mod 2^16).
func modQPhiN(r *Poly) {
	for i := range N {
		r[i] = r[i] - r[N-1]
	}
}

// rqToS3 maps a from Z_q[x]/(x^N - 1) to S3 and stores it in r.
func rqToS3(r, a *Poly) {
	// The coefficients of a are stored as non-negative integers. We must
	// translate to representatives in [-q/2, q/2) before reduction mod 3.
	for i := range N {
		// Need an explicit reduction mod q here.
		r[i] = modQ(a[i])

		// flag = 1 if r[i] >= q/2 else 0
		flag := r[i] >> (LogQ - 1)

		// Now we will add (-q) mod 3 if r[i] >= q/2.
		// Note (-q) mod 3 = (-2^k) mod 3 = 1 << (1 - (k & 1)).
		r[i] += flag << (1 - (LogQ & 1))
	}

	mod3PhiN(r)
}

// lift sets r to the lift of a from S3 to Z_q[x]/(x^N - 1). For NTRU-HPS
// this is the coefficient-wise embedding; for NTRU-HRSS it is
// (x-1) * (a/(x-1) mod (3, Phi_N)). a must have coefficients in {0, 1, 2}.
func lift(r, a *Poly) {
	if HPS {
		*r = *a
		z3ToZq(r)
		return
	}

	var b Poly

	// Define z by <z*x^i, x-1> = delta_{i,0} mod 3:
	//   t      = -1/N mod p = -N mod 3
	//   z[0]   = 2 - t mod 3
	//   z[1]   = 0 mod 3
	//   z[j]   = z[j-1] + t mod 3
	// We'll compute b = a/(x-1) mod (3, Phi) using
	//   b[0] = <z, a>, b[1] = <z*x,a>, b[2] = <z*x^2,a>
	//   b[i] = b[i-3] - (a[i] + a[i-1] + a[i-2])
	// The terms multiplied by z[1] = 0 are omitted.
	t := uint16(3 - (N % 3))
	b[0] = a[0]*(2-t) + a[2]*t
	b[1] = a[1] * (2 - t)
	b[2] = a[2] * (2 - t)

	// z[1]; zj depends only on the public loop index.
	zj := uint16(0)
	for i := 3; i < N; i++ {
		b[0] += a[i] * (zj + 2*t)
		b[1] += a[i] * (zj + t)
		b[2] += a[i] * zj
		zj = (zj + t) % 3
	}
	b[1] += a[0] * (zj + t)
	b[2] += a[0] * zj
	b[2] += a[1] * (zj + t)

	for i := 3; i < N; i++ {
		b[i] = b[i-3] + 2*(a[i]+a[i-1]+a[i-2])
	}

	// Finish reduction mod Phi by subtracting Phi * b[N-1].
	mod3PhiN(&b)

	// Switch from {0,1,2} to {0,1,q-1} coefficient representation.
	z3ToZq(&b)

	// Multiply by (x-1).
	r[0] = -b[0]
	for i := range N - 1 {
		r[i+1] = b[i] - b[i+1]
	}
}

// bothNegativeMask returns -1 if x < 0 and y < 0, and 0 otherwise.
func bothNegativeMask(x, y int16) int16 {
	return (x & y) >> 15
}

// r2Inv sets r to the inverse of a modulo (2, Phi_N) in constant time.
// Based on supercop-20200702/crypto_core/invhrss701/simpler/core.c.
func r2Inv(r, a *Poly) {
	var f, g, v, w Poly

	w[0] = 1
	for i := range f {
		f[i] = 1
	}
	for i := range N - 1 {
		g[N-2-i] = (a[i] ^ a[N-1]) & 1
	}
	g[N-1] = 0

	delta := int16(1)

	for range 2*(N-1) - 1 {
		for i := N - 1; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0

		sign := g[0] & f[0]
		swap := uint16(bothNegativeMask(-delta, -int16(g[0])))
		delta ^= int16(swap) & (delta ^ -delta)
		delta++

		for i := range N {
			t := swap & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = swap & (v[i] ^ w[i])
			v[i] ^= t
			w[i] ^= t
		}

		for i := range N {
			g[i] ^= sign & f[i]
		}
		for i := range N {
			w[i] ^= sign & v[i]
		}
		for i := range N - 1 {
			g[i] = g[i+1]
		}
		g[N-1] = 0
	}

	for i := range N - 1 {
		r[i] = v[N-2-i]
	}
	r[N-1] = 0
}

// mod3Small reduces a in [0, 9] modulo 3.
func mod3Small(a uint8) uint8 {
	// between 0 and 4
	a = (a >> 2) + (a & 3)
	t := int16(a) - 3
	c := t >> 5
	return uint8(t ^ (c & (int16(a) ^ t)))
}

// s3Inv sets r to the inverse of a in S3 in constant time.
// Based on supercop-20200702/crypto_core/invhrss701/simpler/core.c.
func s3Inv(r, a *Poly) {
	var f, g, v, w Poly

	w[0] = 1
	for i := range f {
		f[i] = 1
	}
	for i := range N - 1 {
		g[N-2-i] = uint16(mod3Small(uint8((a[i] & 3) + 2*(a[N-1]&3))))
	}
	g[N-1] = 0

	delta := int16(1)

	for range 2*(N-1) - 1 {
		for i := N - 1; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0

		// C computes 2*g[0]*f[0] as int before truncating to uint8_t.
		sign := uint32(mod3Small(uint8(2 * uint32(g[0]) * uint32(f[0]))))
		swap := uint16(bothNegativeMask(-delta, -int16(g[0])))
		delta ^= int16(swap) & (delta ^ -delta)
		delta++

		for i := range N {
			t := swap & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = swap & (v[i] ^ w[i])
			v[i] ^= t
			w[i] ^= t
		}

		for i := range N {
			g[i] = uint16(mod3Small(uint8(uint32(g[i]) + sign*uint32(f[i]))))
		}
		for i := range N {
			w[i] = uint16(mod3Small(uint8(uint32(w[i]) + sign*uint32(v[i]))))
		}
		for i := range N - 1 {
			g[i] = g[i+1]
		}
		g[N-1] = 0
	}

	sign := uint32(f[0])
	for i := range N - 1 {
		r[i] = uint16(mod3Small(uint8(sign * uint32(v[N-2-i]))))
	}
	r[N-1] = 0
}
