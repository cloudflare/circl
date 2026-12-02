// Code generated from sntrup761/internal/poly.go by gen.go

package internal

import (
	"encoding/binary"

	"github.com/cloudflare/circl/internal/ctsort"
	"github.com/cloudflare/circl/internal/polymul"
)

// padP is P rounded up to a multiple of 32, so that polymul.Mul can split
// the operands several times before falling back to schoolbook.
const padP = (P + 31) / 32 * 32

// mulZ sets fg to the exact product of f and g (each with P coefficients,
// zero-padded to padP) and folds it modulo x^P - x - 1 into fg[:P].
func mulZ(fg *[2 * padP]int32, f, g *[padP]int32) {
	var scratch [4 * padP]int32
	polymul.Mul(fg[:], f[:], g[:], scratch[:])
	for i := 2*P - 2; i >= P; i-- {
		fg[i-P] += fg[i]
		fg[i-P+1] += fg[i]
	}
}

// rqMultSmall sets h = f*g in Rq = Z_q[x]/(x^P - x - 1). h may alias f.
//
// The product is computed exactly over the integers and reduced once at the
// end: every coefficient is at most 3*P*Q12 < 2^31 in absolute value, so the
// result equals the reference's step-by-step reduction.
func rqMultSmall(h, f *[P]int16, g *[P]int8) {
	var a, b [padP]int32
	var fg [2 * padP]int32
	for i := range P {
		a[i] = int32(f[i])
		b[i] = int32(g[i])
	}
	mulZ(&fg, &a, &b)
	for i := range P {
		h[i] = fqFreeze(fg[i])
	}
}

// r3Mult sets h = f*g in R3 = Z_3[x]/(x^P - x - 1). Coefficients of the
// exact product are at most 3*P in absolute value before reduction.
func r3Mult(h, f, g *[P]int8) {
	var a, b [padP]int32
	var fg [2 * padP]int32
	for i := range P {
		a[i] = int32(f[i])
		b[i] = int32(g[i])
	}
	mulZ(&fg, &a, &b)
	for i := range P {
		h[i] = f3Freeze(int16(fg[i]))
	}
}

// r3Recip sets out = 1/in in R3. Returns 0 if in is invertible, -1 otherwise.
func r3Recip(out, in *[P]int8) int32 {
	var f, g, v, r [P + 1]int8

	r[0] = 1
	f[0] = 1
	f[P-1] = -1
	f[P] = -1
	for i := range P {
		g[P-1-i] = in[i]
	}
	g[P] = 0

	delta := int32(1)

	for range 2*P - 1 {
		for i := P; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0

		sign := -int16(g[0]) * int16(f[0])
		swap := int16NegativeMask(int16(-delta)) & int16NonzeroMask(int16(g[0]))
		delta ^= swap & (delta ^ -delta)
		delta++

		s := int8(swap)
		for i := range P + 1 {
			t := s & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = s & (v[i] ^ r[i])
			v[i] ^= t
			r[i] ^= t
		}

		for i := range P + 1 {
			g[i] = f3Freeze(int16(g[i]) + sign*int16(f[i]))
		}
		for i := range P + 1 {
			r[i] = f3Freeze(int16(r[i]) + sign*int16(v[i]))
		}

		for i := range P {
			g[i] = g[i+1]
		}
		g[P] = 0
	}

	sign := f[0]
	for i := range P {
		out[i] = sign * v[P-1-i]
	}

	return int16NonzeroMask(int16(delta))
}

// rqRecip3 sets out = 1/(3*in) in Rq.
//
// The reference also returns whether the inverse exists; it is only called
// on short polynomials, which are always invertible because x^P - x - 1 is
// irreducible modulo Q, and its result is ignored. The flag is therefore not
// returned.
func rqRecip3(out *[P]int16, in *[P]int8) {
	var f, g, v, r [P + 1]int16

	r[0] = fqRecip(3)
	f[0] = 1
	f[P-1] = -1
	f[P] = -1
	for i := range P {
		g[P-1-i] = int16(in[i])
	}
	g[P] = 0

	delta := int32(1)

	for range 2*P - 1 {
		for i := P; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0

		swap := int16NegativeMask(int16(-delta)) & int16NonzeroMask(g[0])
		delta ^= swap & (delta ^ -delta)
		delta++

		s := int16(swap)
		for i := range P + 1 {
			t := s & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = s & (v[i] ^ r[i])
			v[i] ^= t
			r[i] ^= t
		}

		f0 := int32(f[0])
		g0 := int32(g[0])
		for i := range P + 1 {
			g[i] = fqFreeze(f0*int32(g[i]) - g0*int32(f[i]))
		}
		for i := range P + 1 {
			r[i] = fqFreeze(f0*int32(r[i]) - g0*int32(v[i]))
		}

		for i := range P {
			g[i] = g[i+1]
		}
		g[P] = 0
	}

	scale := int32(fqRecip(f[0]))
	for i := range P {
		out[i] = fqFreeze(scale * int32(v[P-1-i]))
	}
}

// rqMult3 sets h = 3*f in Rq.
func rqMult3(h, f *[P]int16) {
	for i := range P {
		h[i] = fqFreeze(3 * int32(f[i]))
	}
}

// r3FromRq sets out to r reduced modulo 3.
func r3FromRq(out *[P]int8, r *[P]int16) {
	for i := range P {
		out[i] = f3Freeze(r[i])
	}
}

// round sets each coefficient of out to the multiple of 3 nearest to the
// corresponding coefficient of a. out may alias a.
func round(out, a *[P]int16) {
	for i := range P {
		out[i] = a[i] - int16(f3Freeze(a[i]))
	}
}

// weightwMask returns 0 if r has exactly W nonzero coefficients, and -1
// otherwise.
func weightwMask(r *[P]int8) int32 {
	weight := int16(0)
	for i := range P {
		weight += int16(r[i] & 1)
	}
	return int16NonzeroMask(weight - W)
}

// shortFromList sets out to the short polynomial (W coefficients in {-1, 1},
// the rest 0) determined by the random words in.
func shortFromList(out *[P]int8, in *[P]uint32) {
	var L [P]int32

	// Flipping the top bit maps the reference's unsigned order onto the
	// signed order of ctsort.Int32; the low two bits are unaffected.
	for i := range W {
		L[i] = int32((in[i] &^ 1) ^ 0x80000000)
	}
	for i := W; i < P; i++ {
		L[i] = int32(((in[i] &^ 2) | 1) ^ 0x80000000)
	}
	ctsort.Int32(L[:])
	for i := range P {
		out[i] = int8(L[i]&3) - 1
	}
}

// smallFromWords sets out to the small polynomial (coefficients in
// {-1, 0, 1}) determined by the random words in, as Small_random.
func smallFromWords(out *[P]int8, in *[P]uint32) {
	for i := range P {
		out[i] = int8(((in[i]&0x3fffffff)*3)>>30) - 1
	}
}

// wordsFromBytes decodes P little-endian uint32 words from in.
func wordsFromBytes(out *[P]uint32, in []byte) {
	for i := range P {
		out[i] = binary.LittleEndian.Uint32(in[4*i:])
	}
}
