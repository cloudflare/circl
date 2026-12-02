// Package polymul implements multiplication of polynomials with wrapping
// integer coefficients using Karatsuba's algorithm.
//
// Recursion and branching depend only on the (public) polynomial length,
// never on coefficient values.
package polymul

// Mul sets r to a*b as polynomials with coefficients in T.
//
// Intermediate values may wrap. Reduction modulo 2^16 (uint16) or 2^32
// (int32) is a ring homomorphism from the integers, so each coefficient of r
// is the corresponding coefficient of the integer product reduced modulo
// 2^16 or 2^32. That is exact modulo any power of two up to the word size.
// It equals the integer product itself only when every coefficient of that
// product fits in T; callers reducing modulo any other q (such as a prime)
// must guarantee that bound.
//
// Requires len(a) == len(b) == n, len(r) == 2n and len(scratch) >= 4n; r
// must not overlap a, b or scratch, and scratch must not overlap a or b,
// since Mul writes to scratch before it has finished reading them. a and b
// may be the same slice.
func Mul[T uint16 | int32](r, a, b, scratch []T) {
	n := len(a)
	if len(b) != n || len(r) != 2*n || len(scratch) < 4*n {
		panic("polymul: invalid lengths")
	}

	if n <= 32 || n%2 == 1 {
		clear(r)
		for i := range n {
			for j := range n {
				r[i+j] += a[i] * b[j]
			}
		}
		return
	}

	h := n / 2
	a0, a1 := a[:h], a[h:]
	b0, b1 := b[:h], b[h:]
	sa := scratch[:h]
	sb := scratch[h : 2*h]
	z1 := scratch[2*h : 4*h]
	rest := scratch[4*h:]

	for i := range h {
		sa[i] = a0[i] + a1[i]
		sb[i] = b0[i] + b1[i]
	}

	Mul(z1, sa, sb, rest)
	Mul(r[:n], a0, b0, rest)
	Mul(r[n:], a1, b1, rest)

	for i := range n {
		z1[i] -= r[i] + r[n+i]
	}
	for i := range n {
		r[h+i] += z1[i]
	}
}
