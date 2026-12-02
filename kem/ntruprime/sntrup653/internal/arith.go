// Code generated from sntrup761/internal/arith.go by gen.go

// Package internal implements Streamlined NTRU Prime and NTRU LPRime as
// submitted to round 3 of the NIST PQC competition. It is a port of the
// ntruprime-20201007 reference implementation, where `#ifdef LPR` becomes a
// branch on the LPR constant.
package internal

// uint32DivmodUint14 returns x/m and x mod m. Ported verbatim from the
// reference uint32.c: the running time is independent of x, but not of m,
// which must be public. Requires 0 < m < 16384.
func uint32DivmodUint14(x uint32, m uint16) (q uint32, r uint16) {
	v := uint32(0x80000000)
	v /= uint32(m)

	// vm <= 2^31 <= vm+m-1
	qpart := uint32((uint64(x) * uint64(v)) >> 31)
	x -= qpart * uint32(m)
	q += qpart
	// x <= 49146

	qpart = uint32((uint64(x) * uint64(v)) >> 31)
	x -= qpart * uint32(m)
	q += qpart
	// x <= m

	x -= uint32(m)
	q++
	mask := -(x >> 31)
	x += mask & uint32(m)
	q += mask
	// x < m

	return q, uint16(x)
}

// uint32ModUint14 returns x mod m in time independent of x; see
// uint32DivmodUint14.
func uint32ModUint14(x uint32, m uint16) uint16 {
	_, r := uint32DivmodUint14(x, m)
	return r
}

// int32ModUint14 returns x mod m in [0, m) in time independent of x. Ported
// from the reference int32.c (the quotient is not needed).
func int32ModUint14(x int32, m uint16) uint16 {
	_, ur := uint32DivmodUint14(0x80000000+uint32(x), m)
	ur2 := uint32ModUint14(0x80000000, m)
	ur -= ur2
	mask := -(ur >> 15)
	ur += mask & m
	return ur
}

// int16NonzeroMask returns -1 if x != 0, and 0 otherwise.
func int16NonzeroMask(x int16) int32 {
	v := uint32(uint16(x))
	v = -v
	v >>= 31
	return -int32(v)
}

// int16NegativeMask returns -1 if x < 0, and 0 otherwise.
func int16NegativeMask(x int16) int32 {
	u := uint16(x)
	u >>= 15
	return -int32(u)
}

// f3Freeze reduces x to {-1, 0, 1} modulo 3. x must not be close to the top
// of the int16 range.
func f3Freeze(x int16) int8 {
	return int8(int32ModUint14(int32(x)+1, 3)) - 1
}

// fqFreeze reduces x to [-Q12, Q12] modulo Q. x must not be close to the top
// of the int32 range.
func fqFreeze(x int32) int16 {
	return int16(int32ModUint14(x+Q12, Q)) - Q12
}

// fqRecip returns a1^(Q-2), the inverse of a1 modulo Q for nonzero a1. The
// number of iterations depends only on Q.
func fqRecip(a1 int16) int16 {
	ai := a1
	for i := 1; i < Q-2; i++ {
		ai = fqFreeze(int32(a1) * int32(ai))
	}
	return ai
}
