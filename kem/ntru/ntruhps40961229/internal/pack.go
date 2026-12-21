// Code generated from ntruhps2048677/internal/pack.go by gen.go

package internal

// s3ToBytes packs the first PackDeg coefficients of a, which must be in
// {0, 1, 2}, into msg (PackTrinaryBytes bytes), five coefficients per byte.
func s3ToBytes(msg []byte, a *Poly) {
	_ = msg[PackTrinaryBytes-1]

	for i := range PackDeg / 5 {
		c := byte(a[5*i+4])
		c = byte(3*uint16(c) + a[5*i+3])
		c = byte(3*uint16(c) + a[5*i+2])
		c = byte(3*uint16(c) + a[5*i+1])
		c = byte(3*uint16(c) + a[5*i+0])
		msg[i] = c
	}

	if PackDeg%5 != 0 {
		i := PackDeg / 5
		c := byte(0)
		for j := PackDeg - (5 * i) - 1; j >= 0; j-- {
			c = byte(3*uint16(c) + a[5*i+j])
		}
		msg[i] = c
	}
}

// s3FromBytes unpacks msg (PackTrinaryBytes bytes) into r and reduces the
// result modulo (3, Phi_N).
func s3FromBytes(r *Poly, msg []byte) {
	_ = msg[PackTrinaryBytes-1]

	for i := range PackDeg / 5 {
		// Widened before multiplying, as C promotes to int.
		c := uint16(msg[i])
		r[5*i+0] = c
		// Division by 3.
		r[5*i+1] = c * 171 >> 9
		// Division by 3^2.
		r[5*i+2] = c * 57 >> 9
		// Division by 3^3.
		r[5*i+3] = c * 19 >> 9
		// Division by 3^4.
		r[5*i+4] = c * 203 >> 14
	}

	if PackDeg%5 != 0 {
		i := PackDeg / 5
		c := uint16(msg[i])
		for j := 0; 5*i+j < PackDeg; j++ {
			r[5*i+j] = c
			c = c * 171 >> 9
		}
	}

	r[N-1] = 0
	mod3PhiN(r)
}

// sqToBytes packs the first PackDeg coefficients of a, reduced modulo q,
// into r (PublicKeySize bytes) as LogQ-bit little-endian integers, least
// significant bit first. Unused trailing bits are set to zero.
func sqToBytes(r []byte, a *Poly) {
	_ = r[PublicKeySize-1]

	var acc uint32
	bits := uint(0)
	j := 0
	for i := range PackDeg {
		acc |= uint32(modQ(a[i])) << bits
		bits += LogQ
		for bits >= 8 {
			r[j] = byte(acc)
			j++
			acc >>= 8
			bits -= 8
		}
	}
	if bits > 0 {
		r[j] = byte(acc)
	}
}

// sqFromBytes unpacks the first PackDeg coefficients of r from a
// (PublicKeySize bytes), ignoring unused trailing bits, and sets r[N-1] = 0.
func sqFromBytes(r *Poly, a []byte) {
	_ = a[PublicKeySize-1]

	var acc uint32
	bits := uint(0)
	j := 0
	for i := range PackDeg {
		for bits < LogQ {
			acc |= uint32(a[j]) << bits
			j++
			bits += 8
		}
		r[i] = uint16(acc & (Q - 1))
		acc >>= LogQ
		bits -= LogQ
	}
	r[N-1] = 0
}

// rqSumZeroToBytes packs a, whose coefficients sum to zero modulo q, into r
// (PublicKeySize bytes).
func rqSumZeroToBytes(r []byte, a *Poly) {
	sqToBytes(r, a)
}

// rqSumZeroFromBytes unpacks r from a (PublicKeySize bytes), setting r[N-1]
// such that the coefficients of r sum to zero.
func rqSumZeroFromBytes(r *Poly, a []byte) {
	sqFromBytes(r, a)

	// Set r[N-1] so that the sum of coefficients is zero mod q.
	r[N-1] = 0
	for i := range PackDeg {
		r[N-1] -= r[i]
	}
}
