// Code generated from sntrup761/internal/encode.go by gen.go

package internal

// encode writes the mixed-radix encoding of R (0 <= R[i] < M[i] < 16384) to
// out, as the reference Encode.c. It is an in-place iterative version of the
// recursion: R and M are overwritten. Control flow depends only on M.
func encode(out []byte, R, M []uint16) {
	o := 0
	n := len(R)
	for n > 1 {
		Rn, Mn := R[:n], M[:n]
		i := 0
		for ; i+1 < len(Mn); i += 2 {
			m0 := uint32(Mn[i])
			r := uint32(Rn[i]) + uint32(Rn[i+1])*m0
			m := uint32(Mn[i+1]) * m0
			for m >= 16384 {
				out[o] = byte(r)
				o++
				r >>= 8
				m = (m + 255) >> 8
			}
			// i/2 <= i, so this never clobbers an entry still to be read.
			Rn[i/2] = uint16(r)
			Mn[i/2] = uint16(m)
		}
		if i < len(Mn) {
			Rn[i/2] = Rn[i]
			Mn[i/2] = Mn[i]
		}
		n = (n + 1) / 2
	}

	r := R[0]
	m := M[0]
	for m > 1 {
		out[o] = byte(r)
		o++
		r >>= 8
		m = (m + 255) >> 8
	}
}

// decode inverts encode, as the reference Decode.c: it sets out[i] in
// [0, M[i]) for 0 < M[i] < 16384. Each recursion level carves its
// temporaries from the front of s16 and s32 and passes the rest down;
// len(s16) >= 3*len(M) + 64 and len(s32) >= len(M) suffice. Control flow and
// memory access depend only on M.
func decode(out []uint16, s []byte, M []uint16, s16 []uint16, s32 []uint32) {
	n := len(M)
	if n == 1 {
		switch {
		case M[0] == 1:
			out[0] = 0
		case M[0] <= 256:
			out[0] = uint32ModUint14(uint32(s[0]), M[0])
		default:
			out[0] = uint32ModUint14(uint32(s[0])+uint32(s[1])<<8, M[0])
		}
		return
	}

	h := (n + 1) / 2
	R2, M2 := s16[:h], s16[h:2*h]
	bottomr, s16 := s16[2*h:2*h+n/2], s16[2*h+n/2:]
	bottomt, s32 := s32[:n/2], s32[n/2:]

	i := 0
	for ; i+1 < len(M); i += 2 {
		m := uint32(M[i]) * uint32(M[i+1])
		switch {
		case m > 256*16383:
			bottomt[i/2] = 256 * 256
			bottomr[i/2] = uint16(s[0]) + 256*uint16(s[1])
			s = s[2:]
			M2[i/2] = uint16((((m + 255) >> 8) + 255) >> 8)
		case m >= 16384:
			bottomt[i/2] = 256
			bottomr[i/2] = uint16(s[0])
			s = s[1:]
			M2[i/2] = uint16((m + 255) >> 8)
		default:
			bottomt[i/2] = 1
			bottomr[i/2] = 0
			M2[i/2] = uint16(m)
		}
	}
	if i < n {
		M2[i/2] = M[i]
	}

	decode(R2, s, M2, s16, s32)

	for i = 0; i+1 < len(M); i += 2 {
		r := uint32(bottomr[i/2])
		r += bottomt[i/2] * uint32(R2[i/2])
		r1, r0 := uint32DivmodUint14(r, M[i])
		out[i] = r0
		out[i+1] = uint32ModUint14(r1, M[i+1]) // only needed for invalid inputs
	}
	if i < n {
		out[i] = R2[i/2]
	}
}

// smallEncode writes the SmallBytes encoding of f to s. Relies on P = 1 mod 4.
func smallEncode(s []byte, f *[P]int8) {
	for i := range P / 4 {
		x := f[4*i] + 1
		x += (f[4*i+1] + 1) << 2
		x += (f[4*i+2] + 1) << 4
		x += (f[4*i+3] + 1) << 6
		s[i] = byte(x)
	}
	s[P/4] = byte(f[P-1] + 1)
}

// smallDecode decodes f from the first SmallBytes bytes of s. Relies on
// P = 1 mod 4.
func smallDecode(f *[P]int8, s []byte) {
	for i := range P / 4 {
		x := s[i]
		f[4*i] = int8(x&3) - 1
		x >>= 2
		f[4*i+1] = int8(x&3) - 1
		x >>= 2
		f[4*i+2] = int8(x&3) - 1
		x >>= 2
		f[4*i+3] = int8(x&3) - 1
	}
	f[P-1] = int8(s[P/4]&3) - 1
}

// rqEncode writes the RqBytes encoding of r to s.
func rqEncode(s []byte, r *[P]int16) {
	var R, M [P]uint16
	for i := range P {
		R[i] = uint16(r[i] + Q12)
		M[i] = Q
	}
	encode(s, R[:], M[:])
}

// rqDecode decodes r from the first RqBytes bytes of s.
func rqDecode(r *[P]int16, s []byte) {
	var R, M [P]uint16
	var s16 [3*P + 64]uint16
	var s32 [P]uint32
	for i := range P {
		M[i] = Q
	}
	decode(R[:], s, M[:], s16[:], s32[:])
	for i := range P {
		r[i] = int16(R[i]) - Q12
	}
}

// roundedEncode writes the RoundedBytes encoding of r, whose coefficients
// are multiples of 3, to s.
func roundedEncode(s []byte, r *[P]int16) {
	var R, M [P]uint16
	for i := range P {
		R[i] = uint16(((int32(r[i]) + Q12) * 10923) >> 15)
		M[i] = (Q + 2) / 3
	}
	encode(s, R[:], M[:])
}

// roundedDecode decodes r from the first RoundedBytes bytes of s.
func roundedDecode(r *[P]int16, s []byte) {
	var R, M [P]uint16
	var s16 [3*P + 64]uint16
	var s32 [P]uint32
	for i := range P {
		M[i] = (Q + 2) / 3
	}
	decode(R[:], s, M[:], s16[:], s32[:])
	for i := range P {
		r[i] = int16(R[i])*3 - Q12
	}
}

// topEncode writes the TopBytes encoding of T (coefficients in [0, 16)) to s.
func topEncode(s []byte, T *[I]int8) {
	for i := range TopBytes {
		s[i] = byte(T[2*i]) + byte(T[2*i+1])<<4
	}
}

// topDecode decodes T from the first TopBytes bytes of s.
func topDecode(T *[I]int8, s []byte) {
	for i := range TopBytes {
		T[2*i] = int8(s[i] & 15)
		T[2*i+1] = int8(s[i] >> 4)
	}
}

// inputsEncode writes the encoding of the input r to s: the Small encoding
// for sntrup, and I bits (r[i] in {0, 1}, LSB first) for ntrulpr.
func inputsEncode(s *[InputsBytes]byte, r *[P]int8) {
	if LPR {
		clear(s[:])
		for i := range I {
			s[i>>3] |= byte(r[i]) << (i & 7)
		}
	} else {
		smallEncode(s[:], r)
	}
}
