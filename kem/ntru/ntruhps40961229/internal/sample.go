// Code generated from ntruhps2048677/internal/sample.go by gen.go

package internal

import "github.com/cloudflare/circl/internal/ctsort"

// sampleIID sets r to a polynomial with coefficients in {0, 1, 2}, sampled
// from the first SampleIIDBytes bytes of uniformbytes, and r[N-1] = 0.
// Pr[0] = 86/256, Pr[1] = Pr[-1] = 85/256.
func sampleIID(r *Poly, uniformbytes []byte) {
	_ = uniformbytes[SampleIIDBytes-1]
	for i := range N - 1 {
		r[i] = mod3(uint16(uniformbytes[i]))
	}
	r[N-1] = 0
}

// sampleIIDPlus samples r using sampleIID, then conditionally flips the
// signs of the even index coefficients so that <x*r, r> >= 0 (NTRU-HRSS).
func sampleIIDPlus(r *Poly, uniformbytes []byte) {
	var s uint16

	sampleIID(r, uniformbytes)

	// Map {0,1,2} -> {0, 1, 2^16 - 1}
	for i := range N - 1 {
		r[i] = r[i] | -(r[i] >> 1)
	}

	// s = <x*r, r>.  (r[N-1] = 0)
	for i := range N - 1 {
		s += uint16(uint32(r[i+1]) * uint32(r[i]))
	}

	// Extract sign of s (sign(0) = 1)
	s = 1 | -(s >> 15)

	for i := 0; i < N; i += 2 {
		r[i] = uint16(uint32(s) * uint32(r[i]))
	}

	// Map {0,1,2^16-1} -> {0, 1, 2}
	for i := range N {
		r[i] = 3 & (r[i] ^ (r[i] >> 15))
	}
}

// sampleFixedType sets r to a polynomial with exactly Weight/2 coefficients
// equal to 1, Weight/2 equal to 2 and the rest 0, using the first
// SampleFTBytes bytes of u (NTRU-HPS). r[N-1] = 0.
func sampleFixedType(r *Poly, u []byte) {
	// Assumes SampleFTBytes = ceil(30*(N-1)/8).
	_ = u[SampleFTBytes-1]

	var s [N - 1]int32

	// Use 30 bits of u per word. The bytes are widened before shifting as C
	// promotes them to int; the words are built as uint32 as in C.
	for i := range (N - 1) / 4 {
		b := u[15*i : 15*i+15]
		s[4*i+0] = int32((uint32(b[0]) << 2) + (uint32(b[1]) << 10) +
			(uint32(b[2]) << 18) + (uint32(b[3]) << 26))
		s[4*i+1] = int32((uint32(b[3]&0xc0) >> 4) + (uint32(b[4]) << 4) +
			(uint32(b[5]) << 12) + (uint32(b[6]) << 20) + (uint32(b[7]) << 28))
		s[4*i+2] = int32((uint32(b[7]&0xf0) >> 2) + (uint32(b[8]) << 6) +
			(uint32(b[9]) << 14) + (uint32(b[10]) << 22) + (uint32(b[11]) << 30))
		s[4*i+3] = int32(uint32(b[11]&0xfc) + (uint32(b[12]) << 8) +
			(uint32(b[13]) << 16) + (uint32(b[14]) << 24))
	}

	for i := range Weight / 2 {
		s[i] |= 1
	}

	for i := Weight / 2; i < Weight; i++ {
		s[i] |= 2
	}

	ctsort.Int32(s[:])

	for i := range N - 1 {
		r[i] = uint16(s[i] & 3)
	}

	r[N-1] = 0
}

// sampleFg samples f and g for key generation from seed.
func sampleFg(f, g *Poly, seed *[SampleFgBytes]byte) {
	if HPS {
		sampleIID(f, seed[:])
		sampleFixedType(g, seed[SampleIIDBytes:])
	} else {
		sampleIIDPlus(f, seed[:])
		sampleIIDPlus(g, seed[SampleIIDBytes:])
	}
}

// sampleRm samples r and m for encapsulation from seed.
func sampleRm(r, m *Poly, seed *[SampleRmBytes]byte) {
	if HPS {
		sampleIID(r, seed[:])
		sampleFixedType(m, seed[SampleIIDBytes:])
	} else {
		sampleIID(r, seed[:])
		sampleIID(m, seed[SampleIIDBytes:])
	}
}
