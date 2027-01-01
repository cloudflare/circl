// Code generated from ntruhps2048677/internal/poly_test.go by gen.go

package internal

import (
	"fmt"
	"testing"

	"github.com/cloudflare/circl/internal/sha3"
)

// naiveS3Mul returns a*b in S3 = Z_3[x]/(Phi_N), computed exactly: the
// integer cyclic convolution modulo x^N - 1, reduced modulo Phi_N and 3.
func naiveS3Mul(a, b *Poly) Poly {
	var c [N]int64
	for i := range N {
		for j := range N {
			c[(i+j)%N] += int64(a[i]) * int64(b[j])
		}
	}
	var r Poly
	for i := range N {
		r[i] = uint16(((c[i]-c[N-1])%3 + 3) % 3)
	}
	return r
}

func TestS3Mul(t *testing.T) {
	type testCase struct {
		name string
		a, b Poly
	}
	var cases []testCase

	// a = b = 2 on [0, L). The product has coefficients up to 4L, which
	// exceeds q when 4(N-1) > q (ntruhps2048677 and ntruhps40961229), while
	// coefficient N-1 stays smaller, so reducing modulo q before modulo 3
	// gives a wrong result.
	var tc testCase
	tc.name = "large coefficients"
	for i := range min(N-1, Q/4+64) {
		tc.a[i], tc.b[i] = 2, 2
	}
	cases = append(cases, tc)

	xof := sha3.NewShake128()
	_, _ = xof.Write([]byte("s3Mul"))
	var buf [2 * N]byte
	for k := range 4 {
		_, _ = xof.Read(buf[:])
		tc = testCase{name: fmt.Sprintf("random %d", k)}
		for i := range N {
			tc.a[i] = uint16(buf[i] % 3)
			tc.b[i] = uint16(buf[N+i] % 3)
		}
		cases = append(cases, tc)
	}

	for _, tc := range cases {
		var got Poly
		s3Mul(&got, &tc.a, &tc.b)
		if want := naiveS3Mul(&tc.a, &tc.b); got != want {
			t.Errorf("%s: s3Mul does not match the exact product", tc.name)
		}
	}
}
