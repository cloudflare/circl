// Code generated from sntrup761/internal/arith_test.go by gen.go

package internal

import (
	"encoding/binary"
	"math"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
)

// testModuli are the moduli the arithmetic helpers are called with (Q, the
// rounding modulus (Q+2)/3 and 3), plus the extremes of the allowed range
// 0 < m < 16384 and byte-boundary values.
var testModuli = []uint16{1, 3, Q, (Q + 2) / 3, 255, 256, 16383}

// randomWords returns n pseudorandom 32-bit words from a fixed DRBG seed.
func randomWords(n int) []uint32 {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(0x31 + 5*i)
	}
	g := nist.NewDRBG(&seed)
	buf := make([]byte, 4*n)
	g.Fill(buf)
	out := make([]uint32, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(buf[4*i:])
	}
	return out
}

// floorMod returns x mod m in [0, m).
func floorMod(x int64, m int64) int64 {
	r := x % m
	if r < 0 {
		r += m
	}
	return r
}

func TestUint32DivmodUint14(t *testing.T) {
	rnd := randomWords(1000)
	for _, m := range testModuli {
		xs := []uint32{
			0, 1, uint32(m) - 1, uint32(m), uint32(m) + 1,
			math.MaxInt32, 1 << 31, math.MaxUint32, math.MaxUint32 - uint32(m),
		}
		xs = append(xs, rnd...)
		for _, x := range xs {
			q, r := uint32DivmodUint14(x, m)
			if wq, wr := x/uint32(m), uint16(x%uint32(m)); q != wq || r != wr {
				t.Fatalf("uint32DivmodUint14(%d, %d) = (%d, %d), want (%d, %d)", x, m, q, r, wq, wr)
			}
			if got := uint32ModUint14(x, m); got != uint16(x%uint32(m)) {
				t.Fatalf("uint32ModUint14(%d, %d) = %d, want %d", x, m, got, x%uint32(m))
			}
		}
	}
}

func TestInt32ModUint14(t *testing.T) {
	rnd := randomWords(1000)
	for _, m := range testModuli {
		xs := []int32{
			0, 1, -1, int32(m) - 1, int32(m), -int32(m), 1 - int32(m),
			math.MinInt32, math.MinInt32 + 1, math.MaxInt32, math.MaxInt32 - 1,
		}
		for _, w := range rnd {
			xs = append(xs, int32(w))
		}
		for _, x := range xs {
			want := uint16(floorMod(int64(x), int64(m)))
			if got := int32ModUint14(x, m); got != want {
				t.Fatalf("int32ModUint14(%d, %d) = %d, want %d", x, m, got, want)
			}
		}
	}
}

// checkFqFreeze checks that fqFreeze(x) is the representative of x mod Q in
// [-Q12, Q12], which is unique since Q is odd.
func checkFqFreeze(t *testing.T, x int32) {
	t.Helper()
	want := floorMod(int64(x), Q)
	if want > Q12 {
		want -= Q
	}
	if got := fqFreeze(x); int64(got) != want {
		t.Fatalf("fqFreeze(%d) = %d, want %d", x, got, want)
	}
}

func TestFqFreeze(t *testing.T) {
	// Every input whose magnitude is within a few products of two Rq
	// coefficients, exhaustively.
	for x := int32(-1 << 20); x <= 1<<20; x++ {
		checkFqFreeze(t, x)
	}
	// The ends of the valid input range: callers pass |x| < 2^31 - Q12.
	for _, x := range []int32{
		1 << 30, -1 << 30, math.MaxInt32 - Q12, math.MinInt32,
		math.MinInt32 + 1, 3 * P * Q12, -3 * P * Q12,
	} {
		checkFqFreeze(t, x)
	}
	for _, w := range randomWords(1000) {
		checkFqFreeze(t, int32(w)>>1)
	}
}

func TestF3Freeze(t *testing.T) {
	// Exhaustive over int16; callers pass at most |x| <= 3*P or Q12.
	for x := math.MinInt16; x <= math.MaxInt16; x++ {
		want := floorMod(int64(x), 3)
		if want == 2 {
			want = -1
		}
		if got := f3Freeze(int16(x)); int64(got) != want {
			t.Fatalf("f3Freeze(%d) = %d, want %d", x, got, want)
		}
	}
}
