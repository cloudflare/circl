package polymul

import (
	"encoding/binary"
	"math"
	"slices"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
)

var testLengths = []int{
	// base-case boundaries, one split, split down to an odd length
	1, 31, 32, 33, 64, 66,
	// NTRU padN
	704, 832, 1248, 1376,
	// NTRU Prime padP
	672, 768, 864, 960, 1024, 1280,
}

func schoolbook[T uint16 | int32](a, b []T) []T {
	want := make([]T, 2*len(a))
	for i := range a {
		for j := range b {
			want[i+j] += a[i] * b[j]
		}
	}
	return want
}

func checkMul[T uint16 | int32](t *testing.T, g *nist.DRBG, name string, a, b []T) {
	t.Helper()
	n := len(a)
	want := schoolbook(a, b)
	a0 := slices.Clone(a)
	b0 := slices.Clone(b)

	garbage := make([]byte, 4*6*n)
	g.Fill(garbage)
	r := make([]T, 2*n)
	scratch := make([]T, 4*n)
	for i := range r {
		r[i] = T(binary.LittleEndian.Uint32(garbage[4*i:]))
	}
	for i := range scratch {
		scratch[i] = T(binary.LittleEndian.Uint32(garbage[4*(2*n+i):]))
	}

	Mul(r, a, b, scratch)

	if !slices.Equal(r, want) {
		t.Fatalf("%s n=%d: product mismatch", name, n)
	}
	if !slices.Equal(a, a0) || !slices.Equal(b, b0) {
		t.Fatalf("%s n=%d: inputs modified", name, n)
	}
}

func testMul[T uint16 | int32](t *testing.T, extremes []T) {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	g := nist.NewDRBG(&seed)

	for _, n := range testLengths {
		buf := make([]byte, 4*2*n)
		g.Fill(buf)
		a := make([]T, n)
		b := make([]T, n)
		for i := range n {
			a[i] = T(binary.LittleEndian.Uint32(buf[4*i:]))
			b[i] = T(binary.LittleEndian.Uint32(buf[4*(n+i):]))
		}
		checkMul(t, &g, "random", a, b)

		for _, ea := range extremes {
			for _, eb := range extremes {
				for i := range n {
					a[i] = ea
					b[i] = eb
				}
				checkMul(t, &g, "extreme", a, b)
			}
		}
	}
}

func TestMul(t *testing.T) {
	t.Run("uint16", func(t *testing.T) {
		testMul(t, []uint16{0xFFFF})
	})
	t.Run("int32", func(t *testing.T) {
		testMul(t, []int32{math.MinInt32, math.MaxInt32})
	})
}

// testMulSweep checks every length 1..400, covering all split patterns
// (even/odd halves, base cases on both sides of 32) with random operands.
func testMulSweep[T uint16 | int32](t *testing.T) {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i) + 1
	}
	g := nist.NewDRBG(&seed)

	const maxN = 400
	buf := make([]byte, 4*2*maxN)
	for n := 1; n <= maxN; n++ {
		g.Fill(buf[:4*2*n])
		a := make([]T, n)
		b := make([]T, n)
		for i := range n {
			a[i] = T(binary.LittleEndian.Uint32(buf[4*i:]))
			b[i] = T(binary.LittleEndian.Uint32(buf[4*(n+i):]))
		}
		checkMul(t, &g, "sweep", a, b)
	}
}

func TestMulSweep(t *testing.T) {
	t.Run("uint16", testMulSweep[uint16])
	t.Run("int32", testMulSweep[int32])
}
