package ctsort

import (
	"encoding/binary"
	"math"
	"slices"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
)

func TestInt32(t *testing.T) {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	g := nist.NewDRBG(&seed)

	check := func(name string, x []int32) {
		t.Helper()
		want := slices.Clone(x)
		slices.Sort(want)
		Int32(x)
		if !slices.Equal(x, want) {
			t.Fatalf("%s len=%d: sort mismatch", name, len(x))
		}
	}

	for _, n := range []int{0, 1, 2, 3, 676, 820, 1228, 653, 761, 857, 953, 1013, 1277} {
		buf := make([]byte, 4*n)
		g.Fill(buf)
		x := make([]int32, n)
		for i := range x {
			x[i] = int32(binary.LittleEndian.Uint32(buf[4*i:]))
		}
		check("random", x)

		eq := make([]int32, n)
		for i := range eq {
			eq[i] = -12345
		}
		check("equal", eq)

		ext := make([]int32, n)
		for i := range ext {
			switch i % 4 {
			case 0:
				ext[i] = math.MaxInt32
			case 1:
				ext[i] = math.MinInt32
			default:
				ext[i] = x[i]
			}
		}
		check("extremes", ext)
	}
}

// TestInt32Sweep checks every length up to past the largest NTRU and NTRU
// Prime parameter, as the sorting network's structure depends on n.
func TestInt32Sweep(t *testing.T) {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i) + 1
	}
	g := nist.NewDRBG(&seed)

	const maxN = 2100
	buf := make([]byte, 4*maxN)
	x := make([]int32, maxN)
	want := make([]int32, maxN)
	// Few distinct values for the duplicates input, including both extremes.
	dupVals := [...]uint32{0x80000000, 0x7FFFFFFF, 0, 1, 0xFFFFFFFF}
	for n := 0; n <= maxN; n++ {
		g.Fill(buf[:4*n])
		for _, dups := range []bool{false, true} {
			for i := range n {
				v := binary.LittleEndian.Uint32(buf[4*i:])
				if dups {
					v = dupVals[v%uint32(len(dupVals))]
				}
				x[i] = int32(v)
			}
			copy(want, x[:n])
			slices.Sort(want[:n])
			Int32(x[:n])
			if !slices.Equal(x[:n], want[:n]) {
				t.Fatalf("n=%d dups=%v: sort mismatch", n, dups)
			}
		}
	}
}
