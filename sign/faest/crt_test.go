package faest

import (
	"math/bits"
	"testing"
)

// smallMulMod returns a*b mod m for polynomials over GF(2) of small degree.
func smallMulMod(a, b, m uint64) uint64 {
	var r uint64
	for i := 0; i < 64; i++ {
		r ^= (a << i) & -(b >> i & 1)
	}
	d := bits.Len64(m) - 1
	for bits.Len64(r)-1 >= d {
		r ^= m << (bits.Len64(r) - 1 - d)
	}
	return r
}

func wordsDot(x, y []uint64) uint64 {
	var acc uint64
	for i := range x {
		acc ^= x[i] & y[i]
	}
	return uint64(bits.OnesCount64(acc)) & 1
}

func wordsBit(x []uint64, i int) uint64 { return x[i/64] >> (i % 64) & 1 }

// column returns column j of a matrix as a bit vector over its rows.
func column(rows [][]uint64, j int) []uint64 {
	out := make([]uint64, (len(rows)+63)/64)
	for r := range rows {
		out[r/64] |= wordsBit(rows[r], j) << (r % 64)
	}
	return out
}

// TestCRTTables checks the tables as described in the specification
// (Appendix B.6), without relying on how they were derived:
//
//   - the product of the tree moduli is mTree;
//   - wCRT is the CRT lift of the tree moduli;
//   - for every mask u and every vector Δ' of residues, with Δ = wCRT*Δ',
//     u*Δ = wTree*res(u,Δ) + wGate*((F*u) & (G*Δ')) in GF(2^λ).
//
// Both sides of the last identity are bilinear, so it is enough to check it
// on all pairs of basis vectors. Without the -long flag only the tables for
// λ = 128 are checked on all pairs, and the others on a sample.
func TestCRTTables(t *testing.T) {
	seen := map[*crtTables]bool{}
	for _, p := range allParams {
		tab := p.crt()
		if tab.nGates != p.nMult {
			t.Fatalf("%v: %d gates, want %d", p.name, tab.nGates, p.nMult)
		}
		if seen[tab] {
			continue
		}
		seen[tab] = true
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			start := checkTreeModuli(t, p, tab)
			deltas := checkCRTLift(t, p, tab, start)
			step := 1
			if p.lambda > 128 && !*runLong {
				step = 5
			}
			checkBilinear(t, p, tab, start, deltas, step)
		})
	}
}

// checkTreeModuli checks that the tree moduli are distinct, have the degrees
// of the small VOLE instances, and multiply to mTree. It returns the offset
// of the residue bits of each modulus.
func checkTreeModuli(t *testing.T, p *params, tab *crtTables) []int {
	t.Helper()
	if len(tab.moduli) != p.tau {
		t.Fatal("wrong number of tree moduli")
	}
	start := make([]int, p.tau+1)
	prod := make([]uint64, len(tab.mTree)+1)
	prod[0] = 1
	for i, m := range tab.moduli {
		if bits.Len16(m)-1 != p.depth(i) {
			t.Fatalf("tree modulus %d has the wrong degree", i)
		}
		for _, other := range tab.moduli[:i] {
			if other == m {
				t.Fatalf("tree modulus %d is repeated", i)
			}
		}
		start[i+1] = start[i] + p.depth(i)

		next := make([]uint64, len(prod))
		for bit := 0; bit < 16; bit++ {
			if m>>bit&1 == 0 {
				continue
			}
			for w := range prod {
				next[w] ^= prod[w] << bit
				if bit > 0 && w+1 < len(next) {
					next[w+1] ^= prod[w] >> (64 - bit)
				}
			}
		}
		prod = next
	}
	for w := range tab.mTree {
		if prod[w] != tab.mTree[w] {
			t.Fatal("mTree is not the product of the tree moduli")
		}
	}
	if wordsBit(tab.mTree, p.lambda-p.wGrind) != 1 {
		t.Fatal("mTree has the wrong degree")
	}
	return start
}

// checkCRTLift checks that column j of wCRT, as a polynomial, is x^b modulo
// the tree modulus that residue bit j belongs to and 0 modulo the others. It
// returns the columns as field elements.
func checkCRTLift(t *testing.T, p *params, tab *crtTables, start []int) []gf {
	t.Helper()
	deltas := make([]gf, p.lambda-p.wGrind)
	for j := range deltas {
		col := column(tab.wCRT, j)
		copy(deltas[j][:], col)
		for i, m := range tab.moduli {
			// Reduce the column modulo M_i by Horner's rule.
			var res uint64
			for bit := p.lambda - 1; bit >= 0; bit-- {
				res = smallMulMod(res, 2, uint64(m)) ^ wordsBit(col, bit)
			}
			want := uint64(0)
			if start[i] <= j && j < start[i+1] {
				want = 1 << (j - start[i])
			}
			if res != want {
				t.Fatalf("wCRT column %d is wrong modulo tree modulus %d", j, i)
			}
		}
	}
	return deltas
}

// checkBilinear checks the bilinear identity on the pairs (x^i, e_j) for
// every step-th i and j.
func checkBilinear(t *testing.T, p *params, tab *crtTables, start []int, deltas []gf, step int) {
	t.Helper()
	nDelta := p.lambda - p.wGrind
	fCols, gCols := make([][]uint64, p.lambda), make([][]uint64, nDelta)
	for i := range fCols {
		fCols[i] = column(tab.f, i)
	}
	for j := range gCols {
		gCols[j] = column(tab.g, j)
	}
	gates := make([]uint64, (tab.nGates+63)/64)
	res := make([]uint64, (nDelta+63)/64)
	for i := 0; i < p.lambda; i += step {
		var u gf
		u[i/64] = 1 << (i % 64)
		tree := 0
		for j := 0; j < nDelta; j += step {
			for start[tree+1] <= j {
				tree++
			}
			// The residues of the product: zero except at the tree modulus
			// that residue bit j belongs to.
			m := uint64(tab.moduli[tree])
			xi := uint64(1)
			for e := 0; e < i; e++ {
				xi = smallMulMod(xi, 2, m)
			}
			r := smallMulMod(xi, 1<<(j-start[tree]), m)
			clear(res)
			for bit := 0; bit < p.depth(tree); bit++ {
				pos := start[tree] + bit
				res[pos/64] |= (r >> bit & 1) << (pos % 64)
			}
			for w := range gates {
				gates[w] = fCols[i][w] & gCols[j][w]
			}

			var want gf
			p.f.mul(&want, &u, &deltas[j])
			for k := 0; k < p.lambda; k++ {
				got := wordsDot(tab.wTree[k], res) ^ wordsDot(tab.wGate[k], gates)
				if got != want[k/64]>>(k%64)&1 {
					t.Fatalf("identity fails for u = x^%d, Δ' = e_%d at coefficient %d", i, j, k)
				}
			}
		}
	}
}

// The places chosen for λ = 128 are listed in the specification (Appendix
// B.8), with the number of gates of each.
func TestCRTPlaces(t *testing.T) {
	b := newCRTBuilder()
	for _, c := range []struct {
		pk   place
		want int
	}{
		{place{placeInf, 0, 3}, 5},
		{place{placeLin, 2, 5}, 11},
		{place{placeLin, 3, 5}, 11},
		{place{placeIrr, 7, 2}, 9},
		{place{placeIrr, b.irreducibles(3)[0], 1}, 6},
		{place{placeIrr, b.irreducibles(4)[0], 1}, 9},
		{place{placeIrr, b.irreducibles(5)[0], 1}, 13},
		{place{placeIrr, b.irreducibles(6)[0], 1}, 15},
		{place{placeIrr, b.irreducibles(8)[0], 1}, 24},
	} {
		if got := b.costPlace(c.pk); got != c.want {
			t.Errorf("place %v costs %d gates, want %d", c.pk, got, c.want)
		}
		a, _ := b.algPlace(c.pk, 128, 121)
		if len(a.gates) != c.want {
			t.Errorf("place %v uses %d gates, want %d", c.pk, len(a.gates), c.want)
		}
	}

	// The table of costs of full and short products (Appendix B.3).
	full := []int{1, 3, 6, 9, 13, 18, 22, 26, 30, 35, 39, 44}
	short := []int{1, 3, 5, 8, 11, 15, 19, 23, 28, 32, 36, 40}
	for n := 1; n <= len(full); n++ {
		if got := b.costFull(n).gates; got != full[n-1] {
			t.Errorf("full product of %d coefficients costs %d, want %d", n, got, full[n-1])
		}
		if got := b.costShort(n).gates; got != short[n-1] {
			t.Errorf("short product of %d coefficients costs %d, want %d", n, got, short[n-1])
		}
	}
}

func BenchmarkCRTDerive(b *testing.B) {
	for _, p := range []*params{faest128s, faest192s, faest256f} {
		b.Run(p.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				deriveCRT(p.lambda, p.tau, p.wGrind)
			}
		})
	}
}
