package faest

import (
	"encoding/binary"
	"math/big"
	"math/bits"
	"sort"
	"sync"
)

// This file derives the public tables of the CRT-based multiplication of
// FAEST (specification v3.0, Section 6.2 and Appendix B).
//
// The signer needs VOLE correlations q = v + u*Δ in which u is a uniform
// element of GF(2^λ). The product u*Δ is computed through the Chinese
// remainder theorem for polynomials over GF(2): the polynomial product of u
// and Δ, which has fewer than N = 2λ-wGrind-1 coefficients, is determined by
// its residues at pairwise coprime "places" whose degrees add up to N.
//
//   - The first tau places are the moduli M_i of the small VOLE instances.
//     The residues of the product at these places come for free from the GGM
//     trees.
//   - The remaining places (powers of x, of x+1 and of x^2+x+1, the place at
//     infinity, and small irreducible polynomials) are evaluated with bit
//     multiplications f_e(u)*g_e(Δ), where f_e and g_e are linear maps. Each
//     of these AND gates costs one bit per mask in the signature, so the
//     places and the multiplication formulas are chosen to minimise their
//     number.
//
// Everything else is linear and is flattened into five matrices over GF(2):
// F and G hold the maps f_e and g_e, wTree and wGate recombine the residues
// into the coefficients of u*Δ mod P_λ, and wCRT lifts the residues of Δ at
// the tree places to Δ itself.
//
// The tables only depend on (λ, tau, wGrind) and involve no secret. They
// must be bit-for-bit those of the reference implementation, because the
// order of the gates fixes the layout of the signature, so the search below
// follows the reference generator (tables/vole_mult_tables.cpp in
// https://github.com/faest-sign/faest-ref) step by step, including the order
// in which ties are broken. The result is checked against the bilinear
// identity of Appendix B.6 in the tests, which proves the tables correct
// independently of how they were derived.
//
// The search and the bilinear algorithms are a port to Go of that generator,
// which is distributed under the following license.
//
// Copyright (c) 2023-2026 Sebastian Ramacher, AIT Austrian Institute of Technology
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of
// this software and associated documentation files (the "Software"), to deal in
// the Software without restriction, including without limitation the rights to
// use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
// of the Software, and to permit persons to whom the Software is furnished to do
// so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED *AS IS*, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// Polynomials over GF(2) and vectors over GF(2) are both stored as integers:
// bit i is the coefficient of x^i, or the i-th entry.

// crtTables holds the tables of one (λ, tau, wGrind). Each matrix is a list
// of rows, and each row is a bit vector in little-endian 64-bit words.
type crtTables struct {
	nGates int        // number of AND gates, nMult
	f      [][]uint64 // nGates x λ: f_e, applied to the bits of a mask
	g      [][]uint64 // nGates x (λ-wGrind): g_e, applied to the residues of Δ
	wTree  [][]uint64 // λ x (λ-wGrind): applied to the tree residues
	wGate  [][]uint64 // λ x nGates: applied to the outputs of the gates
	wCRT   [][]uint64 // λ x (λ-wGrind): CRT lift of the tree residues
	moduli []uint16   // tree moduli M_0, ..., M_(tau-1)
	mTree  []uint64   // product of the tree moduli, of degree λ-wGrind
}

type crtKey struct{ lambda, tau, wGrind int }

var (
	crtMu    sync.Mutex
	crtCache = map[crtKey]*crtTables{}
)

// crt returns the tables of the parameter set, deriving them on first use.
func (p *params) crt() *crtTables {
	key := crtKey{p.lambda, p.tau, p.wGrind}
	crtMu.Lock()
	defer crtMu.Unlock()
	t, ok := crtCache[key]
	if !ok {
		t = deriveCRT(p.lambda, p.tau, p.wGrind)
		crtCache[key] = t
	}
	return t
}

// Arithmetic of polynomials over GF(2).

func bigBit(i int) *big.Int { return new(big.Int).Lsh(big.NewInt(1), uint(i)) }

func pdeg(a *big.Int) int { return a.BitLen() - 1 }

func pmul(a, b *big.Int) *big.Int {
	r := new(big.Int)
	t := new(big.Int)
	for i := 0; i < b.BitLen(); i++ {
		if b.Bit(i) == 1 {
			r.Xor(r, t.Lsh(a, uint(i)))
		}
	}
	return r
}

func pdivmod(a, b *big.Int) (q, r *big.Int) {
	q, r = new(big.Int), new(big.Int).Set(a)
	db := pdeg(b)
	t := new(big.Int)
	for r.Sign() != 0 && pdeg(r) >= db {
		s := pdeg(r) - db
		q.SetBit(q, s, 1)
		r.Xor(r, t.Lsh(b, uint(s)))
	}
	return q, r
}

func pmod(a, m *big.Int) *big.Int {
	_, r := pdivmod(a, m)
	return r
}

func pmulmod(a, b, m *big.Int) *big.Int { return pmod(pmul(a, b), m) }

// pinvmod returns the inverse of a modulo m, which must be coprime to a.
func pinvmod(a, m *big.Int) *big.Int {
	r0, r1 := new(big.Int).Set(m), pmod(a, m)
	s0, s1 := new(big.Int), big.NewInt(1)
	for r1.Sign() != 0 {
		q, r := pdivmod(r0, r1)
		r0, r1 = r1, r
		s0, s1 = s1, new(big.Int).Xor(s0, pmul(q, s1))
	}
	return pmod(s0, m)
}

func ppow(p *big.Int, e int) *big.Int {
	r := big.NewInt(1)
	for i := 0; i < e; i++ {
		r = pmul(r, p)
	}
	return r
}

// irreducibles returns the irreducible polynomials of degree d over GF(2) in
// increasing order of their integer encoding.
func irreducibles(d int) []uint64 {
	var out []uint64
	for f := uint64(1) << d; f < uint64(1)<<(d+1); f++ {
		irreducible := true
		for g := uint64(2); g < uint64(1)<<(d/2+1) && irreducible; g++ {
			// Reduce f modulo g.
			r, dg := f, bits.Len64(g)-1
			for bits.Len64(r)-1 >= dg {
				r ^= g << (bits.Len64(r) - 1 - dg)
			}
			irreducible = r != 0
		}
		if irreducible {
			out = append(out, f)
		}
	}
	return out
}

// Helpers for vectors and matrices over GF(2). A matrix is a list of rows.

// setBits returns the indices of the bits of x that are set, in increasing
// order.
func setBits(x *big.Int) []int {
	var out []int
	for i := 0; i < x.BitLen(); i++ {
		if x.Bit(i) == 1 {
			out = append(out, i)
		}
	}
	return out
}

// combine returns the sum of the rows selected by mask.
func combine(mask *big.Int, rows []*big.Int) *big.Int {
	out := new(big.Int)
	for _, i := range setBits(mask) {
		out.Xor(out, rows[i])
	}
	return out
}

// dot returns the inner product of x and y.
func dot(x, y *big.Int) uint {
	var n int
	for _, w := range new(big.Int).And(x, y).Bits() {
		n += bits.OnesCount(uint(w))
	}
	return uint(n) & 1
}

// reductionRows returns the matrix of the map that reduces a polynomial with
// ncols coefficients modulo q.
func reductionRows(q *big.Int, ncols int) []*big.Int {
	d := pdeg(q)
	rows := make([]*big.Int, d)
	for i := range rows {
		rows[i] = new(big.Int)
	}
	cur := big.NewInt(1)
	for j := 0; j < ncols; j++ {
		for _, i := range setBits(cur) {
			rows[i].SetBit(rows[i], j, 1)
		}
		cur = pmod(cur.Lsh(cur, 1), q)
	}
	return rows
}

// pascalRows returns the matrix of the substitution x -> x+1 on polynomials
// with e coefficients. The binomial coefficient C(j,i) is odd if and only if
// the bits of i are a subset of those of j.
func pascalRows(e int) []*big.Int {
	rows := make([]*big.Int, e)
	for i := range rows {
		rows[i] = new(big.Int)
		for j := 0; j < e; j++ {
			if i&j == i {
				rows[i].SetBit(rows[i], j, 1)
			}
		}
	}
	return rows
}

// leftInverse returns a matrix X such that X*rows is the identity, for a
// matrix rows with ncols columns and full column rank. Row c of X selects
// the rows that add up to the c-th unit vector.
func leftInverse(rows []*big.Int, ncols int) []*big.Int {
	m := len(rows)
	work := make([]*big.Int, m)
	tag := make([]*big.Int, m)
	for i := range rows {
		work[i] = new(big.Int).Set(rows[i])
		tag[i] = bigBit(i)
	}
	used := make([]bool, m)
	out := make([]*big.Int, ncols)
	for c := 0; c < ncols; c++ {
		piv := -1
		for i := 0; i < m && piv < 0; i++ {
			if !used[i] && work[i].Bit(c) == 1 {
				piv = i
			}
		}
		if piv < 0 {
			panic("faest: evaluation map is not injective")
		}
		used[piv] = true
		out[c] = tag[piv]
		for i := 0; i < m; i++ {
			if i != piv && work[i].Bit(c) == 1 {
				work[i].Xor(work[i], work[piv])
				tag[i].Xor(tag[i], tag[piv])
			}
		}
	}
	return out
}

// Arithmetic over GF(4) = GF(2)[w]/(w^2+w+1). The element u+v*w is encoded
// as the integer u+2v, so addition is XOR.

var f4MulTable = [4][4]byte{{0, 0, 0, 0}, {0, 1, 2, 3}, {0, 2, 3, 1}, {0, 3, 1, 2}}

func f4Mul(a, b byte) byte { return f4MulTable[a][b] }

func f4Pow(t byte, j int) byte {
	r := byte(1)
	for i := 0; i < j; i++ {
		r = f4Mul(r, t)
	}
	return r
}

// f4PolyMul multiplies two polynomials over GF(4), given by their
// coefficients in increasing order of degree.
func f4PolyMul(a, b []byte) []byte {
	out := make([]byte, len(a)+len(b)-1)
	for i := range a {
		for j := range b {
			out[i+j] ^= f4Mul(a[i], b[j])
		}
	}
	return out
}

// f4PolyMod reduces a modulo the monic polynomial q.
func f4PolyMod(a, q []byte) []byte {
	dq := len(q) - 1
	work := make([]byte, max(len(a), dq))
	copy(work, a)
	for i := len(a) - 1; i >= dq; i-- {
		if c := work[i]; c != 0 {
			for j := 0; j <= dq; j++ {
				work[i-dq+j] ^= f4Mul(c, q[j])
			}
		}
	}
	return work[:dq]
}

func f4PolyEval(p []byte, t byte) byte {
	var r byte
	for i := len(p) - 1; i >= 0; i-- {
		r = f4Mul(r, t) ^ p[i]
	}
	return r
}

// f4Tuples returns all the tuples of m elements of GF(4), with the first
// entry changing slowest.
func f4Tuples(m int) [][]byte {
	out := make([][]byte, 0, 1<<(2*m))
	for idx := 0; idx < 1<<(2*m); idx++ {
		t := make([]byte, m)
		for j := range t {
			t[j] = byte(idx>>(2*(m-1-j))) & 3
		}
		out = append(out, t)
	}
	return out
}

// f4Irreducibles returns the monic irreducible polynomials of degree m over
// GF(4), for m up to 4.
func f4Irreducibles(m int) [][]byte {
	hasRoot := func(p []byte) bool {
		for u := byte(0); u < 4; u++ {
			if f4PolyEval(p, u) == 0 {
				return true
			}
		}
		return false
	}
	var quads [][]byte
	if m == 4 {
		for _, t := range f4Tuples(2) {
			if q := append(t, 1); !hasRoot(q) {
				quads = append(quads, q)
			}
		}
	}
	var out [][]byte
next:
	for _, t := range f4Tuples(m) {
		p := append(t, 1)
		if hasRoot(p) {
			continue
		}
		for _, q := range quads {
			divisible := true
			for _, c := range f4PolyMod(p, q) {
				divisible = divisible && c == 0
			}
			if divisible {
				continue next
			}
		}
		out = append(out, p)
	}
	return out
}

// f4PowersMod returns x^j mod q for j below count.
func f4PowersMod(q []byte, count int) [][]byte {
	dq := len(q) - 1
	cur := make([]byte, dq)
	cur[0] = 1
	cols := make([][]byte, count)
	for i := range cols {
		cols[i] = append([]byte(nil), cur...)
		cur = f4PolyMod(append([]byte{0}, cur...), q)
	}
	return cols
}

// f4MatInv inverts a square matrix over GF(4).
func f4MatInv(m [][]byte) [][]byte {
	n := len(m)
	f4Inv := [4]byte{0, 1, 3, 2}
	a := make([][]byte, n)
	for i := range a {
		a[i] = make([]byte, 2*n)
		copy(a[i], m[i])
		a[i][n+i] = 1
	}
	for c := 0; c < n; c++ {
		piv := c
		for a[piv][c] == 0 {
			piv++
		}
		a[c], a[piv] = a[piv], a[c]
		inv := f4Inv[a[c][c]]
		for j := range a[c] {
			a[c][j] = f4Mul(inv, a[c][j])
		}
		for i := 0; i < n; i++ {
			if f := a[i][c]; i != c && f != 0 {
				for j := range a[i] {
					a[i][j] ^= f4Mul(f, a[c][j])
				}
			}
		}
	}
	out := make([][]byte, n)
	for i := range out {
		out[i] = a[i][n:]
	}
	return out
}

// f4Term is a multiple of the output of a multiplication over GF(4).
type f4Term struct {
	gate  int
	coeff byte
}

// f4FullProduct returns a bilinear algorithm over GF(4) for the product of
// two polynomials with m coefficients, by evaluation at the points of the
// projective line (and, for m = 4, at one place of degree two). gates[l] is
// the linear form applied to both inputs before the l-th multiplication, and
// w recombines the products into the 2m-1 coefficients of the result.
func f4FullProduct(m int) (gates [][]byte, w [][]byte) {
	var ev [][]byte
	var r4 [][]f4Term
	npts := 4
	if m == 2 {
		npts = 2
	}
	for t := 0; t < npts; t++ {
		r4 = append(r4, []f4Term{{len(gates), 1}})
		form, row := make([]byte, m), make([]byte, 2*m-1)
		for j := range form {
			form[j] = f4Pow(byte(t), j)
		}
		for j := range row {
			row[j] = f4Pow(byte(t), j)
		}
		gates, ev = append(gates, form), append(ev, row)
	}
	// The point at infinity.
	r4 = append(r4, []f4Term{{len(gates), 1}})
	form, row := make([]byte, m), make([]byte, 2*m-1)
	form[m-1], row[2*m-2] = 1, 1
	gates, ev = append(gates, form), append(ev, row)

	if m == 4 {
		// One place of degree two, with Karatsuba's formula modulo q2.
		q2 := f4Irreducibles(2)[0]
		beta, alpha := q2[0], q2[1]
		colsIn := f4PowersMod(q2, m)
		r0, r1, r01 := make([]byte, m), make([]byte, m), make([]byte, m)
		for i, c := range colsIn {
			r0[i], r1[i], r01[i] = c[0], c[1], c[0]^c[1]
		}
		ga := len(gates)
		gates = append(gates, r0, r1, r01)
		colsOut := f4PowersMod(q2, 2*m-1)
		e0, e1 := make([]byte, 2*m-1), make([]byte, 2*m-1)
		for i, c := range colsOut {
			e0[i], e1[i] = c[0], c[1]
		}
		ev = append(ev, e0, e1)
		r4 = append(r4,
			[]f4Term{{ga, 1}, {ga + 1, beta}},
			[]f4Term{{ga, 1}, {ga + 1, 1 ^ alpha}, {ga + 2, 1}})
	}

	inv := f4MatInv(ev)
	w = make([][]byte, 2*m-1)
	for k := range w {
		w[k] = make([]byte, len(gates))
		for j, terms := range r4 {
			if c := inv[k][j]; c != 0 {
				for _, t := range terms {
					w[k][t.gate] ^= f4Mul(c, t.coeff)
				}
			}
		}
	}
	return gates, w
}

// Bilinear algorithms over GF(2).

// gate is one bit multiplication: the product of a linear form of the first
// input with a linear form of the second.
type gate struct{ a, b *big.Int }

// alg is a bilinear algorithm: output i is the sum of the gates selected by
// w[i].
type alg struct {
	gates []gate
	w     []*big.Int
}

// precompose applies the linear maps ar and br to the inputs of an algorithm.
func precompose(a *alg, ar, br []*big.Int) *alg {
	gates := make([]gate, len(a.gates))
	for i, g := range a.gates {
		gates[i] = gate{combine(g.a, ar), combine(g.b, br)}
	}
	return &alg{gates, a.w}
}

// Kinds of places.
const (
	placeInf = iota // the place at infinity
	placeLin        // a power of x or of x+1
	placeIrr        // a power of an irreducible polynomial of degree >= 2
)

// place is a place with multiplicity e. For the place at infinity the
// residue of a polynomial is its top e coefficients.
type place struct {
	kind int
	poly uint64
	e    int
}

// Kinds of plans.
const (
	planBase       = iota // one bit multiplication
	planMont5             // Montgomery's formula for five coefficients
	planSplit             // Karatsuba-like split into s blocks of m coefficients
	planCRT               // CRT over small places
	planFull              // short product: truncate a full product
	planShortSplit        // short product: split off the low m coefficients
)

type plan struct {
	kind  int
	s, m  int
	picks []place
}

type costPlan struct {
	gates int
	plan  plan
}

// towerCost is the number of gates of the multiplication in the fields of
// degree 6 and 8, seen as extensions of GF(4).
var towerCost = map[int]int{6: 15, 8: 24}

// crtBuilder caches the intermediate results of one derivation.
type crtBuilder struct {
	irr       map[int][]uint64
	fullCost  map[int]costPlan
	shortCost map[int]costPlan
	fullAlg   map[int]*alg
	shortAlg  map[int]*alg
}

func newCRTBuilder() *crtBuilder {
	return &crtBuilder{
		irr:       map[int][]uint64{},
		fullCost:  map[int]costPlan{},
		shortCost: map[int]costPlan{},
		fullAlg:   map[int]*alg{},
		shortAlg:  map[int]*alg{},
	}
}

func (b *crtBuilder) irreducibles(d int) []uint64 {
	if _, ok := b.irr[d]; !ok {
		b.irr[d] = irreducibles(d)
	}
	return b.irr[d]
}

// costFull returns the number of gates, and how to reach it, for the product
// of two polynomials with n coefficients.
func (b *crtBuilder) costFull(n int) costPlan {
	if c, ok := b.fullCost[n]; ok {
		return c
	}
	var best costPlan
	if n == 1 {
		best = costPlan{1, plan{kind: planBase}}
	} else {
		found := false
		if n == 5 {
			best, found = costPlan{13, plan{kind: planMont5}}, true
		}
		for s := 2; s < n; s++ {
			m := (n + s - 1) / s
			if c := b.costFull(s).gates * b.costFull(m).gates; !found || c < best.gates {
				best, found = costPlan{c, plan{kind: planSplit, s: s, m: m}}, true
			}
		}
		pools := map[int][]uint64{}
		for d := 2; d < n; d++ {
			pools[d] = b.irreducibles(d)
		}
		if c, picks, ok := b.search(2*n-1, n-1, n-1, pools); ok && (!found || c < best.gates) {
			best = costPlan{c, plan{kind: planCRT, picks: picks}}
		}
	}
	b.fullCost[n] = best
	return best
}

// costShort returns the number of gates, and how to reach it, for the
// product modulo x^n of two polynomials with n coefficients.
func (b *crtBuilder) costShort(n int) costPlan {
	if c, ok := b.shortCost[n]; ok {
		return c
	}
	var best costPlan
	if n == 1 {
		best = costPlan{1, plan{kind: planBase}}
	} else {
		best = costPlan{b.costFull(n).gates, plan{kind: planFull}}
		// Writing A = A0 + x^m A1 with 2m >= n, the term A1*B1 vanishes
		// modulo x^n.
		for m := (n + 1) / 2; m < n; m++ {
			if c := b.costFull(m).gates + 2*b.costShort(n-m).gates; c < best.gates {
				best = costPlan{c, plan{kind: planShortSplit, m: m}}
			}
		}
	}
	b.shortCost[n] = best
	return best
}

// costPlace returns the number of gates needed for the residue of a product
// at a place.
func (b *crtBuilder) costPlace(pk place) int {
	if pk.kind != placeIrr {
		return b.costShort(pk.e).gates
	}
	d := bits.Len64(pk.poly) - 1
	if tc, ok := towerCost[d]; ok && pk.e == 1 {
		return min(tc, b.costFull(d).gates)
	}
	return b.costFull(d * pk.e).gates
}

// search picks places of total degree at least target at the lowest total
// cost, using each place with at most one multiplicity. It is an exact
// multiple-choice knapsack. The linear places and the place at infinity may
// have multiplicity up to maxLin, the only irreducible of degree two may be
// raised to powers of degree up to capIrr, and the irreducibles of higher
// degree in pools are used once each, in order.
func (b *crtBuilder) search(target, maxLin, capIrr int, pools map[int][]uint64) (int, []place, bool) {
	type option struct {
		deg, cost int
		picks     []place
	}
	var groups [][]option
	for _, pk := range []place{{placeInf, 0, 0}, {placeLin, 2, 0}, {placeLin, 3, 0}} {
		var opts []option
		for e := 1; e <= maxLin; e++ {
			pk.e = e
			opts = append(opts, option{e, b.costShort(e).gates, []place{pk}})
		}
		if len(opts) > 0 {
			groups = append(groups, opts)
		}
	}
	degrees := make([]int, 0, len(pools))
	for d := range pools {
		degrees = append(degrees, d)
	}
	sort.Ints(degrees)
	for _, d := range degrees {
		pool := pools[d]
		if len(pool) == 0 {
			continue
		}
		var opts []option
		if d == 2 {
			for e := 1; d*e <= capIrr; e++ {
				pk := place{placeIrr, pool[0], e}
				opts = append(opts, option{d * e, b.costPlace(pk), []place{pk}})
			}
		} else {
			per := b.costPlace(place{placeIrr, pool[0], 1})
			for t := 1; t <= min(len(pool), target/d+1); t++ {
				picks := make([]place, t)
				for i := range picks {
					picks[i] = place{placeIrr, pool[i], 1}
				}
				opts = append(opts, option{t * d, t * per, picks})
			}
		}
		if len(opts) > 0 {
			groups = append(groups, opts)
		}
	}

	// dp[deg] is the cheapest choice found of total degree deg, where
	// degrees above the target count as the target.
	type state struct {
		cost  int
		picks []place
	}
	dp := make([]*state, target+1)
	dp[0] = &state{}
	for _, opts := range groups {
		ndp := append([]*state(nil), dp...)
		for deg0, st := range dp {
			if st == nil {
				continue
			}
			for _, o := range opts {
				nd, nc := min(deg0+o.deg, target), st.cost+o.cost
				if ndp[nd] == nil || nc < ndp[nd].cost {
					ndp[nd] = &state{nc, append(append([]place(nil), st.picks...), o.picks...)}
				}
			}
		}
		dp = ndp
	}
	if dp[target] == nil {
		return 0, nil, false
	}
	return dp[target].cost, dp[target].picks, true
}

// mont5 returns Montgomery's formula for the product of two polynomials with
// five coefficients in 13 multiplications (P. L. Montgomery, "Five, six, and
// seven-term Karatsuba-like formulae", IEEE Transactions on Computers 54(3),
// 2005), reduced modulo 2.
func mont5() *alg {
	forms := []int64{
		0b11111, 0b11101, 0b10111, 0b11011, 0b01101, 0b10110, 0b11000,
		0b00011, 0b10001, 0b10000, 0b01000, 0b00010, 0b00001,
	}
	outputs := [][]int{
		{12},
		{7, 11, 12},
		{2, 5, 7, 8, 9, 12},
		{0, 1, 3, 6, 8, 9},
		{0, 4, 5, 6, 7, 9, 10, 11, 12},
		{0, 2, 3, 7, 8, 12},
		{1, 4, 6, 8, 9, 12},
		{6, 9, 10},
		{9},
	}
	a := &alg{}
	for _, m := range forms {
		a.gates = append(a.gates, gate{big.NewInt(m), big.NewInt(m)})
	}
	for _, row := range outputs {
		w := new(big.Int)
		for _, g := range row {
			w.SetBit(w, g, 1)
		}
		a.w = append(a.w, w)
	}
	return a
}

// algFull returns an algorithm for the product of two polynomials with n
// coefficients. It has 2n-1 outputs.
func (b *crtBuilder) algFull(n int) *alg {
	if a, ok := b.fullAlg[n]; ok {
		return a
	}
	var a *alg
	switch pl := b.costFull(n).plan; pl.kind {
	case planBase:
		a = &alg{[]gate{{big.NewInt(1), big.NewInt(1)}}, []*big.Int{big.NewInt(1)}}
	case planMont5:
		a = mont5()
	case planSplit:
		// The inputs are polynomials with s coefficients in y = x^m, each
		// of which is a block of m coefficients. The outer algorithm
		// multiplies the polynomials in y and the inner one the blocks.
		s, m := pl.s, pl.m
		outer, inner := b.algFull(s), b.algFull(m)
		ngi := len(inner.gates)
		a = &alg{}
		for _, og := range outer.gates {
			ar, br := make([]*big.Int, m), make([]*big.Int, m)
			for i := 0; i < m; i++ {
				ar[i], br[i] = new(big.Int), new(big.Int)
				for _, t := range setBits(og.a) {
					if t*m+i < n {
						ar[i].SetBit(ar[i], t*m+i, 1)
					}
				}
				for _, t := range setBits(og.b) {
					if t*m+i < n {
						br[i].SetBit(br[i], t*m+i, 1)
					}
				}
			}
			for _, ig := range inner.gates {
				a.gates = append(a.gates, gate{combine(ig.a, ar), combine(ig.b, br)})
			}
		}
		for q := 0; q < 2*n-1; q++ {
			row := new(big.Int)
			for r := 0; r < 2*s-1; r++ {
				if i := q - r*m; i >= 0 && i <= 2*m-2 {
					for _, o := range setBits(outer.w[r]) {
						row.Xor(row, new(big.Int).Lsh(inner.w[i], uint(o*ngi)))
					}
				}
			}
			a.w = append(a.w, row)
		}
	default: // planCRT
		a = &alg{}
		var residues, ev []*big.Int
		for _, pk := range pl.picks {
			pa, pev := b.algPlace(pk, n, n)
			off := uint(len(a.gates))
			a.gates = append(a.gates, pa.gates...)
			for _, w := range pa.w {
				residues = append(residues, new(big.Int).Lsh(w, off))
			}
			ev = append(ev, pev...)
		}
		x := leftInverse(ev, 2*n-1)
		for q := 0; q < 2*n-1; q++ {
			a.w = append(a.w, combine(x[q], residues))
		}
	}
	b.fullAlg[n] = a
	return a
}

// algShort returns an algorithm for the product modulo x^n of two
// polynomials with n coefficients. It has n outputs.
func (b *crtBuilder) algShort(n int) *alg {
	if a, ok := b.shortAlg[n]; ok {
		return a
	}
	var a *alg
	switch pl := b.costShort(n).plan; pl.kind {
	case planBase:
		a = &alg{[]gate{{big.NewInt(1), big.NewInt(1)}}, []*big.Int{big.NewInt(1)}}
	case planFull:
		full := b.algFull(n)
		a = &alg{full.gates, full.w[:n]}
	default: // planShortSplit
		// A*B = A0*B0 + x^m (A0*B1 + A1*B0) modulo x^n.
		m := pl.m
		unit := func(from, count int) []*big.Int {
			rows := make([]*big.Int, count)
			for i := range rows {
				rows[i] = bigBit(from + i)
			}
			return rows
		}
		lo, lo2, hi2 := unit(0, m), unit(0, n-m), unit(m, n-m)
		g1 := precompose(b.algFull(m), lo, lo)
		short := b.algShort(n - m)
		g2 := precompose(short, lo2, hi2)
		g3 := precompose(short, hi2, lo2)
		o2 := uint(len(g1.gates))
		o3 := o2 + uint(len(g2.gates))
		a = &alg{gates: append(append(append([]gate(nil), g1.gates...), g2.gates...), g3.gates...)}
		for j := 0; j < n; j++ {
			row := new(big.Int)
			if j <= 2*m-2 {
				row.Xor(row, g1.w[j])
			}
			if j >= m {
				row.Xor(row, new(big.Int).Lsh(g2.w[j-m], o2))
				row.Xor(row, new(big.Int).Lsh(g3.w[j-m], o3))
			}
			a.w = append(a.w, row)
		}
	}
	b.shortAlg[n] = a
	return a
}

// algPlace returns an algorithm for the residue at a place of the product of
// a polynomial with na coefficients and one with nb coefficients. It also
// returns the matrix of the residue map on the na+nb-1 coefficients of the
// product, which is needed to interpolate the product from its residues.
func (b *crtBuilder) algPlace(pk place, na, nb int) (*alg, []*big.Int) {
	n2 := na + nb - 1
	switch pk.kind {
	case placeInf:
		// The top e coefficients of the product only depend on the top e
		// coefficients of the inputs: a short product in reverse.
		ra, rb, ev := make([]*big.Int, pk.e), make([]*big.Int, pk.e), make([]*big.Int, pk.e)
		for i := range ev {
			ra[i], rb[i], ev[i] = bigBit(na-1-i), bigBit(nb-1-i), bigBit(n2-1-i)
		}
		return precompose(b.algShort(pk.e), ra, rb), ev
	case placeLin:
		q := ppow(new(big.Int).SetUint64(pk.poly), pk.e)
		ina, inb, ev := reductionRows(q, na), reductionRows(q, nb), reductionRows(q, n2)
		if pk.poly == 3 {
			// For (x+1)^e, substitute y = x+1 to get back to y^e.
			pascal := pascalRows(pk.e)
			sub := func(rows []*big.Int) []*big.Int {
				out := make([]*big.Int, pk.e)
				for i := range out {
					out[i] = combine(pascal[i], rows)
				}
				return out
			}
			ina, inb, ev = sub(ina), sub(inb), sub(ev)
		}
		return precompose(b.algShort(pk.e), ina, inb), ev
	}

	d := bits.Len64(pk.poly) - 1
	if tc, ok := towerCost[d]; ok && pk.e == 1 && tc < b.costFull(d).gates {
		return b.algTower(pk.poly, na, nb)
	}
	// Multiply the two residues in full, then reduce, which is linear.
	q := ppow(new(big.Int).SetUint64(pk.poly), pk.e)
	d = pdeg(q)
	a := precompose(b.algFull(d), reductionRows(q, na), reductionRows(q, nb))
	rout := reductionRows(q, 2*d-1)
	w := make([]*big.Int, d)
	for i := range w {
		w[i] = combine(rout[i], a.w)
	}
	return &alg{a.gates, w}, reductionRows(q, n2)
}

// f4ProductMod returns a bilinear algorithm over GF(4) for the product of two
// polynomials with m coefficients modulo the polynomial qq of degree m: the
// algorithm of f4FullProduct followed by the reduction, which is linear.
func f4ProductMod(m int, qq []byte) (gates, w [][]byte) {
	gates, full := f4FullProduct(m)
	rq := f4PowersMod(qq, 2*m-1)
	w = make([][]byte, m)
	for k := range w {
		w[k] = make([]byte, len(gates))
		for j := 0; j < 2*m-1; j++ {
			if c := rq[j][k]; c != 0 {
				for g := range gates {
					w[k][g] ^= f4Mul(c, full[j][g])
				}
			}
		}
	}
	return gates, w
}

// towerIsomorphism returns the matrix of an isomorphism from GF(2)[y]/q to
// GF(4)[x]/qq, where q has degree 2m and qq degree m: it sends y to a root
// rho of q. Column i of the matrix holds the 2m bits of rho^i, two per
// coefficient.
func towerIsomorphism(q *big.Int, qq []byte) []*big.Int {
	d, m := pdeg(q), len(qq)-1
	one := make([]byte, m)
	one[0] = 1
	tmul := func(x, y []byte) []byte { return f4PolyMod(f4PolyMul(x, y), qq) }

	// Find the first root of q by evaluating q at every element.
	var rho []byte
	for _, cand := range f4Tuples(m) {
		acc := make([]byte, m)
		for i := d; i >= 0; i-- {
			acc = tmul(acc, cand)
			if q.Bit(i) == 1 {
				acc[0] ^= 1
			}
		}
		isRoot := true
		for _, c := range acc {
			isRoot = isRoot && c == 0
		}
		if isRoot {
			rho = cand
			break
		}
	}
	if rho == nil {
		panic("faest: no root in the tower field")
	}

	rows := make([]*big.Int, d)
	for r := range rows {
		rows[r] = new(big.Int)
	}
	pw := one
	for i := 0; i < d; i++ {
		for j, c := range pw {
			for bit := 0; bit < 2; bit++ {
				if c>>bit&1 == 1 {
					rows[2*j+bit].SetBit(rows[2*j+bit], i, 1)
				}
			}
		}
		pw = tmul(pw, rho)
	}
	return rows
}

// algTower returns an algorithm for the residue of a product modulo an
// irreducible polynomial q of degree 2m, for m in {3, 4}. The field
// GF(2)[y]/q is isomorphic to GF(4)[x]/Q for an irreducible Q of degree m
// over GF(4), where the product of two polynomials with m coefficients costs
// 2m-1 (for m = 3) or 8 (for m = 4) multiplications in GF(4), each of which
// is three bit multiplications by Karatsuba's formula.
func (b *crtBuilder) algTower(q64 uint64, na, nb int) (*alg, []*big.Int) {
	q := new(big.Int).SetUint64(q64)
	d := pdeg(q)
	m := d / 2
	qq := f4Irreducibles(m)[0]
	gates4, w4m := f4ProductMod(m, qq)
	mrows := towerIsomorphism(q, qq)
	minv := leftInverse(mrows, d)

	// Reduce each input modulo q and move it to the tower field.
	tower := func(n int) []*big.Int {
		red := reductionRows(q, n)
		out := make([]*big.Int, d)
		for r := range out {
			out[r] = combine(mrows[r], red)
		}
		return out
	}
	trowA, trowB := tower(na), tower(nb)

	// formBits evaluates a GF(4)-linear form on an input in the tower
	// field, returning the two bits p + r*w of the result as linear forms
	// over GF(2).
	formBits := func(form []byte, trow []*big.Int) (p, r *big.Int) {
		p, r = new(big.Int), new(big.Int)
		for j, c := range form {
			pj, rj := trow[2*j], trow[2*j+1]
			if c&1 == 1 { // 1*(pj + rj*w)
				p.Xor(p, pj)
				r.Xor(r, rj)
			}
			if c&2 == 2 { // w*(pj + rj*w) = rj + (pj+rj)*w
				p.Xor(p, rj)
				r.Xor(r, pj)
				r.Xor(r, rj)
			}
		}
		return p, r
	}

	// Each multiplication (pa + ra*w)(pb + rb*w) over GF(4) takes the three
	// gates g0 = pa*pb, g1 = ra*rb and g2 = (pa+ra)(pb+rb), and equals
	// (g0+g1) + (g0+g2)*w.
	a := &alg{}
	comp := make([][2]*big.Int, len(gates4))
	for l, form := range gates4 {
		pa, ra := formBits(form, trowA)
		pb, rb := formBits(form, trowB)
		g := len(a.gates)
		a.gates = append(a.gates, gate{pa, pb}, gate{ra, rb},
			gate{new(big.Int).Xor(pa, ra), new(big.Int).Xor(pb, rb)})
		comp[l][0] = new(big.Int).Or(bigBit(g), bigBit(g+1))
		comp[l][1] = new(big.Int).Or(bigBit(g), bigBit(g+2))
	}
	towOut := make([]*big.Int, d)
	for k := 0; k < m; k++ {
		o0, o1 := new(big.Int), new(big.Int)
		for g, c := range w4m[k] {
			if c&1 == 1 {
				o0.Xor(o0, comp[g][0])
				o1.Xor(o1, comp[g][1])
			}
			if c&2 == 2 {
				o0.Xor(o0, comp[g][1])
				o1.Xor(o1, comp[g][0])
				o1.Xor(o1, comp[g][1])
			}
		}
		towOut[2*k], towOut[2*k+1] = o0, o1
	}
	for r := 0; r < d; r++ {
		a.w = append(a.w, combine(minv[r], towOut))
	}
	return a, reductionRows(q, na+nb-1)
}

// fieldModulus returns the reduction polynomial P_λ of GF(2^λ).
func fieldModulus(lambda int) *big.Int {
	var f *field
	switch lambda {
	case 128:
		f = field128
	case 192:
		f = field192
	default:
		f = field256
	}
	p := bigBit(lambda)
	for _, t := range []uint{0, f.t1, f.t2, f.t3} {
		p.SetBit(p, int(t), 1)
	}
	return p
}

// toWords converts a bit vector with n entries to little-endian words.
func toWords(x *big.Int, n int) []uint64 {
	w := make([]uint64, (n+63)/64)
	buf := x.FillBytes(make([]byte, 8*len(w)))
	for i := range w {
		w[i] = binary.BigEndian.Uint64(buf[len(buf)-8*(i+1):])
	}
	return w
}

func toRows(rows []*big.Int, n int) [][]uint64 {
	out := make([][]uint64, len(rows))
	for i := range rows {
		out[i] = toWords(rows[i], n)
	}
	return out
}

// deriveCRT derives the tables for the given parameters (Appendix B.5).
func deriveCRT(lambda, tau, wGrind int) *crtTables {
	b := newCRTBuilder()
	na, nb := lambda, lambda-wGrind
	n2 := na + nb - 1

	// The tree moduli are the smallest irreducibles of the degrees of the
	// small VOLE instances: tau1 of degree k, then tau0 of degree k-1.
	k, tau1 := nb/tau+1, nb%tau
	var moduli []uint64
	moduli = append(moduli, b.irreducibles(k)[:tau1]...)
	moduli = append(moduli, b.irreducibles(k - 1)[:tau-tau1]...)
	isModulus := map[uint64]bool{}
	for _, m := range moduli {
		isModulus[m] = true
	}

	// The other places make up the remaining λ-1 coefficients. They are
	// taken among the linear places and the place at infinity, with
	// multiplicity up to maxDeg, and the irreducibles of degree up to maxDeg
	// that are not tree moduli.
	const maxDeg = 10
	pools := map[int][]uint64{}
	for d := 2; d <= maxDeg; d++ {
		for _, q := range b.irreducibles(d) {
			if !isModulus[q] {
				pools[d] = append(pools[d], q)
			}
		}
	}
	_, picks, ok := b.search(n2-nb, maxDeg, maxDeg, pools)
	if !ok {
		panic("faest: no set of places found")
	}

	// Stack the residue maps of all places, tree places first.
	bigModuli := make([]*big.Int, len(moduli))
	var ev []*big.Int
	for i, m := range moduli {
		bigModuli[i] = new(big.Int).SetUint64(m)
		ev = append(ev, reductionRows(bigModuli[i], n2)...)
	}
	var gates []gate
	var residues []*big.Int
	for _, pk := range picks {
		pa, pev := b.algPlace(pk, na, nb)
		off := uint(len(gates))
		gates = append(gates, pa.gates...)
		for _, w := range pa.w {
			residues = append(residues, new(big.Int).Lsh(w, off))
		}
		ev = append(ev, pev...)
	}

	// Interpolate the product from its residues and reduce it modulo P_λ.
	x := leftInverse(ev, n2)
	red := reductionRows(fieldModulus(lambda), n2)
	wTree, wGate := make([]*big.Int, lambda), make([]*big.Int, lambda)
	for r := range wTree {
		wTree[r], wGate[r] = new(big.Int), new(big.Int)
		for _, idx := range setBits(combine(red[r], x)) {
			if idx < nb {
				wTree[r].SetBit(wTree[r], idx, 1)
			} else {
				wGate[r].Xor(wGate[r], residues[idx-nb])
			}
		}
	}

	// The CRT lift: column j is the polynomial of degree below λ-wGrind
	// that is x^b modulo its own tree modulus and 0 modulo the others.
	mTree := big.NewInt(1)
	for _, m := range bigModuli {
		mTree = pmul(mTree, m)
	}
	var cols []*big.Int
	for _, m := range bigModuli {
		q, _ := pdivmod(mTree, m)
		e := pmulmod(q, pinvmod(q, m), mTree)
		for bit := 0; bit < pdeg(m); bit++ {
			cols = append(cols, pmulmod(e, bigBit(bit), mTree))
		}
	}
	wCRT := make([]*big.Int, lambda)
	for r := range wCRT {
		wCRT[r] = new(big.Int)
		for j, c := range cols {
			if c.Bit(r) == 1 {
				wCRT[r].SetBit(wCRT[r], j, 1)
			}
		}
	}

	// The right forms of the gates act on the coefficients of Δ. Compose
	// them with the lift, so that they act on the residues of Δ.
	f, g := make([]*big.Int, len(gates)), make([]*big.Int, len(gates))
	for e, gt := range gates {
		f[e], g[e] = gt.a, new(big.Int)
		for j, c := range cols {
			if dot(gt.b, c) == 1 {
				g[e].SetBit(g[e], j, 1)
			}
		}
	}

	t := &crtTables{
		nGates: len(gates),
		f:      toRows(f, na),
		g:      toRows(g, nb),
		wTree:  toRows(wTree, nb),
		wGate:  toRows(wGate, len(gates)),
		wCRT:   toRows(wCRT, nb),
		mTree:  toWords(mTree, nb+1),
	}
	for _, m := range moduli {
		t.moduli = append(t.moduli, uint16(m))
	}
	return t
}
