package faest

import (
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
)

// This file implements the VOLE commitments of FAEST (specification v3.0,
// Sections 5.4, 5.5 and 6.3).
//
// A VOLE correlation is a pair of the signer (u, v) and a pair of the
// verifier (Δ, q) with q = v + u*Δ in GF(2^λ). It commits the signer to u:
// the verifier's q hides u, and opening another value would require guessing
// Δ. The correlations are linear, so the two parties can add committed
// values and multiply them by constants on their own.
//
// The signer commits to seeds with the BAVC and expands them. Once the
// signer is bound to its proof, the verifier's Δ is fixed by a hash, and the
// signer opens all seeds but one per instance, from which the verifier
// computes its q. This is "VOLE in the head".
//
// Two kinds of correlations come out:
//
//   - l correlations for bits u[j], which mask the bits of the witness;
//   - nMask correlations for uniform field elements, which mask the answers
//     of the signer in the consistency checks. They are obtained with the
//     CRT multiplication of crt.go.

// tweakVOLE is added to the instance index to get the PRG tweak of the seed
// expansion, keeping it apart from the tweaks used in the GGM tree.
const tweakVOLE = 1 << 31

// nMaskBytes is the size in bytes of a row of nMask bits.
const nMaskBytes = (nMask + 7) / 8

// getBits returns the n <= 16 bits of b starting at bit offset off.
func getBits(b []byte, off, n int) uint32 {
	var v uint32
	for i := 0; i < 3 && off/8+i < len(b); i++ {
		v |= uint32(b[off/8+i]) << (8 * i)
	}
	return v >> (off % 8) & (1<<n - 1)
}

// orBits sets the n <= 16 bits of b starting at bit offset off to v, assuming
// they are zero.
func orBits(b []byte, off, n int, v uint32) {
	v <<= off % 8
	for i := 0; i < 3 && 8*i < off%8+n; i++ {
		b[off/8+i] |= byte(v >> (8 * i))
	}
}

// bytesToWords converts a bit string to little-endian words.
func bytesToWords(b []byte) []uint64 {
	w := make([]uint64, (len(b)+7)/8)
	for i, x := range b {
		w[i/8] |= uint64(x) << (8 * (i % 8))
	}
	return w
}

// matVec returns the product of a matrix over GF(2) with the vector x, as
// the low bits of a field element. The matrix has at most 256 rows.
func matVec(rows [][]uint64, x []uint64) (out gf) {
	for r, row := range rows {
		var acc uint64
		for i := range row {
			acc ^= row[i] & x[i]
		}
		out[r/64] |= uint64(bits.OnesCount64(acc)&1) << (r % 64)
	}
	return out
}

// decodeChall3 splits the last challenge into the hidden index of each small
// VOLE instance (Figure 5.7). It reports false if the top wGrind bits of the
// challenge are not zero.
func (p *params) decodeChall3(chall3 []byte) ([]uint16, bool) {
	nDelta := p.lambda - p.wGrind
	var top uint32
	for i := nDelta; i < p.lambda; i++ {
		top |= getBits(chall3, i, 1)
	}
	if top != 0 {
		return nil, false
	}
	hidden := make([]uint16, p.tau)
	off := 0
	for i := range hidden {
		hidden[i] = uint16(getBits(chall3, off, p.depth(i)))
		off += p.depth(i)
	}
	return hidden, true
}

// convertToVOLE expands the N = 2^d seeds of one small VOLE instance and
// folds them into the instance's correlation (Figure 5.6). With r_j the
// expansion of seed j, it computes u as the sum of all r_j, and v[t] as the
// sum of the r_j with bit t of j set, so that v is the sum of the j*r_j when
// j is read as an element of GF(2^d).
//
// The verifier calls it without the first seed (first = false) after moving
// seed j to position j xor Δ: it then gets q[t] = v[t] + Δ[t]*u.
//
// seeds holds N seeds of λ bits. u and each of the d columns of v have
// outLen bytes. scratch must have room for N*outLen bytes.
func (p *params) convertToVOLE(u []byte, v [][]byte, seeds []byte, first bool, iv *[ivSize]byte, i int, scratch []byte) {
	n, outLen, d := p.lambdaBytes(), len(v[0]), len(v)
	r := func(j int) []byte { return scratch[j*outLen : (j+1)*outLen] }
	tweak := uint32(i) + tweakVOLE
	if first {
		prg(r(0), seeds[:n], iv, tweak)
	} else {
		clear(r(0))
	}
	for j := 1; j < 1<<d; j++ {
		prg(r(j), seeds[j*n:(j+1)*n], iv, tweak)
	}
	for t := 0; t < d; t++ {
		clear(v[t])
		for j := 0; j < 1<<(d-t-1); j++ {
			subtle.XORBytes(v[t], v[t], r(2*j+1))
			subtle.XORBytes(r(j), r(2*j), r(2*j+1))
		}
	}
	if u != nil {
		copy(u, r(0))
	}
}

// voleCommitment is the signer's side of the VOLE correlations.
type voleCommitment struct {
	bavc  *bavc
	c     []byte    // corrections of the instances 1 to tau-1, l bits each
	cMult []byte    // corrections of the gates, a row of nMult bits per mask
	u     []byte    // the l committed bits
	v     []gf      // their l tags
	uBar  [nMask]gf // the committed field elements
	vBar  [nMask]gf // their tags
}

// clear overwrites the secret values of the commitment.
func (vc *voleCommitment) clear() {
	vc.bavc.clear()
	clear(vc.u)
	clear(vc.v)
	clear(vc.uBar[:])
	clear(vc.vBar[:])
}

// expand runs convertToVOLE on every instance. It returns the columns of the
// matrix [V_0 ... V_(tau-1)]: column start_i+t is the t-th column of
// instance i, of lHat bits. For the signer (us != nil) it also returns the
// vector u_i of every instance.
func (p *params) expand(seeds func(i int) []byte, signer bool, iv *[ivSize]byte) (cols [][]byte, us [][]byte) {
	outLen := (p.lHat + 7) / 8
	nDelta := p.lambda - p.wGrind
	buf := make([]byte, nDelta*outLen)
	cols = make([][]byte, nDelta)
	for j := range cols {
		cols[j] = buf[j*outLen : (j+1)*outLen]
	}
	scratch := make([]byte, outLen<<p.d0)
	if signer {
		us = make([][]byte, p.tau)
	}
	off := 0
	for i := 0; i < p.tau; i++ {
		var u []byte
		if signer {
			u = make([]byte, outLen)
			us[i] = u
		}
		p.convertToVOLE(u, cols[off:off+p.depth(i)], seeds(i), signer, iv, i, scratch)
		off += p.depth(i)
	}
	clear(scratch)
	return cols, us
}

// treeProducts returns, for mask m, the shares of the products of the mask
// and Δ modulo each tree modulus, concatenated (line 17 of Figure 6.2 and
// line 19 of Figure 6.3).
//
// Rows l+m*d0+t, for t below d_i, of instance i hold a correlation for bit t
// of the mask modulo M_i, whose tag is a polynomial with d_i coefficients:
// the bits of that row. Summing x^t times these tags gives the share of the
// product, to be reduced modulo M_i.
func (p *params) treeProducts(cols [][]byte, m int, tab *crtTables) []uint64 {
	out := make([]byte, 8*len(tab.wTree[0]))
	row0 := p.l + m*p.d0
	off := 0
	for i := 0; i < p.tau; i++ {
		d := p.depth(i)
		var acc uint32
		for t := 0; t < d; t++ {
			var row uint32
			for c := 0; c < d; c++ {
				row |= getBits(cols[off+c], row0+t, 1) << c
			}
			acc ^= row << t
		}
		// Reduce modulo M_i without branching on the secret value.
		mod := uint32(tab.moduli[i])
		for bit := 2 * d; bit > d; bit-- {
			acc ^= (mod << (bit - d - 1)) & -(acc >> (bit - 1) & 1)
		}
		orBits(out, off, d, acc)
		off += d
	}
	return bytesToWords(out)
}

// gateLabel returns the wire label of gate e: the sum of the labels of the
// residue bits of Δ that feed the gate. The label of residue bit j is the
// first λ rows of column j.
func gateLabel(labels []gf, g []uint64) (l gf) {
	for w, word := range g {
		for ; word != 0; word &= word - 1 {
			j := 64*w + bits.TrailingZeros64(word)
			gfAdd(&l, &l, &labels[j])
		}
	}
	return l
}

// hashLabel returns H5(iv, e, label), a row of nMask bits (Section 3.3).
func (p *params) hashLabel(iv *[ivSize]byte, e int, label *gf) uint32 {
	var in [ivSize + 4 + 32]byte
	copy(in[:], iv[:])
	binary.LittleEndian.PutUint32(in[ivSize:], uint32(e))
	p.f.store(in[ivSize+4:], label)
	var out [nMaskBytes]byte
	p.hash(out[:], dsH5, in[:ivSize+4+p.lambdaBytes()])
	return uint32(binary.LittleEndian.Uint16(out[:])) & (1<<nMask - 1)
}

// liftRows applies the CRT lift to each of the first l rows of the matrix
// with the given columns, turning a row of λ-wGrind bits into an element of
// GF(2^λ) (line 31 of Figures 6.2 and 6.3).
func (p *params) liftRows(cols [][]byte, tab *crtTables) []gf {
	lBytes := p.l / 8
	out := make([]gf, p.l)
	acc := make([]byte, lBytes)
	nDelta := p.lambda - p.wGrind
	for r := 0; r < nDelta; r++ {
		// Coefficient r of every lifted row is the sum of the columns
		// selected by row r of wCRT, which is public.
		clear(acc)
		for w, word := range tab.wCRT[r] {
			for ; word != 0; word &= word - 1 {
				subtle.XORBytes(acc, acc, cols[64*w+bits.TrailingZeros64(word)][:lBytes])
			}
		}
		for j := range out {
			out[j][r/64] |= uint64(acc[j/8]>>(j%8)&1) << (r % 64)
		}
	}
	clear(acc)
	return out
}

// voleCommit commits to l VOLE correlations for bits and nMask for field
// elements, derived from the root seed r (Figure 6.2).
func (p *params) voleCommit(r []byte, iv *[ivSize]byte) *voleCommitment {
	tab := p.crt()
	n, lBytes := p.lambdaBytes(), p.l/8
	nDelta := p.lambda - p.wGrind
	nMultBytes := (p.nMult + 7) / 8

	vc := &voleCommitment{bavc: p.bavcCommit(r, iv)}
	cols, us := p.expand(func(i int) []byte {
		return vc.bavc.seeds[p.leafOffset(i)*n : p.leafOffset(i+1)*n]
	}, true, iv)

	// Correct the witness rows of every instance to the bits of the first.
	vc.u = append([]byte(nil), us[0][:lBytes]...)
	vc.c = make([]byte, (p.tau-1)*lBytes)
	for i := 1; i < p.tau; i++ {
		subtle.XORBytes(vc.c[(i-1)*lBytes:i*lBytes], vc.u, us[i][:lBytes])
	}

	// The masks. The trees fix a mask modulo the product mTree of the tree
	// moduli, which leaves wGrind bits to be chosen: they come from the
	// PRG, as the quotient of the mask by mTree.
	uHi := make([]byte, (nMask*p.wGrind+7)/8)
	prg(uHi, r, iv, tweakVOLE-1)
	residues := make([][]uint64, nMask)
	for m := range residues {
		uLow := make([]byte, 8*len(tab.wCRT[0]))
		off := 0
		for i := 0; i < p.tau; i++ {
			orBits(uLow, off, p.depth(i), getBits(us[i], p.l+m*p.d0, p.depth(i)))
			off += p.depth(i)
		}
		vc.uBar[m] = matVec(tab.wCRT, bytesToWords(uLow))
		hi := uint64(getBits(uHi, m*p.wGrind, p.wGrind))
		for bit := 0; bit < p.wGrind; bit++ {
			mask := -(hi >> bit & 1)
			for w, word := range tab.mTree {
				vc.uBar[m][w] ^= word << bit & mask
				if bit > 0 && w+1 < p.f.words {
					vc.uBar[m][w+1] ^= word >> (64 - bit) & mask
				}
			}
		}
		clear(uLow)
		residues[m] = p.treeProducts(cols, m, tab)
	}
	clear(uHi)

	// The gates. The first λ rows of the columns are correlations for the
	// first λ witness bits u', one per residue bit of Δ. Read the other
	// way round, they commit the verifier to the bits of Δ under the key u'
	// of the signer: the signer knows the label L0 of the bit g_e(Δ) being
	// 0 and the label L1 = L0 + u' of it being 1, and the verifier knows the
	// one that matches Δ. Hashing the labels gives shares of the bit
	// g_e(Δ)*f_e(mask), once the signer sends a correction bit.
	labels := make([]gf, nDelta)
	for j := range labels {
		labels[j] = p.f.load(cols[j])
	}
	key := p.f.load(vc.u)
	vc.cMult = make([]byte, nMask*nMultBytes)
	gateShares := make([][]uint64, nMask)
	for m := range gateShares {
		gateShares[m] = make([]uint64, len(tab.wGate[0]))
	}
	for e := 0; e < p.nMult; e++ {
		l0 := gateLabel(labels, tab.g[e])
		var l1 gf
		gfAdd(&l1, &l0, &key)
		h0, h1 := p.hashLabel(iv, e, &l0), p.hashLabel(iv, e, &l1)
		for m := 0; m < nMask; m++ {
			var fe uint64
			for w, word := range tab.f[e] {
				fe ^= word & vc.uBar[m][w]
			}
			share := h0 >> m & 1
			corr := share ^ h1>>m&1 ^ uint32(bits.OnesCount64(fe)&1)
			gateShares[m][e/64] |= uint64(share) << (e % 64)
			vc.cMult[m*nMultBytes+e/8] |= byte(corr << (e % 8))
		}
	}
	clear(labels)

	for m := 0; m < nMask; m++ {
		tree := matVec(tab.wTree, residues[m])
		gates := matVec(tab.wGate, gateShares[m])
		gfAdd(&vc.vBar[m], &tree, &gates)
		clear(residues[m])
		clear(gateShares[m])
	}

	vc.v = p.liftRows(cols, tab)
	for _, col := range cols {
		clear(col)
	}
	for _, u := range us {
		clear(u)
	}
	return vc
}

// voleOpening is the verifier's side of the VOLE correlations.
type voleOpening struct {
	com   []byte    // commitment to the seeds, to compare with the signer's
	delta gf        // Δ
	q     []gf      // keys of the l committed bits
	qBar  [nMask]gf // keys of the committed field elements
}

// voleReconstruct recomputes the verifier's side of the correlations from
// the last challenge and the opening of the seeds (Figure 6.3). It reports
// false if the challenge or the opening is malformed.
func (p *params) voleReconstruct(chall3, opening, c, cMult []byte, iv *[ivSize]byte) (*voleOpening, bool) {
	tab := p.crt()
	n, lBytes := p.lambdaBytes(), p.l/8
	nDelta := p.lambda - p.wGrind
	nMultBytes := (p.nMult + 7) / 8

	hidden, ok := p.decodeChall3(chall3)
	if !ok {
		return nil, false
	}
	com, seeds, ok := p.bavcReconstruct(opening, hidden, iv)
	if !ok {
		return nil, false
	}

	// The bits of the hidden indices are the residues Δ' of Δ modulo the
	// tree moduli, and the first λ-wGrind bits of the challenge.
	deltaBits := bytesToWords(chall3)
	deltaBits[(nDelta-1)/64] &= 1<<(uint(nDelta-1)%64+1) - 1
	for i := (nDelta-1)/64 + 1; i < len(deltaBits); i++ {
		deltaBits[i] = 0
	}
	vo := &voleOpening{com: com, delta: matVec(tab.wCRT, deltaBits)}

	// Move seed j of each instance to position j xor Δ_i. Position 0 is
	// the hidden seed, which is not used.
	moved := make([]byte, n<<p.d0)
	next := 0
	cols, _ := p.expand(func(i int) []byte {
		for j := 0; j < 1<<p.depth(i); j++ {
			if j != int(hidden[i]) {
				copy(moved[(j^int(hidden[i]))*n:], seeds[next*n:(next+1)*n])
				next++
			}
		}
		return moved
	}, false, iv)

	// Apply the corrections to the witness rows.
	off := p.depth(0)
	for i := 1; i < p.tau; i++ {
		ci := c[(i-1)*lBytes : i*lBytes]
		for t := 0; t < p.depth(i); t++ {
			if hidden[i]>>t&1 == 1 {
				subtle.XORBytes(cols[off+t][:lBytes], cols[off+t][:lBytes], ci)
			}
		}
		off += p.depth(i)
	}

	labels := make([]gf, nDelta)
	for j := range labels {
		labels[j] = p.f.load(cols[j])
	}
	gateShares := make([][]uint64, nMask)
	for m := range gateShares {
		gateShares[m] = make([]uint64, len(tab.wGate[0]))
	}
	for e := 0; e < p.nMult; e++ {
		var acc uint64
		for w, word := range tab.g[e] {
			acc ^= word & deltaBits[w]
		}
		gamma := uint32(bits.OnesCount64(acc) & 1)
		label := gateLabel(labels, tab.g[e])
		h := p.hashLabel(iv, e, &label)
		for m := 0; m < nMask; m++ {
			corr := uint32(cMult[m*nMultBytes+e/8]) >> (e % 8) & 1
			gateShares[m][e/64] |= uint64(h>>m&1^gamma&corr) << (e % 64)
		}
	}
	for m := 0; m < nMask; m++ {
		tree := matVec(tab.wTree, p.treeProducts(cols, m, tab))
		gates := matVec(tab.wGate, gateShares[m])
		gfAdd(&vo.qBar[m], &tree, &gates)
	}
	vo.q = p.liftRows(cols, tab)
	return vo, true
}
