package faest

import (
	"encoding/binary"
)

// This file implements the batch all-but-one vector commitment (BAVC) of
// FAEST (specification v3.0, Sections 5.1 to 5.3).
//
// The signer commits to L pseudo-random seeds that are the leaves of one
// binary tree (the GGM construction): every node is expanded into its two
// children with a length-doubling PRG, starting from a single root. The
// leaves are split into tau vectors, one per small VOLE instance. Later the
// signer opens all seeds but one in each vector by revealing the few inner
// nodes from which exactly those seeds can be recomputed.
//
// Nodes are numbered in heap order: the root is 0, and the children of node
// a are 2a+1 and 2a+2. The leaves are the nodes L-1 to 2L-2.

// bavc is the state of the committer.
type bavc struct {
	com   []byte // commitment to all vectors, 2λ bits
	nodes []byte // nodes of the tree, 2L-1 of λ bits each
	coms  []byte // commitments to the leaves, grouped by vector
	seeds []byte // seeds of the leaves, grouped by vector
}

// clear overwrites the secret parts of the state.
func (b *bavc) clear() {
	clear(b.nodes)
	clear(b.seeds)
}

// posInTree returns the index of the tree node that holds the j-th entry of
// the i-th vector (Figure 5.2). Entries with the same index j are next to
// each other, so that the openings of different vectors share inner nodes.
func (p *params) posInTree(i, j int) int {
	half := 1 << (p.k - 1)
	if j < half {
		return p.leaves - 1 + p.tau*j + i
	}
	return p.leaves - 1 + p.tau*half + p.tau1*(j-half) + i
}

// leafCommit derives the seed sd and the commitment com of a leaf from the
// tree node r (Figure 5.3).
//
// For FAEST the node is expanded to 4λ bits (sd, x): sd is the seed and the
// commitment is sd*u + x in GF(2^3λ), where u is a public key derived from
// the initialization vector. This is statistically binding. For FAEST-EM
// the seed is the node itself and the commitment is 2λ bits of PRG output.
//
// buf is scratch space of 4λ bits for the expansion, which the caller
// allocates once for all leaves and clears afterwards. It is not used for
// FAEST-EM.
func (p *params) leafCommit(sd, com, r []byte, iv *[ivSize]byte, tweak uint32, uhash []uint64, buf []byte) {
	n := p.lambdaBytes()
	if p.em {
		prg(com[:2*n], r, iv, tweak)
		copy(sd, r)
		return
	}
	x := buf[:4*n]
	prg(x, r, iv, tweak)
	copy(sd, x[:n])

	x0 := p.f.load(x)
	var h [12]uint64
	w := 3 * p.f.words
	p.f.mulWide(h[:w], uhash, &x0)
	for i := 0; i < w; i++ {
		h[i] ^= binary.LittleEndian.Uint64(x[n+8*i:])
		binary.LittleEndian.PutUint64(com[8*i:], h[i])
	}
}

// leafHashKey returns the public key of the leaf commitments, H0(iv), as an
// element of GF(2^3λ). It is nil for FAEST-EM, which does not use one.
func (p *params) leafHashKey(iv *[ivSize]byte) []uint64 {
	if p.em {
		return nil
	}
	var buf [3 * 32]byte
	b := buf[:3*p.lambdaBytes()]
	p.hash(b, dsH0, iv[:])
	u := make([]uint64, 3*p.f.words)
	for i := range u {
		u[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	return u
}

// hashLeaves returns the commitment to all vectors given the commitments to
// their leaves: H1 of the concatenation of H1 of each vector.
func (p *params) hashLeaves(coms []byte) []byte {
	n, cs := p.lambdaBytes(), p.comSize()
	com := make([]byte, 2*n)
	outer := p.newHash()
	var h [2 * 32]byte
	for i := 0; i < p.tau; i++ {
		lo, hi := p.leafOffset(i), p.leafOffset(i+1)
		p.hash(h[:2*n], dsH1, coms[lo*cs:hi*cs])
		_, _ = outer.Write(h[:2*n])
	}
	finishHash(&outer, dsH1, com)
	return com
}

// bavcCommit commits to the tau vectors of seeds derived from the root seed
// r (Figure 5.4).
func (p *params) bavcCommit(r []byte, iv *[ivSize]byte) *bavc {
	n, cs, l := p.lambdaBytes(), p.comSize(), p.leaves
	b := &bavc{
		nodes: make([]byte, (2*l-1)*n),
		coms:  make([]byte, l*cs),
		seeds: make([]byte, l*n),
	}
	copy(b.nodes, r)
	for a := 0; a < l-1; a++ {
		prg(b.nodes[(2*a+1)*n:(2*a+3)*n], b.nodes[a*n:(a+1)*n], iv, uint32(a))
	}

	uhash := p.leafHashKey(iv)
	buf := make([]byte, 4*n)
	for i := 0; i < p.tau; i++ {
		off, tweak := p.leafOffset(i), uint32(i+l-1)
		for j := 0; j < 1<<p.depth(i); j++ {
			a := p.posInTree(i, j)
			p.leafCommit(b.seeds[(off+j)*n:], b.coms[(off+j)*cs:], b.nodes[a*n:(a+1)*n], iv, tweak, uhash, buf)
		}
	}
	clear(buf)
	b.com = p.hashLeaves(b.coms)
	return b
}

// bavcOpen opens every seed except the one at index hidden[i] of the i-th
// vector (Figure 5.4). The opening holds the commitments to the hidden
// leaves, followed by the nodes that are siblings of the paths from the root
// to the hidden leaves. It reports false if the opening would need more than
// tOpen nodes, in which case the signer asks for another challenge.
func (p *params) bavcOpen(b *bavc, hidden []uint16) ([]byte, bool) {
	n, cs, l := p.lambdaBytes(), p.comSize(), p.leaves
	marked := make([]bool, 2*l-1)
	nh := 0
	for i := 0; i < p.tau; i++ {
		a := p.posInTree(i, int(hidden[i]))
		marked[a] = true
		nh++
		for a > 0 && !marked[(a-1)/2] {
			a = (a - 1) / 2
			marked[a] = true
			nh++
		}
	}
	if nh-2*p.tau+1 > p.tOpen {
		return nil, false
	}

	opening := make([]byte, 0, p.openingSize())
	for i := 0; i < p.tau; i++ {
		j := p.leafOffset(i) + int(hidden[i])
		opening = append(opening, b.coms[j*cs:(j+1)*cs]...)
	}
	for i := l - 2; i >= 0; i-- {
		if marked[2*i+1] != marked[2*i+2] {
			a := 2*i + 1
			if marked[a] {
				a++
			}
			opening = append(opening, b.nodes[a*n:(a+1)*n]...)
		}
	}
	return opening[:p.openingSize()], true
}

// bavcReconstruct recomputes the commitment and the opened seeds from an
// opening (Figure 5.5). The seeds are returned grouped by vector, with the
// hidden seed of each vector left out. It reports false if the opening is
// malformed.
func (p *params) bavcReconstruct(opening []byte, hidden []uint16, iv *[ivSize]byte) (com, seeds []byte, ok bool) {
	n, cs, l := p.lambdaBytes(), p.comSize(), p.leaves
	hiddenComs, rest := opening[:p.tau*cs], opening[p.tau*cs:]

	marked := make([]bool, 2*l-1)
	for i := 0; i < p.tau; i++ {
		marked[p.posInTree(i, int(hidden[i]))] = true
	}
	nodes := make([]byte, (2*l-1)*n)
	for i := l - 2; i >= 0; i-- {
		marked[i] = marked[2*i+1] || marked[2*i+2]
		if marked[2*i+1] != marked[2*i+2] {
			if len(rest) == 0 {
				return nil, nil, false
			}
			a := 2*i + 1
			if marked[a] {
				a++
			}
			copy(nodes[a*n:(a+1)*n], rest)
			rest = rest[n:]
		}
	}
	for _, x := range rest {
		if x != 0 {
			return nil, nil, false
		}
	}

	for i := 0; i < l-1; i++ {
		if !marked[i] {
			prg(nodes[(2*i+1)*n:(2*i+3)*n], nodes[i*n:(i+1)*n], iv, uint32(i))
		}
	}

	uhash := p.leafHashKey(iv)
	coms := make([]byte, l*cs)
	seeds = make([]byte, 0, (l-p.tau)*n)
	buf := make([]byte, 4*n)
	var sd [32]byte
	for i := 0; i < p.tau; i++ {
		off, tweak := p.leafOffset(i), uint32(i+l-1)
		for j := 0; j < 1<<p.depth(i); j++ {
			a := p.posInTree(i, j)
			if marked[a] {
				copy(coms[(off+j)*cs:], hiddenComs[i*cs:(i+1)*cs])
				continue
			}
			p.leafCommit(sd[:n], coms[(off+j)*cs:], nodes[a*n:(a+1)*n], iv, tweak, uhash, buf)
			seeds = append(seeds, sd[:n]...)
		}
	}
	return p.hashLeaves(coms), seeds, true
}
