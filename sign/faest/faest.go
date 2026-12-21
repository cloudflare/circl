package faest

import (
	"bytes"
	"encoding/binary"
	"io"
)

// This file implements key generation, signing and verification (specification
// v3.0, Section 8) on byte strings. The exported types are in keys.go.
//
// A signature is a proof of knowledge of the secret key, made non-interactive
// with the Fiat-Shamir transform. The interactive protocol has three
// challenges:
//
//  1. The signer commits to the VOLE correlations. The first challenge picks
//     the universal hash of the VOLE consistency check.
//  2. The signer answers with the hashes of its values and tags, and commits
//     to the witness by sending it masked with the committed bits. The second
//     challenge picks the universal hash of the zero-knowledge proof.
//  3. The signer answers with the hashed constraints. The third challenge is
//     the key Δ of the verifier, in the form of the index of the seed that
//     stays hidden in each small VOLE instance, and the signer opens all the
//     other seeds.
//
// Each challenge is the hash of the previous one and of the signer's
// message. The signature holds the signer's messages and the last challenge,
// from which the verifier recomputes everything else.

// sigSizes returns the sizes in bytes of the parts of a signature, in order:
// the VOLE corrections, the gate corrections, the hash of the committed
// values, the masked witness, the answers of the proof other than the first,
// the opening of the seeds, the last challenge, the seed of the initialization
// vector, and the counter of the last challenge.
func (p *params) sigSizes() [9]int {
	n := p.lambdaBytes()
	return [9]int{
		(p.tau - 1) * p.l / 8, nMask * ((p.nMult + 7) / 8), 4 * n, p.l / 8,
		(dZK - 1) * n, p.openingSize(), n, ivSize, 4,
	}
}

// sigSize returns the size of a signature in bytes.
func (p *params) sigSize() int {
	total := 0
	for _, s := range p.sigSizes() {
		total += s
	}
	return total
}

// splitSig splits a signature into its parts.
func (p *params) splitSig(sig []byte) (parts [9][]byte) {
	for i, s := range p.sigSizes() {
		parts[i], sig = sig[:s:s], sig[s:]
	}
	return parts
}

// validKey reports whether k may be a secret key: its two low bits must not
// both be set (Section 8.1).
func validKey(k []byte) bool { return k[0]&3 != 3 }

// keyGen generates a key pair with randomness from rnd: the secret key k,
// the public input x and the public output y = owf(k, x).
func (p *params) keyGen(rnd io.Reader) (k, x, y []byte, err error) {
	k = make([]byte, p.lambdaBytes())
	for {
		if _, err = io.ReadFull(rnd, k); err != nil {
			return nil, nil, nil, err
		}
		if validKey(k) {
			break
		}
	}
	x = make([]byte, p.owfInSize())
	if _, err = io.ReadFull(rnd, x); err != nil {
		return nil, nil, nil, err
	}
	y = make([]byte, p.owfOutSize())
	p.owf(y, k, x)
	return k, x, y, nil
}

// hashMessage returns mu, the hash of the public key and the message.
func (p *params) hashMessage(x, y, msg []byte) []byte {
	mu := make([]byte, 2*p.lambdaBytes())
	p.hash(mu, dsH2, x, y, msg)
	return mu
}

// consistencyHash returns the hash of the VOLE consistency check on the l
// values bits, or field elements, and the masks: the first dZK-1 masks
// extend the input and the last four hide the output.
func (p *params) consistencyHash(chall1 []byte, values []gf, masks *[nMask]gf) []byte {
	x0 := make([]gf, 0, p.l+dZK-1)
	x0 = append(x0, values...)
	x0 = append(x0, masks[:dZK-1]...)
	h := p.voleHash(chall1, x0, masks[dZK-1:])
	clear(x0)
	out := make([]byte, 4*p.f.size)
	for i := range h {
		p.f.store(out[i*p.f.size:], &h[i])
	}
	return out
}

// sign signs msg with the key k, whose public key is (x, y). rho is the
// randomness of the signature; it may be empty.
func (p *params) sign(msg, k, x, y, rho []byte) []byte {
	n, lBytes := p.lambdaBytes(), p.l/8
	sig := make([]byte, p.sigSize())
	parts := p.splitSig(sig)
	c, cMult, uTilde, d, aTilde, opening, chall3, ivPre, ctr := parts[0], parts[1],
		parts[2], parts[3], parts[4], parts[5], parts[6], parts[7], parts[8]

	// The seed of all the randomness of the signature depends on the key,
	// on the message and on rho, so a failure of the random number generator
	// does not reveal the key.
	mu := p.hashMessage(x, y, msg)
	r := make([]byte, n)
	h := p.newHash()
	_, _ = h.Write(k)
	_, _ = h.Write(mu)
	_, _ = h.Write(rho)
	finishHash(&h, dsH3, r, ivPre)
	var iv [ivSize]byte
	p.hash(iv[:], dsH4, ivPre, mu)

	// First message: the VOLE commitments.
	vc := p.voleCommit(r, &iv)
	clear(r)
	copy(c, vc.c)
	copy(cMult, vc.cMult)
	chall1 := make([]byte, 8*n+8)
	p.hash(chall1, dsH2+1, mu, vc.bavc.com, c, cMult, ivPre)

	// Second message: the consistency check and the masked witness.
	uBits := make([]gf, p.l)
	for i := range uBits {
		uBits[i][0] = uint64(vc.u[i/8] >> (i % 8) & 1)
	}
	copy(uTilde, p.consistencyHash(chall1, uBits, &vc.uBar))
	vTilde := p.consistencyHash(chall1, vc.v, &vc.vBar)
	clear(uBits)
	w := p.extendWitness(k, x)
	for i := 0; i < lBytes; i++ {
		d[i] = w[i] ^ vc.u[i]
	}
	chall2 := make([]byte, 3*n+8)
	p.hash(chall2, dsH2+2, chall1, uTilde, vTilde, d)

	// Third message: the proof.
	a := p.owfProve(w, vc.v, vc.uBar[:dZK-1], vc.vBar[:dZK-1], x, y, chall2)
	clear(w)
	a0 := make([]byte, n)
	p.f.store(a0, &a[0])
	for j := 1; j < dZK; j++ {
		p.f.store(aTilde[(j-1)*n:], &a[j])
	}

	// Last challenge. It is hashed with a counter until its top wGrind bits
	// are zero and the opening it asks for is small enough. Both conditions
	// only depend on values that are in the signature.
	h = p.newHash()
	_, _ = h.Write(chall2)
	_, _ = h.Write(a0)
	_, _ = h.Write(aTilde)
	for i := uint32(0); ; i++ {
		hi := h
		binary.LittleEndian.PutUint32(ctr, i)
		_, _ = hi.Write(ctr)
		finishHash(&hi, dsH2+3, chall3)
		hidden, ok := p.decodeChall3(chall3)
		if !ok {
			continue
		}
		if o, ok := p.bavcOpen(vc.bavc, hidden); ok {
			copy(opening, o)
			break
		}
	}
	vc.clear()
	return sig
}

// verify reports whether sig is a valid signature of msg under the public
// key (x, y). sig must have the size of a signature.
func (p *params) verify(msg, x, y, sig []byte) bool {
	n := p.lambdaBytes()
	parts := p.splitSig(sig)
	c, cMult, uTilde, d, aTilde, opening, chall3, ivPre, ctr := parts[0], parts[1],
		parts[2], parts[3], parts[4], parts[5], parts[6], parts[7], parts[8]

	mu := p.hashMessage(x, y, msg)
	var iv [ivSize]byte
	p.hash(iv[:], dsH4, ivPre, mu)

	// The verifier's side of the VOLE correlations. This rejects a
	// challenge whose grinding bits are not zero.
	vo, ok := p.voleReconstruct(chall3, opening, c, cMult, &iv)
	if !ok {
		return false
	}
	chall1 := make([]byte, 8*n+8)
	p.hash(chall1, dsH2+1, mu, vo.com, c, cMult, ivPre)

	// The hash of the signer's tags, deduced from the hash of the keys and
	// the hash of the signer's values: v = q + u*Δ.
	vTilde := p.consistencyHash(chall1, vo.q, &vo.qBar)
	var t gf
	for i := 0; i < 4; i++ {
		u := p.f.load(uTilde[i*n:])
		q := p.f.load(vTilde[i*n:])
		p.f.mul(&t, &u, &vo.delta)
		gfAdd(&t, &t, &q)
		p.f.store(vTilde[i*n:], &t)
	}
	chall2 := make([]byte, 3*n+8)
	p.hash(chall2, dsH2+2, chall1, uTilde, vTilde, d)

	// The first answer of the proof is not in the signature: recompute the
	// value it must have, and check that it leads to the same challenge.
	a := make([]gf, dZK-1)
	for j := range a {
		a[j] = p.f.load(aTilde[j*n:])
	}
	a0v := p.owfVerify(d, vo.q, vo.qBar[:dZK-1], x, y, chall2, &vo.delta, a)
	a0 := make([]byte, n)
	p.f.store(a0, &a0v)
	want := make([]byte, n)
	p.hash(want, dsH2+3, chall2, a0, aTilde, ctr)
	return bytes.Equal(want, chall3)
}
