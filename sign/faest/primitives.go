package faest

import (
	"crypto/aes"
	"encoding/binary"

	"github.com/cloudflare/circl/internal/sha3"
)

// This file implements the symmetric primitives of FAEST (specification
// v3.0, Section 3.3): the hash functions H0 to H5, built from SHAKE, and the
// pseudo-random generator, built from AES in counter mode.

// ivSize is the size in bytes of the initialization vector of the PRG.
const ivSize = 16

// Domain separation bytes appended to the input of each hash function.
const (
	dsH0 = 0 // BAVC commitment key
	dsH1 = 1 // vector commitments
	dsH2 = 8 // dsH2+j is the j-th Fiat-Shamir challenge
	dsH3 = 3 // signing randomness
	dsH4 = 4 // initialization vector
	dsH5 = 5 // CRT gate labels
)

// newHash returns SHAKE128 for λ = 128 and SHAKE256 otherwise.
func (p *params) newHash() sha3.State {
	if p.lambda == 128 {
		return sha3.NewShake128()
	}
	return sha3.NewShake256()
}

// finishHash appends the domain separation byte ds to the input absorbed by
// h and fills each of the outputs in turn.
func finishHash(h *sha3.State, ds byte, outs ...[]byte) {
	_, _ = h.Write([]byte{ds})
	for _, out := range outs {
		_, _ = h.Read(out)
	}
}

// hash fills out with H(in[0] || in[1] || ... || ds).
func (p *params) hash(out []byte, ds byte, in ...[]byte) {
	h := p.newHash()
	for _, x := range in {
		_, _ = h.Write(x)
	}
	finishHash(&h, ds, out)
}

// prg fills out with the output of the pseudo-random generator on a λ-bit
// seed, an initialization vector and a tweak (Figure 3.6). The tweak is added
// to the upper 32 bits of the initialization vector and the block counter to
// its lower 32 bits, both little-endian, so that distinct tweaks and distinct
// blocks never collide.
func prg(out, seed []byte, iv *[ivSize]byte, tweak uint32) {
	// The key size is 16, 24 or 32 bytes, so this cannot fail.
	block, err := aes.NewCipher(seed)
	if err != nil {
		panic(err)
	}
	ctr := *iv
	binary.LittleEndian.PutUint32(ctr[12:], binary.LittleEndian.Uint32(ctr[12:])+tweak)
	base := binary.LittleEndian.Uint32(ctr[:])

	// Each counter block is copied into out and encrypted in place. Passing
	// ctr itself to the cipher, an interface, would move it to the heap on
	// every call.
	i := uint32(0)
	for ; len(out) >= aes.BlockSize; i++ {
		binary.LittleEndian.PutUint32(ctr[:], base+i)
		copy(out, ctr[:])
		block.Encrypt(out[:aes.BlockSize], out[:aes.BlockSize])
		out = out[aes.BlockSize:]
	}
	if len(out) > 0 {
		binary.LittleEndian.PutUint32(ctr[:], base+i)
		last := ctr // on the heap, but only when the output ends mid-block
		block.Encrypt(last[:], last[:])
		copy(out, last[:])
	}
}

// owf evaluates the one-way function of the parameter set on the secret key
// k and the public input x (Section 3.1.1), writing the result to y:
//
//	FAEST-128:     y = AES128_k(x)
//	FAEST-192/256: y = AES_k(x) || AES_k(x + 1)
//	FAEST-EM:      y = Rijndael_x(k) + k
//
// In the first two cases the secret is the cipher key. In the Even-Mansour
// case the public value is the cipher key and the secret is the plaintext.
func (p *params) owf(y, k, x []byte) {
	if p.em {
		rk := keyExpansion(x, p.nk, p.nst, p.rounds)
		rijndaelEncrypt(y, k, rk, p.rounds)
		for i := range k {
			y[i] ^= k[i]
		}
		return
	}
	rk := keyExpansion(k, p.nk, p.nst, p.rounds)
	var in [aes.BlockSize]byte
	copy(in[:], x)
	for b := 0; b < p.beta; b++ {
		rijndaelEncrypt(y[b*aes.BlockSize:], in[:], rk, p.rounds)
		in[0] ^= 1
	}
	clear(rk)
}
