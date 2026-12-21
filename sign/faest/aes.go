package faest

import "math/bits"

// This file implements the AES and Rijndael block ciphers (specification
// v3.0, Section 4.1) as used by the one-way function of FAEST.
//
// The secret key of FAEST is an input of this cipher, and the signer needs
// the intermediate states to build its witness, so the standard library
// cannot be used here. The implementation follows the definition byte by
// byte and computes the S-box by inversion in GF(2^8) instead of a table
// lookup: its running time and memory accesses do not depend on the data.
//
// A state of Nst columns is stored in column-major order, as in FIPS 197:
// the byte in row r and column c is at index 4c+r.

// sbox returns the AES S-box of x: inversion in GF(2^8) followed by the
// affine map b_i + b_(i+4) + b_(i+5) + b_(i+6) + b_(i+7) + c_i with c = 0x63.
func sbox(x byte) byte {
	y := gf8Inv(x)
	return y ^ bits.RotateLeft8(y, 1) ^ bits.RotateLeft8(y, 2) ^
		bits.RotateLeft8(y, 3) ^ bits.RotateLeft8(y, 4) ^ 0x63
}

// xtime multiplies x by the generator of GF(2^8).
func xtime(x byte) byte { return x<<1 ^ (0x1b & -(x >> 7)) }

// keyExpansion expands a key of nk 32-bit words into the nst*(r+1) words of
// round keys of a cipher with nst columns and r rounds (Figure 4.2).
func keyExpansion(key []byte, nk, nst, r int) []byte {
	w := make([]byte, 4*nst*(r+1))
	copy(w, key[:4*nk])
	rcon := byte(1)
	for i := nk; i < nst*(r+1); i++ {
		var tmp [4]byte
		copy(tmp[:], w[4*(i-1):])
		switch {
		case i%nk == 0:
			tmp = [4]byte{sbox(tmp[1]) ^ rcon, sbox(tmp[2]), sbox(tmp[3]), sbox(tmp[0])}
			rcon = xtime(rcon)
		case nk > 6 && i%nk == 4:
			tmp = [4]byte{sbox(tmp[0]), sbox(tmp[1]), sbox(tmp[2]), sbox(tmp[3])}
		}
		for j := 0; j < 4; j++ {
			w[4*i+j] = w[4*(i-nk)+j] ^ tmp[j]
		}
	}
	return w
}

// subBytes applies the S-box to every byte of the state.
func subBytes(state []byte) {
	for i := range state {
		state[i] = sbox(state[i])
	}
}

// shiftRowsOffset returns by how many columns row r is rotated to the left
// in a state of nst columns.
func shiftRowsOffset(nst, r int) int {
	if nst == 8 && r >= 2 {
		return r + 1
	}
	return r
}

// shiftRows rotates the rows of the state.
func shiftRows(state []byte) {
	nst := len(state) / 4
	var t [32]byte
	copy(t[:], state)
	for r := 1; r < 4; r++ {
		off := shiftRowsOffset(nst, r)
		for c := 0; c < nst; c++ {
			state[4*c+r] = t[4*((c+off)%nst)+r]
		}
	}
}

// mixColumns multiplies every column of the state by the MixColumns matrix.
func mixColumns(state []byte) {
	for c := 0; c+4 <= len(state); c += 4 {
		col := (*[4]byte)(state[c:])
		a0, a1, a2, a3 := col[0], col[1], col[2], col[3]
		all := a0 ^ a1 ^ a2 ^ a3
		col[0] = a0 ^ all ^ xtime(a0^a1)
		col[1] = a1 ^ all ^ xtime(a1^a2)
		col[2] = a2 ^ all ^ xtime(a2^a3)
		col[3] = a3 ^ all ^ xtime(a3^a0)
	}
}

// addRoundKey adds a round key to the state.
func addRoundKey(state, roundKey []byte) {
	for i := range state {
		state[i] ^= roundKey[i]
	}
}

// rijndaelEncrypt encrypts the block in, of len(in)/4 columns, under the
// expanded key rk with r rounds, and writes the result to out (Figure 4.3).
func rijndaelEncrypt(out, in, rk []byte, r int) {
	n := len(in)
	var state [32]byte
	s := state[:n]
	copy(s, in)
	addRoundKey(s, rk)
	for i := 1; i < r; i++ {
		subBytes(s)
		shiftRows(s)
		mixColumns(s)
		addRoundKey(s, rk[n*i:])
	}
	subBytes(s)
	shiftRows(s)
	addRoundKey(s, rk[n*r:])
	copy(out, s)
}
