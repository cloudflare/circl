// Code generated from ntruhps2048677/internal/kem.go by gen.go

package internal

import (
	"bytes"
	"crypto/subtle"

	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/kem"
)

// Layout of a packed private key:
//
//	[0, fpOff)          f, ternary-encoded
//	[fpOff, invhOff)    f^-1 in S3, ternary-encoded
//	[invhOff, prfOff)   h^-1 in Sq
//	[prfOff, end)       PRF key used for implicit rejection
const (
	fpOff   = PackTrinaryBytes
	invhOff = 2 * PackTrinaryBytes
	prfOff  = OwcpaSecretKeyBytes
)

// PublicKey is an NTRU public key.
type PublicKey struct {
	packed [PublicKeySize]byte
	h      Poly
}

// PrivateKey is an NTRU private key.
type PrivateKey struct {
	packed [PrivateKeySize]byte

	// f is lifted to Zq; fp = f^-1 in S3 form; invh = h^-1 in Sq.
	f, fp, invh Poly
	prf         [PRFKeyBytes]byte
	pk          PublicKey
}

// NewKeyFromRand derives a public/private key pair deterministically from
// the random bytes in rand: the first SampleFgBytes bytes are the input of
// the key generation sampler and the remaining PRFKeyBytes bytes are the PRF
// key used for implicit rejection.
func NewKeyFromRand(rand *[KeygenRandBytes]byte) (*PublicKey, *PrivateKey) {
	f, fp, invh, h := owcpaKeypair((*[SampleFgBytes]byte)(rand[:SampleFgBytes]))

	sk := new(PrivateKey)
	s3ToBytes(sk.packed[:fpOff], &f)
	s3ToBytes(sk.packed[fpOff:invhOff], &fp)
	sqToBytes(sk.packed[invhOff:prfOff], &invh)
	copy(sk.packed[prfOff:], rand[SampleFgBytes:])
	sk.decode()

	var packedPk [PublicKeySize]byte
	rqSumZeroToBytes(packedPk[:], &h)
	sk.pk.unpack(&packedPk)

	pk := new(PublicKey)
	*pk = sk.pk
	return pk, sk
}

// EncapsulateTo generates a shared key and a ciphertext encapsulating it for
// pk, using seed as the input of the sampler of r and m. It writes the
// shared key to ss and the ciphertext to ct.
func (pk *PublicKey) EncapsulateTo(
	ct *[CiphertextSize]byte,
	ss *[SharedKeySize]byte,
	seed *[SampleRmBytes]byte,
) {
	var r, m Poly
	var rm [OwcpaMsgBytes]byte

	sampleRm(&r, &m, seed)

	s3ToBytes(rm[:PackTrinaryBytes], &r)
	s3ToBytes(rm[PackTrinaryBytes:], &m)
	h := sha3.New256()
	_, _ = h.Write(rm[:])
	_, _ = h.Read(ss[:])

	z3ToZq(&r)
	owcpaEnc(ct, &r, &m, &pk.h)
}

// DecapsulateTo computes the shared key encapsulated in ct for sk and writes
// it to ss. Invalid ciphertexts are implicitly rejected: ss is then set to
// SHA3-256(prf ‖ ct).
func (sk *PrivateKey) DecapsulateTo(ss *[SharedKeySize]byte, ct *[CiphertextSize]byte) {
	var rm [OwcpaMsgBytes]byte

	// If fail = 0 then ct = Enc(h, rm); there is no need to re-encapsulate.
	fail := owcpaDec(&rm, ct, sk)

	// k = SHA3-256(rm)
	var k [SharedKeySize]byte
	h := sha3.New256()
	_, _ = h.Write(rm[:])
	_, _ = h.Read(k[:])

	// rej = SHA3-256(secret PRF key ‖ input ciphertext)
	var rej [SharedKeySize]byte
	h.Reset()
	_, _ = h.Write(sk.prf[:])
	_, _ = h.Write(ct[:])
	_, _ = h.Read(rej[:])

	subtle.ConstantTimeCopy(fail, k[:], rej[:])
	*ss = k
}

// Pack writes the packed public key to buf.
func (pk *PublicKey) Pack(buf *[PublicKeySize]byte) {
	*buf = pk.packed
}

// Unpack sets pk to the public key packed in buf.
//
// Returns kem.ErrPubKey if the unused padding bits of the final byte are not
// zero. This is stricter than draft-fluhrer-cfrg-ntru-04, which ignores
// them.
func (pk *PublicKey) Unpack(buf *[PublicKeySize]byte) error {
	// Public data: branching is fine.
	if paddingBits(buf) != 0 {
		return kem.ErrPubKey
	}
	pk.unpack(buf)
	return nil
}

// unpack sets pk to the public key packed in buf without validation.
func (pk *PublicKey) unpack(buf *[PublicKeySize]byte) {
	pk.packed = *buf
	rqSumZeroFromBytes(&pk.h, buf[:])
}

// Equal returns whether pk and other are equal.
func (pk *PublicKey) Equal(other *PublicKey) bool {
	return bytes.Equal(pk.packed[:], other.packed[:])
}

// Pack writes the packed private key to buf.
func (sk *PrivateKey) Pack(buf *[PrivateKeySize]byte) {
	*buf = sk.packed
}

// Public returns a copy of the public key corresponding to sk.
func (sk *PrivateKey) Public() *PublicKey {
	pk := sk.pk
	return &pk
}

// Equal returns whether sk and other are equal, in constant time.
func (sk *PrivateKey) Equal(other *PrivateKey) bool {
	return subtle.ConstantTimeCompare(sk.packed[:], other.packed[:]) == 1
}

// Unpack sets sk to the private key packed in buf and recomputes the
// corresponding public key.
//
// Returns kem.ErrPrivKey unless all of the following hold:
//   - the ternary polynomials f and fp are canonically encoded (as produced
//     by Pack);
//   - the unused padding bits of the packed h^-1 are zero;
//   - f*fp = 1 in S3 = Z_3[x]/(Phi_N);
//   - h^-1 is invertible modulo (q, Phi_N): h*h^-1 = 1 for the public key h
//     recomputed from it; and
//   - f matches h: every coefficient of f*h modulo (q, x^N - 1) is in
//     {0, +-3} (NTRU-HPS), so that f*h = 3*g for a ternary g, or in
//     {0, +-3, +-6} (NTRU-HRSS). For NTRU-HRSS this bounds the differences
//     of consecutive coefficients of g in f*h = 3*(x-1)*g, but does not
//     ensure that g itself is ternary.
//
// The PRF key is not checked. All checks run in constant time and are
// combined into a single result. sk is left unchanged on error.
func (sk *PrivateKey) Unpack(buf *[PrivateKeySize]byte) error {
	// Decoding a malformed key is harmless, so every check runs and the
	// result is branched on only once, at the end.
	bad := checkEncodings(buf)

	var tmp PrivateKey
	tmp.packed = *buf
	tmp.decode()

	// tmp.f is lifted to Zq, so decode the S3 form of f again.
	var f3 Poly
	s3FromBytes(&f3, buf[:fpOff])
	bad |= checkS3Inverse(&f3, &tmp.fp)

	h := publicPolyFromInvh(&tmp.invh)
	var packedPk [PublicKeySize]byte
	rqSumZeroToBytes(packedPk[:], &h)
	tmp.pk.unpack(&packedPk)

	bad |= checkSqInverse(&tmp.pk.h, &tmp.invh)
	bad |= checkFMatchesH(&tmp.f, &tmp.pk.h)

	if bad != 0 {
		return kem.ErrPrivKey
	}
	*sk = tmp
	return nil
}

// decode sets the cached polynomials and PRF key of sk from sk.packed.
func (sk *PrivateKey) decode() {
	s3FromBytes(&sk.f, sk.packed[:fpOff])
	z3ToZq(&sk.f)
	s3FromBytes(&sk.fp, sk.packed[fpOff:invhOff])
	sqFromBytes(&sk.invh, sk.packed[invhOff:prfOff])
	copy(sk.prf[:], sk.packed[prfOff:])
}

// checkEncodings returns 0 if the ternary polynomials and the packed h^-1 in
// buf are canonically encoded, and a non-zero value otherwise.
func checkEncodings(buf *[PrivateKeySize]byte) uint32 {
	return s3CheckBytes(buf[:fpOff]) |
		s3CheckBytes(buf[fpOff:invhOff]) |
		paddingBits((*[PublicKeySize]byte)(buf[invhOff:prfOff]))
}

// s3CheckBytes returns 0 if msg (PackTrinaryBytes bytes) is a canonical
// encoding produced by s3ToBytes, and a non-zero value otherwise, in
// constant time.
func s3CheckBytes(msg []byte) uint32 {
	var bad uint32
	// Each full byte encodes five coefficients: it must be < 3^5 = 243.
	for i := range PackDeg / 5 {
		bad |= (242 - uint32(msg[i])) >> 31
	}
	// The final partial byte encodes PackDeg%5 coefficients.
	if PackDeg%5 != 0 {
		bound := uint32(1)
		for range PackDeg % 5 {
			bound *= 3
		}
		bad |= (bound - 1 - uint32(msg[PackDeg/5])) >> 31
	}
	return bad
}

// checkS3Inverse returns 0 if f*fp = 1 in S3 = Z_3[x]/(Phi_N), and a
// non-zero value otherwise. Both polynomials are in S3 form.
func checkS3Inverse(f, fp *Poly) uint32 {
	var p Poly
	s3Mul(&p, f, fp)
	return differsFromOne(&p, 0xffff)
}

// checkSqInverse returns 0 if h*invh = 1 modulo (q, Phi_N), and a non-zero
// value otherwise.
func checkSqInverse(h, invh *Poly) uint32 {
	var p Poly
	sqMul(&p, h, invh)
	return differsFromOne(&p, Q-1)
}

// checkFMatchesH returns 0 if f belongs to h, and a non-zero value
// otherwise; f is lifted to Zq.
//
// Key generation sets h = 3*g'/f modulo (q, Phi_N), where g' = g (HPS) or
// (x-1)*g (HRSS) for a ternary g with g[N-1] = 0. As N is odd,
// Z_q[x]/(x^N - 1) is the product of Z_q[x]/(x - 1) and Z_q[x]/(Phi_N). Both
// f*h and 3*g' vanish at x = 1 (h(1) = 0 by construction, HPS g has as many
// ones as minus ones), so f*h = 3*g' holds exactly in Z_q[x]/(x^N - 1). Its
// coefficients are thus in {0, +-3} (HPS) or {0, +-3, +-6} (HRSS) modulo q.
func checkFMatchesH(f, h *Poly) uint32 {
	var p Poly
	rqMul(&p, h, f)

	var bad uint32
	for i := range N {
		c := modQ(p[i])
		ok := ctEq(c, 0) | ctEq(c, 3) | ctEq(c, Q-3)
		if !HPS {
			ok |= ctEq(c, 6) | ctEq(c, Q-6)
		}
		bad |= ok ^ 1
	}
	return bad
}

// differsFromOne returns 0 if the coefficients of p, each ANDed with mask,
// are those of the constant polynomial 1, and a non-zero value otherwise.
func differsFromOne(p *Poly, mask uint16) uint32 {
	bad := uint32((p[0] ^ 1) & mask)
	for i := 1; i < N; i++ {
		bad |= uint32(p[i] & mask)
	}
	return bad
}

// publicPolyFromInvh returns the public polynomial h from invh = h^-1 in Sq:
// the unique representative of invh^-1 mod (q, Phi_N) whose coefficients sum
// to zero, obtained by adding a multiple c of Phi_N = 1 + x + ... + x^(N-1).
func publicPolyFromInvh(invh *Poly) (h Poly) {
	var b Poly
	rqInv(&b, invh)
	var sum uint16
	for i := range N {
		sum += b[i]
	}
	c := -sum * nInv()
	for i := range N {
		h[i] = b[i] + c
	}
	return h
}

// nInv returns N^-1 modulo 2^16.
func nInv() uint16 {
	// N*N = 1 mod 8 for odd N; each Newton step doubles the number of
	// correct low bits.
	inv := uint16(N)
	for range 4 {
		inv *= 2 - uint16(N)*inv
	}
	return inv
}
