// Code generated from sntrup761/internal/kem.go by gen.go

package internal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"crypto/subtle"
	"io"

	"github.com/cloudflare/circl/kem"
)

// PublicKey is an NTRU Prime public key together with its decoded form.
type PublicKey struct {
	packed [PublicKeySize]byte
	poly   [P]int16        // sntrup: h; ntrulpr: A
	gen    [P]int16        // ntrulpr only: Generator(S)
	cache  [HashBytes]byte // Hash4(packed)
}

// PrivateKey is an NTRU Prime private key together with its decoded form.
type PrivateKey struct {
	packed [PrivateKeySize]byte
	f      [P]int8 // sntrup: f; ntrulpr: a
	ginv   [P]int8 // sntrup only: 1/g in R3
	rho    [InputsBytes]byte
	pk     PublicKey
}

// Layout of a packed private key:
//
//	[0, pkOff)          secret polynomials: f (sntrup: then 1/g), small-encoded
//	[pkOff, rhoOff)     public key
//	[rhoOff, hashOff)   rho, the secret used for implicit rejection
//	[hashOff, end)      Hash4(public key)
const (
	pkOff   = SecretKeysBytes
	rhoOff  = pkOff + PublicKeySize
	hashOff = rhoOff + InputsBytes
)

// hashPrefix sets out to the first 32 bytes of SHA-512(x). The caller has
// already written the domain-separation prefix byte to x[0].
func hashPrefix(out *[HashBytes]byte, x []byte) {
	h := sha512.Sum512(x)
	copy(out[:], h[:HashBytes])
}

// hash4 sets out = Hash4(pk).
func hash4(out *[HashBytes]byte, pk *[PublicKeySize]byte) {
	var x [1 + PublicKeySize]byte
	x[0] = 4
	copy(x[1:], pk[:])
	hashPrefix(out, x[:])
}

// hash3 sets out = Hash3(rEnc). Used by sntrup only.
func hash3(out *[HashBytes]byte, rEnc *[InputsBytes]byte) {
	var x [1 + InputsBytes]byte
	x[0] = 3
	copy(x[1:], rEnc[:])
	hashPrefix(out, x[:])
}

// hashInputs sets out to the 32-byte string that represents rEnc in
// HashConfirm and HashSession: rEnc itself for ntrulpr (InputsBytes ==
// HashBytes) and Hash3(rEnc) for sntrup.
func hashInputs(out *[HashBytes]byte, rEnc *[InputsBytes]byte) {
	if LPR {
		copy(out[:], rEnc[:])
	} else {
		hash3(out, rEnc)
	}
}

// hashConfirm sets out = HashConfirm(rEnc, pk), where cache = Hash4(pk).
func hashConfirm(out *[ConfirmBytes]byte, rEnc *[InputsBytes]byte, cache *[HashBytes]byte) {
	var x [1 + 2*HashBytes]byte
	x[0] = 2
	hashInputs((*[HashBytes]byte)(x[1:1+HashBytes]), rEnc)
	copy(x[1+HashBytes:], cache[:])
	hashPrefix(out, x[:])
}

// hashSession sets out = HashSession(b, rEnc, ct).
func hashSession(out *[SharedKeySize]byte, b byte, rEnc *[InputsBytes]byte, ct *[CiphertextSize]byte) {
	var x [1 + HashBytes + CiphertextSize]byte
	x[0] = b
	hashInputs((*[HashBytes]byte)(x[1:1+HashBytes]), rEnc)
	copy(x[1+HashBytes:], ct[:])
	hashPrefix(out, x[:])
}

// expand sets L to the P little-endian words of the AES-256-CTR keystream
// for key k and an all-zero nonce. Used by ntrulpr only.
//
// crypto/aes is constant-time only with hardware AES; see the package
// documentation of github.com/cloudflare/circl/kem/ntruprime.
func expand(L *[P]uint32, k *[32]byte) {
	block, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err) // unreachable: k is a valid AES-256 key
	}
	var nonce [aes.BlockSize]byte // all-zero nonce, as specified
	var buf [4 * P]byte
	cipher.NewCTR(block, nonce[:]).XORKeyStream(buf[:], buf[:]) //nolint:gosec // G407: the fixed nonce is part of the spec
	wordsFromBytes(L, buf[:])
}

// generator sets G = Generator(k). Used by ntrulpr only; k is public.
func generator(G *[P]int16, k *[SeedsBytes]byte) {
	var L [P]uint32
	expand(&L, k)
	for i := range P {
		G[i] = int16(uint32ModUint14(L[i], Q)) - Q12
	}
}

// hashShort sets out = HashShort(r). Used by ntrulpr only.
func hashShort(out, r *[P]int8) {
	var x [1 + InputsBytes]byte
	x[0] = 5
	inputsEncode((*[InputsBytes]byte)(x[1:]), r)
	var h [HashBytes]byte
	hashPrefix(&h, x[:])
	var L [P]uint32
	expand(&L, &h)
	shortFromList(out, &L)
}

// top returns Top(C). Used by ntrulpr only.
func top(C int16) int8 {
	return int8((Tau1*(int32(C)+Tau0) + 16384) >> 15)
}

// right returns Right(T). Used by ntrulpr only.
func right(T int8) int16 {
	return fqFreeze(Tau3*int32(T) - Tau2)
}

// GenerateKeyPair generates a key pair using randomness from rand.
//
// The reads from rand follow the reference randombytes calls, except that
// each run of P urandom32 calls is a single read of 4*P bytes:
//   - sntrup: 4*P bytes per candidate g until one is invertible in R3,
//     then 4*P bytes for f, then InputsBytes bytes for rho.
//   - ntrulpr: 32 bytes for the seed S, then 4*P bytes for a, then 32 bytes
//     for rho.
//
// Errors from io.ReadFull(rand, …) are returned unchanged.
//
// The key pair is built directly from the values computed during key
// generation; it is not passed through PrivateKey.Unpack, whose checks a
// freshly generated key satisfies by construction.
func GenerateKeyPair(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	sk := new(PrivateKey)
	var err error
	if LPR {
		err = sk.generateLPR(rand)
	} else {
		err = sk.generateSntrup(rand)
	}
	if err != nil {
		return nil, nil, err
	}

	pk := new(PublicKey)
	*pk = sk.pk
	return pk, sk, nil
}

// generateSntrup sets sk to a fresh Streamlined NTRU Prime private key.
func (sk *PrivateKey) generateSntrup(rand io.Reader) error {
	var buf [4 * P]byte
	var L [P]uint32
	var g [P]int8

	for {
		if _, err := io.ReadFull(rand, buf[:]); err != nil {
			return err
		}
		wordsFromBytes(&L, buf[:])
		smallFromWords(&g, &L)
		// Rejection sampling as in the reference: the branch only reveals
		// whether a discarded candidate was invertible.
		if r3Recip(&sk.ginv, &g) == 0 {
			break
		}
	}

	if _, err := io.ReadFull(rand, buf[:]); err != nil {
		return err
	}
	wordsFromBytes(&L, buf[:])
	shortFromList(&sk.f, &L)

	var finv [P]int16
	rqRecip3(&finv, &sk.f)
	rqMultSmall(&sk.pk.poly, &finv, &g)

	rqEncode(sk.pk.packed[:], &sk.pk.poly)
	smallEncode(sk.packed[:SmallBytes], &sk.f)
	smallEncode(sk.packed[SmallBytes:2*SmallBytes], &sk.ginv)
	return sk.finishKeyGen(rand)
}

// generateLPR sets sk to a fresh NTRU LPRime private key.
func (sk *PrivateKey) generateLPR(rand io.Reader) error {
	pk := &sk.pk
	seed := (*[SeedsBytes]byte)(pk.packed[:SeedsBytes])
	if _, err := io.ReadFull(rand, seed[:]); err != nil {
		return err
	}
	generator(&pk.gen, seed)

	var buf [4 * P]byte
	if _, err := io.ReadFull(rand, buf[:]); err != nil {
		return err
	}
	var L [P]uint32
	wordsFromBytes(&L, buf[:])
	shortFromList(&sk.f, &L)

	rqMultSmall(&pk.poly, &pk.gen, &sk.f)
	round(&pk.poly, &pk.poly)

	roundedEncode(pk.packed[SeedsBytes:], &pk.poly)
	smallEncode(sk.packed[:SmallBytes], &sk.f)
	return sk.finishKeyGen(rand)
}

// finishKeyGen completes sk, whose secret polynomials, their encodings and
// public key (packed and decoded) are already set: it reads rho, computes
// Hash4 of the public key, and fills in the rest of the packed private key.
func (sk *PrivateKey) finishKeyGen(rand io.Reader) error {
	if _, err := io.ReadFull(rand, sk.rho[:]); err != nil {
		return err
	}
	hash4(&sk.pk.cache, &sk.pk.packed)
	copy(sk.packed[pkOff:rhoOff], sk.pk.packed[:])
	copy(sk.packed[rhoOff:hashOff], sk.rho[:])
	copy(sk.packed[hashOff:], sk.pk.cache[:])
	return nil
}

// zEncrypt writes ZEncrypt(r, pk), the first CiphertextsBytes bytes of a
// ciphertext, to c.
func (pk *PublicKey) zEncrypt(c []byte, r *[P]int8) {
	if LPR {
		var b [P]int8
		hashShort(&b, r)

		var B, bA [P]int16
		rqMultSmall(&B, &pk.gen, &b)
		round(&B, &B)
		rqMultSmall(&bA, &pk.poly, &b)

		var T [I]int8
		for i := range I {
			T[i] = top(fqFreeze(int32(bA[i]) + int32(r[i])*Q12))
		}

		roundedEncode(c, &B)
		topEncode(c[RoundedBytes:], &T)
	} else {
		var hr [P]int16
		rqMultSmall(&hr, &pk.poly, r)
		round(&hr, &hr)
		roundedEncode(c, &hr)
	}
}

// zDecrypt sets r = ZDecrypt(c, sk).
func (sk *PrivateKey) zDecrypt(r *[P]int8, c *[CiphertextSize]byte) {
	var B [P]int16
	roundedDecode(&B, c[:])

	if LPR {
		var T [I]int8
		topDecode(&T, c[RoundedBytes:])

		var aB [P]int16
		rqMultSmall(&aB, &B, &sk.f)
		for i := range I {
			x := fqFreeze(int32(right(T[i])) - int32(aB[i]) + 4*W + 1)
			r[i] = int8(-int16NegativeMask(x))
		}
	} else {
		var cf [P]int16
		rqMultSmall(&cf, &B, &sk.f)
		rqMult3(&cf, &cf)

		var e, ev [P]int8
		r3FromRq(&e, &cf)
		r3Mult(&ev, &e, &sk.ginv)

		mask := int8(weightwMask(&ev)) // 0 if weight W, else -1
		for i := range W {
			r[i] = ((ev[i] ^ 1) &^ mask) ^ 1
		}
		for i := W; i < P; i++ {
			r[i] = ev[i] &^ mask
		}
	}
}

// hide sets c, rEnc = Hide(r, pk).
func (pk *PublicKey) hide(c *[CiphertextSize]byte, rEnc *[InputsBytes]byte, r *[P]int8) {
	inputsEncode(rEnc, r)
	pk.zEncrypt(c[:CiphertextsBytes], r)
	hashConfirm((*[ConfirmBytes]byte)(c[CiphertextsBytes:]), rEnc, &pk.cache)
}

// EncapsulateTo writes a ciphertext to ct and the shared key it encapsulates
// for pk to ss, using seed as the encapsulation randomness: for sntrup, P
// little-endian uint32 words fed to Short_fromlist; for ntrulpr, the 32-byte
// Inputs string (bit i of the input is bit i%8 of byte i/8).
func (pk *PublicKey) EncapsulateTo(ct *[CiphertextSize]byte, ss *[SharedKeySize]byte, seed *[EncapsulationSeedSize]byte) {
	var r [P]int8
	if LPR {
		for i := range I {
			r[i] = int8((seed[i>>3] >> (i & 7)) & 1)
		}
	} else {
		var L [P]uint32
		wordsFromBytes(&L, seed[:])
		shortFromList(&r, &L)
	}

	var rEnc [InputsBytes]byte
	pk.hide(ct, &rEnc, &r)
	hashSession(ss, 1, &rEnc, ct)
}

// DecapsulateTo writes the shared key encapsulated in ct for sk to ss. An
// invalid ciphertext yields a pseudorandom key derived from rho (implicit
// rejection), selected in constant time.
func (sk *PrivateKey) DecapsulateTo(ss *[SharedKeySize]byte, ct *[CiphertextSize]byte) {
	var r [P]int8
	sk.zDecrypt(&r, ct)

	var cnew [CiphertextSize]byte
	var rEnc [InputsBytes]byte
	sk.pk.hide(&cnew, &rEnc, &r)

	eq := subtle.ConstantTimeCompare(ct[:], cnew[:])
	subtle.ConstantTimeCopy(1-eq, rEnc[:], sk.rho[:])
	// The reference uses prefix 1+mask with mask = 0 on match and -1
	// otherwise, which is eq.
	hashSession(ss, byte(eq), &rEnc, ct)
}

// Unpack sets pk to the public key encoded in buf. It returns kem.ErrPubKey
// if buf is not the canonical encoding of a public key.
func (pk *PublicKey) Unpack(buf *[PublicKeySize]byte) error {
	var poly [P]int16
	var re [PublicKeySize]byte
	if LPR {
		roundedDecode(&poly, buf[SeedsBytes:])
		copy(re[:SeedsBytes], buf[:SeedsBytes])
		roundedEncode(re[SeedsBytes:], &poly)
	} else {
		rqDecode(&poly, buf[:])
		rqEncode(re[:], &poly)
	}
	// Public data: a variable-time comparison is fine.
	if !bytes.Equal(re[:], buf[:]) {
		return kem.ErrPubKey
	}

	pk.packed = *buf
	pk.poly = poly
	hash4(&pk.cache, buf)
	if LPR {
		generator(&pk.gen, (*[SeedsBytes]byte)(buf[:SeedsBytes]))
	}
	return nil
}

// Unpack sets sk to the private key encoded in buf. It returns
// kem.ErrPrivKey unless all of the following hold:
//   - the Small encodings in buf are canonical: no 2-bit field equals 3, and
//     the unused high 6 bits of each last byte are zero;
//   - the embedded public key is canonical and the stored Hash4 matches it;
//   - the secret short polynomial (sntrup: f; ntrulpr: a) has weight W; and
//   - the secret polynomials match the public key: for sntrup, g = 3*f*h in
//     Rq is small and g*(1/g) = 1 in R3 for the stored 1/g; for ntrulpr,
//     Round(G*a) is the embedded A, where G = Generator(S).
//
// rho is not checked. The reference implementation performs none of these
// checks. All of them run in constant time and are combined into a single
// result. sk is left unchanged on error.
func (sk *PrivateKey) Unpack(buf *[PrivateKeySize]byte) error {
	// Constant-time check of the Small encodings: no 2-bit field equals 3,
	// and the unused high 6 bits of each last byte are zero.
	var enc byte
	for k := 0; k < SecretKeysBytes; k += SmallBytes {
		s := buf[k : k+SmallBytes]
		for _, x := range s {
			enc |= x & (x >> 1) & 0x55
		}
		enc |= s[SmallBytes-1] &^ 3
	}
	bad := int16NonzeroMask(int16(enc))

	var pk PublicKey
	pkErr := pk.Unpack((*[PublicKeySize]byte)(buf[pkOff:rhoOff]))
	bad |= int32(subtle.ConstantTimeCompare(buf[hashOff:], pk.cache[:]) - 1)

	// Decoding a malformed key is harmless: the digit 3 decodes to the
	// coefficient 2, and the exact products in mulZ stay far below 2^31.
	var f, ginv [P]int8
	smallDecode(&f, buf[:SmallBytes])
	bad |= weightwMask(&f)
	if LPR {
		bad |= lprKeyMismatch(&pk, &f)
	} else {
		smallDecode(&ginv, buf[SmallBytes:2*SmallBytes])
		bad |= sntrupKeyMismatch(&pk.poly, &f, &ginv)
	}

	if bad != 0 || pkErr != nil {
		return kem.ErrPrivKey
	}

	sk.packed = *buf
	sk.f = f
	sk.ginv = ginv
	copy(sk.rho[:], buf[rhoOff:hashOff])
	sk.pk = pk
	return nil
}

// sntrupKeyMismatch returns 0 if g = 3*f*h in Rq has coefficients in
// {-1, 0, 1} and g*ginv = 1 in R3, and -1 otherwise, in constant time.
// Since h = g/(3*f) for a genuine key, this recovers its g, and the R3
// product checks that ginv is the inverse of that g.
func sntrupKeyMismatch(h *[P]int16, f, ginv *[P]int8) int32 {
	var g16 [P]int16
	rqMultSmall(&g16, h, f)
	rqMult3(&g16, &g16)

	// g16[i] is in [-Q12, Q12]; it equals its reduction modulo 3 into
	// {-1, 0, 1} exactly when it is small.
	var g [P]int8
	var diff int16
	for i := range P {
		g[i] = f3Freeze(g16[i])
		diff |= g16[i] - int16(g[i])
	}

	var one [P]int8
	r3Mult(&one, &g, ginv)
	diff |= int16(one[0] - 1)
	for i := 1; i < P; i++ {
		diff |= int16(one[i])
	}
	return int16NonzeroMask(diff)
}

// lprKeyMismatch returns 0 if the Rounded encoding of Round(G*a) in Rq,
// where G = Generator(S), equals the one embedded in pk, and -1 otherwise,
// in constant time.
func lprKeyMismatch(pk *PublicKey, a *[P]int8) int32 {
	var A [P]int16
	rqMultSmall(&A, &pk.gen, a)
	round(&A, &A)
	var enc [RoundedBytes]byte
	roundedEncode(enc[:], &A)
	return int32(subtle.ConstantTimeCompare(enc[:], pk.packed[SeedsBytes:]) - 1)
}

// Pack writes the encoding of pk to buf.
func (pk *PublicKey) Pack(buf *[PublicKeySize]byte) {
	*buf = pk.packed
}

// Pack writes the encoding of sk to buf.
func (sk *PrivateKey) Pack(buf *[PrivateKeySize]byte) {
	*buf = sk.packed
}

// Public returns a copy of the public key corresponding to sk.
func (sk *PrivateKey) Public() *PublicKey {
	pk := sk.pk
	return &pk
}

// Equal reports whether pk and other encode the same public key.
func (pk *PublicKey) Equal(other *PublicKey) bool {
	return bytes.Equal(pk.packed[:], other.packed[:])
}

// Equal reports, in constant time, whether sk and other encode the same
// private key.
func (sk *PrivateKey) Equal(other *PrivateKey) bool {
	return subtle.ConstantTimeCompare(sk.packed[:], other.packed[:]) == 1
}
