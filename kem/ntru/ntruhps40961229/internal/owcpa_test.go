// Code generated from ntruhps2048677/internal/owcpa_test.go by gen.go

package internal

import (
	"bytes"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
	"github.com/cloudflare/circl/internal/sha3"
)

// owcpaFixture is a key pair and a valid OW-CPA message (r, m) in S3 form.
type owcpaFixture struct {
	pk   *PublicKey
	sk   *PrivateKey
	r, m Poly
}

func newOwcpaFixture() *owcpaFixture {
	var drbgSeed [48]byte
	for i := range drbgSeed {
		drbgSeed[i] = byte(i) + 1
	}
	g := nist.NewDRBG(&drbgSeed)

	var krand [KeygenRandBytes]byte
	g.Fill(krand[:])
	var eseed [SampleRmBytes]byte
	g.Fill(eseed[:])

	fx := new(owcpaFixture)
	fx.pk, fx.sk = NewKeyFromRand(&krand)
	sampleRm(&fx.r, &fx.m, &eseed)
	return fx
}

// packRm returns s3(r) ‖ s3(m) for r and m in S3 form.
func packRm(r, m *Poly) []byte {
	rm := make([]byte, OwcpaMsgBytes)
	s3ToBytes(rm[:PackTrinaryBytes], r)
	s3ToBytes(rm[PackTrinaryBytes:], m)
	return rm
}

// encrypt returns owcpaEnc(rZq, m) under fx.pk for rZq already in Zq form.
func (fx *owcpaFixture) encrypt(rZq, m *Poly) *[CiphertextSize]byte {
	ct := new([CiphertextSize]byte)
	owcpaEnc(ct, rZq, m, &fx.pk.h)
	return ct
}

// checkRejected asserts that owcpaDec flags ct as invalid, that the decrypted
// m equals wantM (so the rejection comes from the message-space checks, not
// from a decryption failure) and that DecapsulateTo returns the implicit
// rejection key SHA3-256(prf ‖ ct) rather than the key derived from
// (wantR, wantM).
func (fx *owcpaFixture) checkRejected(t *testing.T, ct *[CiphertextSize]byte, wantR, wantM *Poly) {
	t.Helper()

	var rm [OwcpaMsgBytes]byte
	if fail := owcpaDec(&rm, ct, fx.sk); fail != 1 {
		t.Fatalf("owcpaDec: got fail=%d, want 1", fail)
	}
	want := packRm(wantR, wantM)
	if !bytes.Equal(rm[PackTrinaryBytes:], want[PackTrinaryBytes:]) {
		t.Fatal("owcpaDec did not recover m")
	}

	var ss [SharedKeySize]byte
	fx.sk.DecapsulateTo(&ss, ct)

	buf := append(bytes.Clone(fx.sk.packed[OwcpaSecretKeyBytes:]), ct[:]...)
	rej := sha3.Sum256(buf)
	if ss != rej {
		t.Fatalf("DecapsulateTo: got %x, want rejection key %x", ss, rej)
	}
	if k := sha3.Sum256(want); ss == k {
		t.Fatal("DecapsulateTo returned the key derived from the decrypted (r, m)")
	}
}

func TestOwcpaCheckM(t *testing.T) {
	if !HPS {
		t.Skip("the message-space check on m only applies to NTRU-HPS")
	}
	fx := newOwcpaFixture()
	rZq := fx.r
	z3ToZq(&rZq)

	t.Run("zero", func(t *testing.T) {
		var mBad Poly
		ct := fx.encrypt(&rZq, &mBad)
		// Decryption must recover r exactly: only owcpaCheckM can reject.
		var rm [OwcpaMsgBytes]byte
		owcpaDec(&rm, ct, fx.sk)
		if !bytes.Equal(rm[:], packRm(&fx.r, &mBad)) {
			t.Fatal("owcpaDec did not recover (r, 0)")
		}
		fx.checkRejected(t, ct, &fx.r, &mBad)
	})

	t.Run("unbalanced", func(t *testing.T) {
		mBad, ct := fx.unbalancedCiphertext(&rZq)
		nonZero := 0
		for i := range mBad {
			if mBad[i] != 0 {
				nonZero++
			}
		}
		if nonZero != Weight {
			t.Fatalf("mBad has %d non-zero coefficients, want %d", nonZero, Weight)
		}

		var rm [OwcpaMsgBytes]byte
		owcpaDec(&rm, ct, fx.sk)
		if !bytes.Equal(rm[:], packRm(&fx.r, &mBad)) {
			t.Fatal("owcpaDec did not recover (r, mBad)")
		}
		fx.checkRejected(t, ct, &fx.r, &mBad)
	})
}

// unbalancedCiphertext returns a message mBad with Weight non-zero
// coefficients but more ones than twos, and a ciphertext that decrypts to
// (r, mBad) with the same r.
//
// owcpaEnc cannot produce such a ciphertext: packing forces c(1) = 0, which
// for HPS holds for r*h + mBad only if mBad(1) = 0, i.e. mBad is balanced.
// Instead c = r*h + mBad + k*Phi_N with k = -(r*h + mBad)(1)/N, which is
// congruent to r*h + mBad modulo Phi_N (so r is recovered) and has c(1) = 0.
// Decryption computes c*f = 3*r*g + mBad*f + k*f(1)*Phi_N; the last term
// vanishes in S3 as long as the constant k*f(1) mod q does not push any
// coefficient across +-q/2, so the excess d = #ones - #twos is chosen to
// minimize it.
func (fx *owcpaFixture) unbalancedCiphertext(rZq *Poly) (Poly, *[CiphertextSize]byte) {
	var rh Poly
	rqMul(&rh, rZq, &fx.pk.h)
	var rhSum, f1 uint16
	for i := range N {
		rhSum += rh[i]
		f1 += fx.sk.f[i]
	}
	centered := func(x uint16) int {
		v := int(modQ(x))
		if v >= Q/2 {
			v -= Q
		}
		return max(v, -v)
	}
	bestD, bestShift := 0, Q
	for d := 2; d <= Weight; d += 2 {
		k := -(rhSum + uint16(d)) * nInv()
		if s := centered(k * f1); s < bestShift {
			bestD, bestShift = d, s
		}
	}

	// Turn bestD/2 twos into ones: the weight is unchanged.
	mBad := fx.m
	for i, flipped := 0, 0; i < N && flipped < bestD/2; i++ {
		if mBad[i] == 2 {
			mBad[i] = 1
			flipped++
		}
	}

	var c Poly
	lift(&c, &mBad)
	k := -(rhSum + uint16(bestD)) * nInv()
	for i := range N {
		c[i] += rh[i] + k
	}
	ct := new([CiphertextSize]byte)
	rqSumZeroToBytes(ct[:], &c)
	return mBad, ct
}

func TestOwcpaCheckR(t *testing.T) {
	fx := newOwcpaFixture()
	rZq := fx.r
	z3ToZq(&rZq)

	t.Run("valid", func(t *testing.T) {
		ct := fx.encrypt(&rZq, &fx.m)
		want := packRm(&fx.r, &fx.m)

		var rm [OwcpaMsgBytes]byte
		if fail := owcpaDec(&rm, ct, fx.sk); fail != 0 {
			t.Fatalf("owcpaDec: got fail=%d, want 0", fail)
		}
		if !bytes.Equal(rm[:], want) {
			t.Fatal("owcpaDec did not recover (r, m)")
		}

		var ss [SharedKeySize]byte
		fx.sk.DecapsulateTo(&ss, ct)
		if k := sha3.Sum256(want); ss != k {
			t.Fatalf("DecapsulateTo: got %x, want %x", ss, k)
		}
	})

	t.Run("coefficient 2", func(t *testing.T) {
		// 2 is outside {0, 1, q-1}: r is not a valid ternary polynomial.
		rBad := rZq
		rBad[0] = 2
		ct := fx.encrypt(&rBad, &fx.m)
		fx.checkRejected(t, ct, &fx.r, &fx.m)
	})
}
