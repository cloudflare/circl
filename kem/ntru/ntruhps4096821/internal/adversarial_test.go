// Code generated from ntruhps2048677/internal/adversarial_test.go by gen.go

package internal

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/kem"
)

// The tests in this file check the polynomial arithmetic, the packings, the
// OW-CPA checks and the key validation against exact integer models, with
// adversarial inputs. The fuzz targets run their seed corpus as part of the
// normal test suite.

// ---- exact models, independent of the implementation ----

// exactConv returns the integer cyclic convolution of a and b.
func exactConv(a, b *Poly) [N]int64 {
	var c [N]int64
	for i := range N {
		ai := int64(a[i])
		for j := range N {
			c[(i+j)%N] += ai * int64(b[j])
		}
	}
	return c
}

// modelRqMul returns a*b in Z[x]/(x^N-1) with coefficients modulo 2^16.
func modelRqMul(a, b *Poly) Poly {
	c := exactConv(a, b)
	var r Poly
	for i := range N {
		r[i] = uint16(c[i])
	}
	return r
}

// modelSqMul returns a*b in Z_q[x]/(Phi_N) as the representative modulo
// 2^16 whose coefficient N-1 is zero.
func modelSqMul(a, b *Poly) Poly {
	c := exactConv(a, b)
	var r Poly
	for i := range N {
		r[i] = uint16(c[i] - c[N-1])
	}
	return r
}

// modelS3Mul returns a*b in S3, reduced from the exact integer product.
func modelS3Mul(a, b *Poly) Poly {
	c := exactConv(a, b)
	var r Poly
	for i := range N {
		r[i] = uint16(((c[i]-c[N-1])%3 + 3) % 3)
	}
	return r
}

// modelRqToS3 returns the centered residues of a modulo q, reduced modulo
// (3, Phi_N).
func modelRqToS3(a *Poly) Poly {
	var v [N]int
	for i := range N {
		v[i] = int(a[i]) % Q
		if 2*v[i] >= Q {
			v[i] -= Q
		}
	}
	var r Poly
	for i := range N {
		r[i] = uint16(((v[i]-v[N-1])%3 + 3) % 3)
	}
	return r
}

// modelSqUnpack decodes PackDeg little-endian LogQ-bit fields bit by bit.
func modelSqUnpack(a []byte) Poly {
	var r Poly
	for k := range PackDeg {
		for b := range LogQ {
			bit := (a[(k*LogQ+b)/8] >> ((k*LogQ + b) % 8)) & 1
			r[k] |= uint16(bit) << b
		}
	}
	return r
}

// modelSqPack encodes the coefficients of a modulo q, bit by bit.
func modelSqPack(a *Poly) []byte {
	out := make([]byte, PublicKeySize)
	for k := range PackDeg {
		v := int(a[k]) % Q
		for b := range LogQ {
			out[(k*LogQ+b)/8] |= byte((v>>b)&1) << ((k*LogQ + b) % 8)
		}
	}
	return out
}

// modelS3Unpack decodes five base-3 digits per byte, reducing the digits
// of out-of-range bytes modulo 3, and sets coefficient N-1 to zero.
func modelS3Unpack(msg []byte) Poly {
	var r Poly
	for i := range PackDeg {
		c := int(msg[i/5])
		for range i % 5 {
			c /= 3
		}
		r[i] = uint16(c % 3)
	}
	return r
}

// paddingZero reports whether the unused bits of the final packed byte of
// buf (PublicKeySize bytes) are zero.
func paddingZero(buf []byte) bool {
	return (LogQ*PackDeg)%8 == 0 || buf[PublicKeySize-1]>>((LogQ*PackDeg)%8) == 0
}

// one returns the constant polynomial 1.
func one() Poly {
	var r Poly
	r[0] = 1
	return r
}

// ---- input generation ----

// shake returns n bytes of SHAKE128(b).
func shake(b []byte, n int) []byte {
	xof := sha3.NewShake128()
	_, _ = xof.Write(b)
	out := make([]byte, n)
	_, _ = xof.Read(out)
	return out
}

// randomPoly returns a polynomial with arbitrary 16-bit coefficients.
func randomPoly(b []byte) Poly {
	var r Poly
	buf := shake(b, 2*N)
	for i := range N {
		r[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	return r
}

// randomS3 returns a polynomial with coefficients in {0, 1, 2} and
// coefficient N-1 equal to zero.
func randomS3(b []byte) Poly {
	var r Poly
	buf := shake(b, N)
	for i := range N - 1 {
		r[i] = uint16(buf[i] % 3)
	}
	return r
}

// structuredS3 returns an S3 polynomial with dense or periodic coefficients,
// selected by sel, with coefficient N-1 equal to zero.
func structuredS3(sel byte) Poly {
	var r Poly
	for i := range N - 1 {
		switch sel % 5 {
		case 0:
			r[i] = 2
		case 1:
			r[i] = 1
		case 2:
			r[i] = uint16(2 - i%3)
		case 3:
			r[i] = uint16(1 + i%2)
		default:
			if i < N/2 {
				r[i] = 2
			}
		}
	}
	return r
}

// padTo returns the first n bytes of b, zero-padded at the end.
func padTo(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out, b)
	return out
}

// z3ToZqCopy returns z3ToZq applied to a copy of a.
func z3ToZqCopy(a *Poly) Poly {
	r := *a
	z3ToZq(&r)
	return r
}

// ---- polynomial arithmetic against the models ----

func FuzzS3Mul(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Add([]byte{2, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, c := randomS3(b), structuredS3(0)
		if len(b) > 0 {
			c = structuredS3(b[0])
		}
		want := modelS3Mul(&a, &c)

		// Dense inputs drive every product coefficient up to 4(N-1),
		// which exceeds q for ntruhps2048677 and ntruhps40961229.
		var got Poly
		s3Mul(&got, &a, &c)
		if got != want {
			t.Fatal("s3Mul differs from the exact product")
		}

		// r may alias a or b.
		a2, c2 := a, c
		s3Mul(&a2, &a2, &c)
		if a2 != want {
			t.Fatal("s3Mul with r = a differs from the exact product")
		}
		s3Mul(&c2, &a, &c2)
		if c2 != want {
			t.Fatal("s3Mul with r = b differs from the exact product")
		}
	})
}

func FuzzRqMul(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, c := randomPoly(b), randomPoly(append(bytes.Clone(b), 1))
		want := modelRqMul(&a, &c)

		var got Poly
		rqMul(&got, &a, &c)
		if got != want {
			t.Fatal("rqMul differs from the exact product")
		}
		sqMul(&got, &a, &c)
		if got != modelSqMul(&a, &c) {
			t.Fatal("sqMul differs from the exact product")
		}

		rqMul(&a, &a, &c)
		if a != want {
			t.Fatal("rqMul with r = a differs from the exact product")
		}
	})
}

func FuzzRqToS3(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		a := randomPoly(b)
		var r Poly
		rqToS3(&r, &a)
		if want := modelRqToS3(&a); r != want {
			t.Fatal("rqToS3 differs from the model")
		}
		for i := range N {
			if r[i] > 2 {
				t.Fatalf("rqToS3 coefficient %d = %d is not in {0, 1, 2}", i, r[i])
			}
		}
	})
}

func FuzzLift(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{7})
	f.Fuzz(func(t *testing.T, b []byte) {
		a := randomS3(b)
		c := randomS3(append(bytes.Clone(b), 3))
		sum := a
		for i := range N {
			sum[i] += c[i]
		}
		mod3PhiN(&sum)

		var la, lc, ls Poly
		lift(&la, &a)
		lift(&lc, &c)
		lift(&ls, &sum)

		// lift is a section of rqToS3, additive up to the reduction modulo
		// (3, Phi_N): rqToS3(lift(a) + lift(c)) = a + c in S3.
		var back, added Poly
		for i := range N {
			added[i] = la[i] + lc[i]
		}
		rqToS3(&back, &added)
		if back != sum {
			t.Fatal("rqToS3(lift(a) + lift(c)) != a + c in S3")
		}
		rqToS3(&back, &la)
		if back != a {
			t.Fatal("rqToS3(lift(a)) != a")
		}
		rqToS3(&back, &ls)
		if back != sum {
			t.Fatal("rqToS3(lift(a + c)) != a + c")
		}
		if HPS {
			if la != z3ToZqCopy(&a) {
				t.Fatal("NTRU-HPS lift differs from the coefficient-wise embedding")
			}
			return
		}

		// NTRU-HRSS: lift(a) = (x-1)*b for a polynomial b with
		// coefficients in {0, 1, q-1}: the quotient by (x-1) is b[0] =
		// -lift(a)[0] and b[i] = b[i-1] - lift(a)[i].
		quot := -int(modQ(la[0]))
		for i := range N {
			if i > 0 {
				quot -= int(modQ(la[i]))
			}
			quot = ((quot % Q) + Q) % Q
			if quot != 0 && quot != 1 && quot != Q-1 {
				t.Fatalf("NTRU-HRSS lift(a)[%d]: quotient by (x-1) has coefficient %d, not in {0, 1, q-1}", i, quot)
			}
		}
	})
}

// ---- packings against the models ----

func FuzzS3Pack(f *testing.F) {
	f.Add(make([]byte, PackTrinaryBytes))
	f.Add(bytes.Repeat([]byte{0xff}, PackTrinaryBytes))
	f.Fuzz(func(t *testing.T, b []byte) {
		msg := padTo(b, PackTrinaryBytes)

		var r Poly
		s3FromBytes(&r, msg)
		if want := modelS3Unpack(msg); r != want {
			t.Fatal("s3FromBytes differs from the model")
		}
		for i := range N {
			if r[i] > 2 {
				t.Fatalf("s3FromBytes coefficient %d = %d is not in {0, 1, 2}", i, r[i])
			}
		}

		// A message is canonical exactly when it is the encoding of what
		// it decodes to, which s3CheckBytes must detect exactly.
		packed := make([]byte, PackTrinaryBytes)
		s3ToBytes(packed, &r)
		canonical := bytes.Equal(packed, msg)
		if checked := s3CheckBytes(msg) == 0; canonical != checked {
			t.Fatalf("canonical encoding = %v, s3CheckBytes accepts = %v", canonical, checked)
		}
		if canonical {
			var again Poly
			s3FromBytes(&again, packed)
			if again != r {
				t.Fatal("canonical encoding does not round-trip")
			}
		}
	})
}

func FuzzSqPack(f *testing.F) {
	f.Add(make([]byte, PublicKeySize))
	f.Add(bytes.Repeat([]byte{0xff}, PublicKeySize))
	f.Fuzz(func(t *testing.T, b []byte) {
		buf := padTo(b, PublicKeySize)

		var r Poly
		sqFromBytes(&r, buf)
		if want := modelSqUnpack(buf); r != want {
			t.Fatal("sqFromBytes differs from the model")
		}
		for i := range N {
			if r[i] >= Q {
				t.Fatalf("sqFromBytes coefficient %d = %d is not below q", i, r[i])
			}
		}
		if r[N-1] != 0 {
			t.Fatal("sqFromBytes coefficient N-1 is not zero")
		}

		packed := make([]byte, PublicKeySize)
		sqToBytes(packed, &r)
		if !bytes.Equal(packed, modelSqPack(&r)) {
			t.Fatal("sqToBytes differs from the model")
		}
		// buf is canonical exactly when its padding bits are zero.
		if roundTrip := bytes.Equal(packed, buf); roundTrip != paddingZero(buf) {
			t.Fatalf("sqToBytes(sqFromBytes(buf)) == buf = %v, padding zero = %v",
				roundTrip, paddingZero(buf))
		}

		rqSumZeroFromBytes(&r, buf)
		sum := 0
		for i := range N {
			sum += int(r[i])
		}
		if sum%Q != 0 {
			t.Fatal("rqSumZeroFromBytes coefficients do not sum to zero modulo q")
		}

		// sqToBytes packs arbitrary coefficients, reducing them modulo q.
		a := randomPoly(b)
		sqToBytes(packed, &a)
		if !bytes.Equal(packed, modelSqPack(&a)) {
			t.Fatal("sqToBytes differs from the model on unreduced coefficients")
		}
	})
}

// ---- OW-CPA validity checks ----

// TestOwcpaCheckRExhaustive varies one coefficient of r over all 16-bit
// values: only 0, 1 and q-1 modulo q pass, and coefficient N-1 must be 0.
func TestOwcpaCheckRExhaustive(t *testing.T) {
	for _, pos := range []int{0, 1, N - 2, N - 1} {
		for x := range 1 << 16 {
			var r Poly
			r[pos] = uint16(x)
			want := 1
			if x%Q <= 1 || x%Q == Q-1 {
				want = 0
			}
			if pos == N-1 && x != 0 {
				want = 1
			}
			if got := owcpaCheckR(&r); got != want {
				t.Fatalf("owcpaCheckR with r[%d] = %d: got %d, want %d", pos, x, got, want)
			}
		}
	}
}

// TestOwcpaCheckCiphertextExhaustive varies the final byte of ct over all
// values: exactly the data bits may be set.
func TestOwcpaCheckCiphertextExhaustive(t *testing.T) {
	var ct [CiphertextSize]byte
	for x := range 256 {
		ct[CiphertextSize-1] = byte(x)
		want := 0
		if (LogQ*PackDeg)%8 != 0 && x>>((LogQ*PackDeg)%8) != 0 {
			want = 1
		}
		if got := owcpaCheckCiphertext(&ct); got != want {
			t.Fatalf("owcpaCheckCiphertext with final byte %#x: got %d, want %d", x, got, want)
		}
	}
}

// TestMod3Exhaustive checks mod3 and mod3Small over their input ranges.
func TestMod3Exhaustive(t *testing.T) {
	for x := range 1 << 16 {
		if got := mod3(uint16(x)); got != uint16(x%3) {
			t.Fatalf("mod3(%d) = %d, want %d", x, got, x%3)
		}
	}
	// mod3Small is documented for inputs up to 9.
	for x := range 10 {
		if got := mod3Small(uint8(x)); got != uint8(x%3) {
			t.Fatalf("mod3Small(%d) = %d, want %d", x, got, x%3)
		}
	}
	// ctEq is 1 exactly for equal inputs.
	if ctEq(0, 0) != 1 || ctEq(Q-3, Q-3) != 1 || ctEq(0, 1) != 0 || ctEq(3, Q-3) != 0 {
		t.Fatal("ctEq is not equality")
	}
	if uint16(uint32(N)*uint32(nInv())) != 1 {
		t.Fatal("N*nInv != 1 modulo 2^16")
	}
}

func FuzzOwcpaCheckM(f *testing.F) {
	f.Add(make([]byte, N))
	f.Add(bytes.Repeat([]byte{1}, N))
	f.Fuzz(func(t *testing.T, b []byte) {
		var m Poly
		ones, twos := 0, 0
		buf := shake(b, N)
		for i := range N {
			m[i] = uint16(buf[i] % 3)
			switch m[i] {
			case 1:
				ones++
			case 2:
				twos++
			}
		}
		want := 1
		if ones == Weight/2 && twos == Weight/2 {
			want = 0
		}
		if got := owcpaCheckM(&m); got != want {
			t.Fatalf("owcpaCheckM with %d ones and %d twos: got %d, want %d", ones, twos, got, want)
		}
	})
}

// ---- samplers ----

func TestSampleStructured(t *testing.T) {
	// sampleFixedType (NTRU-HPS) of an all-zero input sorts the untagged
	// zero words first: zeros, then the ones, then the twos, ending at
	// N-2. The trailing bytes of the input are never read.
	if HPS {
		var u [SampleFTBytes]byte
		var r Poly
		sampleFixedType(&r, u[:])
		for i := range N {
			want := uint16(0)
			switch {
			case i >= PackDeg-Weight && i < PackDeg-Weight/2:
				want = 1
			case i >= PackDeg-Weight/2 && i < PackDeg:
				want = 2
			}
			if r[i] != want {
				t.Fatalf("sampleFixedType(zero)[%d] = %d, want %d", i, r[i], want)
			}
		}
		tail := u[15*((N-1)/4):]
		for i := range tail {
			tail[i] = 0xff
		}
		var r2 Poly
		sampleFixedType(&r2, u[:])
		if r2 != r {
			t.Fatal("sampleFixedType reads bytes beyond the packed words")
		}
	}

	// sampleIID of an all-zero input is the zero polynomial.
	var z Poly
	sampleIID(&z, make([]byte, SampleIIDBytes))
	if z != (Poly{}) {
		t.Fatal("sampleIID(zero) is not the zero polynomial")
	}
	// sampleIIDPlus of e_0 keeps the single one.
	u0 := make([]byte, SampleIIDBytes)
	u0[0] = 1
	sampleIIDPlus(&z, u0)
	if z != one() {
		t.Fatal("sampleIIDPlus(e_0) is not e_0")
	}
}

func FuzzSample(f *testing.F) {
	f.Add(make([]byte, SampleFgBytes))
	f.Add(bytes.Repeat([]byte{0xff}, SampleFgBytes))
	f.Fuzz(func(t *testing.T, b []byte) {
		seed := (*[SampleFgBytes]byte)(padTo(b, SampleFgBytes))
		var fg [2]Poly
		sampleFg(&fg[0], &fg[1], seed)
		checkSampled(t, &fg[0])
		checkSampled(t, &fg[1])
		if HPS {
			checkFixedType(t, &fg[1])
		} else {
			checkInnerProduct(t, &fg[0])
			checkInnerProduct(t, &fg[1])
		}

		eseed := (*[SampleRmBytes]byte)(shake(b, SampleRmBytes))
		var rm [2]Poly
		sampleRm(&rm[0], &rm[1], eseed)
		checkSampled(t, &rm[0])
		checkSampled(t, &rm[1])
		if HPS {
			checkFixedType(t, &rm[1])
		}
	})
}

// checkSampled checks the output range of the samplers.
func checkSampled(t *testing.T, r *Poly) {
	t.Helper()
	for i := range N {
		if r[i] > 2 {
			t.Fatalf("sampled coefficient %d = %d is not in {0, 1, 2}", i, r[i])
		}
	}
	if r[N-1] != 0 {
		t.Fatal("sampled coefficient N-1 is not zero")
	}
}

// checkFixedType checks that m has Weight/2 ones and Weight/2 twos.
func checkFixedType(t *testing.T, m *Poly) {
	t.Helper()
	ones, twos := 0, 0
	for i := range N {
		switch m[i] {
		case 1:
			ones++
		case 2:
			twos++
		}
	}
	if ones != Weight/2 || twos != Weight/2 {
		t.Fatalf("fixed-type polynomial has %d ones and %d twos, want %d each", ones, twos, Weight/2)
	}
}

// checkInnerProduct checks <x*r, r> >= 0, the defining property of
// sampleIIDPlus, with coefficients in {0, 1, -1}.
func checkInnerProduct(t *testing.T, r *Poly) {
	t.Helper()
	s := 0
	for i := range N - 1 {
		a, b := int(r[i]), int(r[i+1])
		if a == 2 {
			a = -1
		}
		if b == 2 {
			b = -1
		}
		s += a * b
	}
	if s < 0 {
		t.Fatalf("sampleIIDPlus returned r with <x*r, r> = %d", s)
	}
}

// ---- inverses ----

// evenPhiN reports whether r is congruent to 1 modulo (2, Phi_N).
func evenPhiN(r *Poly) bool {
	if r[0]%2 != 1 {
		return false
	}
	for i := 1; i < N; i++ {
		if r[i]%2 != 0 {
			return false
		}
	}
	return true
}

// isOneModQ reports whether r is congruent to 1 modulo (q, Phi_N).
func isOneModQ(r *Poly) bool {
	if modQ(r[0]) != 1 {
		return false
	}
	for i := 1; i < N; i++ {
		if modQ(r[i]) != 0 {
			return false
		}
	}
	return true
}

// TestInvKnown checks the inverses of monomials, and that non-invertible
// inputs do not panic.
func TestInvKnown(t *testing.T) {
	for _, k := range []int{0, 1, N / 2, N - 2, N - 1} {
		var a, inv Poly
		a[k] = 1
		r2Inv(&inv, &a)
		sqMul(&inv, &inv, &a)
		if !evenPhiN(&inv) {
			t.Fatalf("x^%d * r2Inv(x^%d) != 1 modulo (2, Phi_N)", k, k)
		}
		rqInv(&inv, &a)
		sqMul(&inv, &inv, &a)
		if !isOneModQ(&inv) {
			t.Fatalf("x^%d * rqInv(x^%d) != 1 modulo (q, Phi_N)", k, k)
		}
		s3Inv(&inv, &a)
		s3Mul(&inv, &inv, &a)
		if inv != one() {
			t.Fatalf("x^%d * s3Inv(x^%d) != 1 in S3", k, k)
		}
	}

	// Phi_N is zero modulo Phi_N, and even polynomials are zero modulo 2:
	// none is invertible, but the routines must terminate.
	var zero, phiN, even Poly
	for i := range N {
		phiN[i] = 1
		even[i] = 2
	}
	for _, a := range []*Poly{&zero, &phiN, &even} {
		var inv Poly
		rqInv(&inv, a)
		r2Inv(&inv, a)
		s3Inv(&inv, a)
	}
}

func FuzzRqInv(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		// Dense inputs are invertible with overwhelming probability.
		a := randomPoly(b)
		var ai2, ai Poly
		r2Inv(&ai2, &a)
		sqMul(&ai, &ai2, &a)
		if !evenPhiN(&ai) {
			t.Fatal("r2Inv(a)*a != 1 modulo (2, Phi_N)")
		}
		rqInv(&ai, &a)
		sqMul(&ai, &ai, &a)
		if !isOneModQ(&ai) {
			t.Fatal("rqInv(a)*a != 1 modulo (q, Phi_N)")
		}

		// Sparse inputs: whatever a is, a result whose product with a is
		// 1 is a correct inverse, so a claimed inverse must be exact.
		s := randomS3(append(bytes.Clone(b), 9))
		for i := range N - 1 {
			if s[i] == 0 {
				a[i] = 0
			}
		}
		a[N-1] = 0
		rqInv(&ai, &a)
		sqMul(&ai, &ai, &a)
		if modQ(ai[0]) == 1 && !isOneModQ(&ai) {
			t.Fatal("rqInv(a)*a has constant term 1 but is not 1")
		}
	})
}

func FuzzS3Inv(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		// For units p, q of the commutative ring S3, (p*q)^-1 = p^-1 * q^-1.
		// Dense random inputs are units with overwhelming probability.
		p, q := randomS3(b), randomS3(append(bytes.Clone(b), 5))
		var ip, iq, ipq, pq, chk Poly
		s3Inv(&ip, &p)
		s3Inv(&iq, &q)
		s3Mul(&chk, &ip, &p)
		if chk != one() {
			t.Fatal("s3Inv(p)*p != 1 in S3")
		}
		s3Mul(&chk, &iq, &q)
		if chk != one() {
			t.Fatal("s3Inv(q)*q != 1 in S3")
		}
		s3Mul(&pq, &p, &q)
		s3Inv(&ipq, &pq)
		s3Mul(&chk, &ipq, &pq)
		if chk != one() {
			t.Fatal("s3Inv(p*q)*p*q != 1 in S3")
		}
		s3Mul(&chk, &ip, &iq)
		if chk != ipq {
			t.Fatal("s3Inv(p*q) != s3Inv(p)*s3Inv(q) in S3")
		}
	})
}

// ---- OW-CPA decryption and key validation ----

var owcpaKey = sync.OnceValue(newOwcpaFixture)

// sha3Sum returns SHA3-256(x).
func sha3Sum(x []byte) [SharedKeySize]byte { return sha3.Sum256(x) }

// FuzzOwcpaDec checks that owcpaDec accepts a ciphertext exactly when it is
// a valid encryption under the public key: padding bits zero, message in
// the message space, and re-encryption with the decrypted (r, m) equal to
// the ciphertext. Accepted ciphertexts must derive SHA3-256(r ‖ m);
// rejected ones SHA3-256(prf ‖ ct).
func FuzzOwcpaDec(f *testing.F) {
	fx := owcpaKey()
	rZq := fx.r
	z3ToZq(&rZq)
	honest := fx.encrypt(&rZq, &fx.m)
	padded := *honest
	padded[CiphertextSize-1] |= 0x80
	f.Add(append([]byte{2}, make([]byte, SampleRmBytes)...))
	f.Add(append([]byte{1}, honest[:]...))
	f.Add(append([]byte{0}, honest[:]...))
	f.Add(append([]byte{0}, bytes.Repeat([]byte{0xff}, CiphertextSize)...))
	f.Add(append([]byte{0}, padded[:]...))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			b = []byte{0}
		}
		mode, data := b[0]%3, b[1:]
		var ct [CiphertextSize]byte
		var wantRm [OwcpaMsgBytes]byte
		honestInput := false
		switch mode {
		case 0: // arbitrary bytes
			copy(ct[:], padTo(data, CiphertextSize))
		case 1: // honest ciphertext with zero-padded XOR mutations
			ct = *honest
			for i, x := range padTo(data, CiphertextSize) {
				ct[i] ^= x
			}
		default: // honest encryption of a sampled (r, m)
			var r, m Poly
			sampleRm(&r, &m, (*[SampleRmBytes]byte)(padTo(data, SampleRmBytes)))
			copy(wantRm[:], packRm(&r, &m))
			z3ToZq(&r)
			ct = *fx.encrypt(&r, &m)
			honestInput = true
		}

		var rm [OwcpaMsgBytes]byte
		fail := owcpaDec(&rm, &ct, fx.sk)
		if fail != 0 && fail != 1 {
			t.Fatalf("owcpaDec returned fail = %d", fail)
		}
		if honestInput && (fail != 0 || rm != wantRm) {
			t.Fatal("owcpaDec did not recover an honestly encrypted (r, m)")
		}

		// Independent verdict on the decrypted (r, m).
		var r, m Poly
		s3FromBytes(&r, rm[:PackTrinaryBytes])
		s3FromBytes(&m, rm[PackTrinaryBytes:])
		z3ToZq(&r)
		valid := paddingZero(ct[:]) && bytes.Equal(fx.encrypt(&r, &m)[:], ct[:])
		if HPS && owcpaCheckM(&m) != 0 {
			valid = false
		}
		if (fail == 0) != valid {
			t.Fatalf("owcpaDec fail = %d, but the ciphertext is valid = %v (mode %d)",
				fail, valid, mode)
		}

		var ss [SharedKeySize]byte
		fx.sk.DecapsulateTo(&ss, &ct)
		if fail == 0 {
			if ss != sha3Sum(rm[:]) {
				t.Fatal("DecapsulateTo did not return SHA3-256(r ‖ m) of an accepted ciphertext")
			}
			return
		}
		if ss == sha3Sum(rm[:]) {
			t.Fatal("DecapsulateTo returned SHA3-256(r ‖ m) of a rejected ciphertext")
		}
		if want := sha3Sum(append(fx.sk.packed[OwcpaSecretKeyBytes:], ct[:]...)); ss != want {
			t.Fatal("DecapsulateTo did not return SHA3-256(prf ‖ ct) of a rejected ciphertext")
		}
	})
}

// checkFunctional asserts that an accepted private key sk, packed as buf, is
// a working key: it round-trips, so does its public key, an honest
// encapsulation to it decapsulates, and a corrupted ciphertext is rejected.
func checkFunctional(t *testing.T, sk *PrivateKey, buf *[PrivateKeySize]byte, seed []byte) {
	t.Helper()
	var packed [PrivateKeySize]byte
	sk.Pack(&packed)
	if packed != *buf {
		t.Fatal("Pack(Unpack(buf)) != buf")
	}

	var pkBytes [PublicKeySize]byte
	sk.pk.Pack(&pkBytes)
	var pk2 PublicKey
	if err := pk2.Unpack(&pkBytes); err != nil {
		t.Fatalf("public key of an accepted private key is rejected: %v", err)
	}
	if !pk2.Equal(&sk.pk) {
		t.Fatal("public key of an accepted private key does not round-trip")
	}

	var ct [CiphertextSize]byte
	var ss, ss2 [SharedKeySize]byte
	sk.pk.EncapsulateTo(&ct, &ss, (*[SampleRmBytes]byte)(shake(seed, SampleRmBytes)))
	sk.DecapsulateTo(&ss2, &ct)
	if ss != ss2 {
		t.Fatal("an accepted private key does not decapsulate its own ciphertext")
	}
	ct[0] ^= 1
	sk.DecapsulateTo(&ss2, &ct)
	if want := sha3Sum(append(sk.packed[OwcpaSecretKeyBytes:], ct[:]...)); ss2 != want {
		t.Fatal("a corrupted ciphertext under an accepted key did not yield the rejection key")
	}
}

// FuzzPrivateKeyUnpack checks that PrivateKey.Unpack never panics, returns
// only kem.ErrPrivKey, and accepts exactly keys that work: an accepted
// private key must decapsulate encapsulations to the public key recomputed
// from it.
func FuzzPrivateKeyUnpack(f *testing.F) {
	var honest [PrivateKeySize]byte
	owcpaKey().sk.Pack(&honest)
	f.Add(append([]byte{0}, make([]byte, PrivateKeySize)...))
	f.Add(append([]byte{1}, honest[:]...))
	// Mode 2: XOR a non-zero mask into one byte of the honest key; the
	// corpus flips bit 1 of the first byte of h^-1.
	off := 2 * PackTrinaryBytes
	f.Add([]byte{2, byte(off >> 8), byte(off), 0x02})

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			b = []byte{0}
		}
		mode, data := b[0]%3, b[1:]
		var buf [PrivateKeySize]byte
		switch mode {
		case 0: // arbitrary bytes
			copy(buf[:], padTo(data, PrivateKeySize))
		case 1: // honest key with zero-padded XOR mutations
			buf = honest
			for i, x := range padTo(data, PrivateKeySize) {
				buf[i] ^= x
			}
		default: // honest key with one byte changed
			buf = honest
			if len(data) >= 2 {
				pos := (int(data[0])<<8 | int(data[1])) % PrivateKeySize
				buf[pos] ^= data[2%len(data)] | 1
			}
		}

		var sk PrivateKey
		err := sk.Unpack(&buf)
		if err != nil && !errors.Is(err, kem.ErrPrivKey) {
			t.Fatalf("Unpack returned %v", err)
		}
		if err != nil {
			return
		}
		checkFunctional(t, &sk, &buf, b)
	})
}

// FuzzPublicKeyUnpack checks that PublicKey.Unpack accepts exactly the
// strings with zero padding bits, that those round-trip and decode to a
// sum-zero polynomial, and that encapsulation under any accepted key
// produces a canonical ciphertext.
func FuzzPublicKeyUnpack(f *testing.F) {
	f.Add(make([]byte, PublicKeySize))
	f.Add(bytes.Repeat([]byte{0xff}, PublicKeySize))
	f.Fuzz(func(t *testing.T, b []byte) {
		buf := (*[PublicKeySize]byte)(padTo(b, PublicKeySize))
		var pk PublicKey
		err := pk.Unpack(buf)
		switch {
		case err == nil && !paddingZero(buf[:]):
			t.Fatal("public key with padding bits set was accepted")
		case err != nil && (paddingZero(buf[:]) || !errors.Is(err, kem.ErrPubKey)):
			t.Fatalf("public key with zero padding bits rejected with %v", err)
		}
		if err != nil {
			return
		}
		var packed [PublicKeySize]byte
		pk.Pack(&packed)
		if packed != *buf {
			t.Fatal("Pack(Unpack(buf)) != buf")
		}
		sum := 0
		for i := range N {
			sum += int(pk.h[i])
		}
		if sum%Q != 0 {
			t.Fatal("decoded public key does not sum to zero modulo q")
		}

		var ct [CiphertextSize]byte
		var ss [SharedKeySize]byte
		pk.EncapsulateTo(&ct, &ss, (*[SampleRmBytes]byte)(shake(b, SampleRmBytes)))
		if !paddingZero(ct[:]) {
			t.Fatal("encapsulation produced a ciphertext with padding bits set")
		}
	})
}

// TestKeypairStructuredRand derives a key with f = 1 and a predictable g,
// and checks the public key h = 3g (NTRU-HPS) or h = 3*(x-1)*g (NTRU-HRSS).
func TestKeypairStructuredRand(t *testing.T) {
	// f = sampleIID(1, 0, ..., 0) = 1; sampleIIDPlus keeps it since
	// <x*f, f> = 0. NTRU-HPS: g = sampleFixedType(0, ...) has ones then
	// twos ending at N-2; NTRU-HRSS: g = sampleIIDPlus(1, 0, ...) = 1.
	var rand [KeygenRandBytes]byte
	rand[0] = 1
	if !HPS {
		rand[SampleIIDBytes] = 1
	}
	pk, sk := NewKeyFromRand(&rand)

	var want Poly
	if HPS {
		for i := PackDeg - Weight; i < PackDeg-Weight/2; i++ {
			want[i] = 3
		}
		for i := PackDeg - Weight/2; i < PackDeg; i++ {
			want[i] = Q - 3
		}
	} else {
		want[0], want[1] = Q-3, 3
	}
	for i := range N {
		if got := modQ(pk.h[i]); got != want[i] {
			t.Fatalf("h[%d] = %d, want %d", i, got, want[i])
		}
	}

	var buf [PrivateKeySize]byte
	sk.Pack(&buf)
	var sk2 PrivateKey
	if err := sk2.Unpack(&buf); err != nil {
		t.Fatalf("Unpack rejected the key with f = 1: %v", err)
	}
	if !sk2.Equal(sk) {
		t.Fatal("the key with f = 1 does not round-trip")
	}
	checkFunctional(t, &sk2, &buf, rand[:])
}

// TestDegenerateRand checks that random bytes sampling f = 0, or g = 0 for
// NTRU-HRSS, yield keys that Unpack rejects and that never decapsulate.
func TestDegenerateRand(t *testing.T) {
	eseed := (*[SampleRmBytes]byte)(shake([]byte("degenerate"), SampleRmBytes))
	check := func(t *testing.T, rand *[KeygenRandBytes]byte) {
		t.Helper()
		pk, sk := NewKeyFromRand(rand)
		var buf [PrivateKeySize]byte
		sk.Pack(&buf)
		fx := owcpaKey()
		sk2 := *fx.sk
		if err := sk2.Unpack(&buf); !errors.Is(err, kem.ErrPrivKey) {
			t.Fatalf("degenerate key accepted with %v", err)
		}
		if !sk2.Equal(fx.sk) {
			t.Fatal("failed Unpack modified the private key")
		}
		var ct [CiphertextSize]byte
		var ss, ss2 [SharedKeySize]byte
		pk.EncapsulateTo(&ct, &ss, eseed)
		sk.DecapsulateTo(&ss2, &ct)
		if ss == ss2 {
			t.Fatal("a degenerate key decapsulated its own ciphertext")
		}
	}
	t.Run("f = 0", func(t *testing.T) { check(t, new([KeygenRandBytes]byte)) })
	if !HPS {
		t.Run("g = 0", func(t *testing.T) {
			var rand [KeygenRandBytes]byte
			rand[0] = 1
			check(t, &rand)
		})
	}
}
