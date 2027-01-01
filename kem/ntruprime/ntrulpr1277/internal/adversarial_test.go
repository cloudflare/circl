// Code generated from sntrup761/internal/adversarial_test.go by gen.go

package internal

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/kem"
)

// The tests in this file check the ring arithmetic, the encodings and the
// decapsulation logic against exact models (schoolbook products, an
// extended Euclidean algorithm over F_3, recursive ports of the reference
// Encode.c and Decode.c), with adversarial inputs. The fuzz targets run
// their seed corpus as part of the normal test suite.

// ---- exact models ----

// centeredReduce returns x reduced modulo Q into [-Q12, Q12].
func centeredReduce(x int64) int16 {
	r := x % Q
	if r < 0 {
		r += Q
	}
	if r > Q12 {
		r -= Q
	}
	return int16(r)
}

// centeredReduce3 returns x reduced modulo 3 into {-1, 0, 1}.
func centeredReduce3(x int64) int8 {
	r := x % 3
	if r < 0 {
		r += 3
	}
	if r == 2 {
		r = -1
	}
	return int8(r)
}

// naiveProduct returns the exact product of f and g folded modulo
// x^P - x - 1 but not reduced further.
func naiveProduct(f *[P]int16, g *[P]int8) [2 * P]int64 {
	var fg [2 * P]int64
	for i := range P {
		for j := range P {
			fg[i+j] += int64(f[i]) * int64(g[j])
		}
	}
	for i := 2*P - 2; i >= P; i-- {
		fg[i-P] += fg[i]
		fg[i-P+1] += fg[i]
	}
	return fg
}

// naiveRqMult returns f*g in Rq.
func naiveRqMult(f *[P]int16, g *[P]int8) [P]int16 {
	fg := naiveProduct(f, g)
	var h [P]int16
	for i := range P {
		h[i] = centeredReduce(fg[i])
	}
	return h
}

// naiveR3Mult returns f*g in R3.
func naiveR3Mult(f, g *[P]int8) [P]int8 {
	var ff [P]int16
	for i := range P {
		ff[i] = int16(f[i])
	}
	fg := naiveProduct(&ff, g)
	var h [P]int8
	for i := range P {
		h[i] = centeredReduce3(fg[i])
	}
	return h
}

// p3 is a polynomial over F_3 with coefficients in {0, 1, 2}, indexed by
// degree. It is only used by naiveR3Inv.
type p3 []int8

func p3Norm(a p3) p3 {
	for len(a) > 0 && a[len(a)-1] == 0 {
		a = a[:len(a)-1]
	}
	return a
}

func p3Add(a, b p3) p3 {
	out := make(p3, max(len(a), len(b)))
	for i := range out {
		x := 0
		if i < len(a) {
			x += int(a[i])
		}
		if i < len(b) {
			x += int(b[i])
		}
		out[i] = int8(x % 3)
	}
	return p3Norm(out)
}

func p3Scale(a p3, c int8) p3 {
	out := make(p3, len(a))
	for i := range a {
		out[i] = int8(int(a[i]) * int(c) % 3)
	}
	return p3Norm(out)
}

// p3Mul returns a*b modulo x^P - x - 1.
func p3Mul(a, b p3) p3 {
	out := make(p3, max(len(a)+len(b), P))
	for i := range a {
		if a[i] == 0 {
			continue
		}
		for j := range b {
			out[i+j] = int8((int(out[i+j]) + int(a[i])*int(b[j])) % 3)
		}
	}
	for i := len(out) - 1; i >= P; i-- {
		c := int(out[i])
		out[i] = 0
		out[i-P] = int8((int(out[i-P]) + c) % 3)
		out[i-P+1] = int8((int(out[i-P+1]) + c) % 3)
	}
	return p3Norm(out[:P])
}

// p3Divmod returns q, r with a = q*b + r and deg r < deg b.
func p3Divmod(a, b p3) (p3, p3) {
	a = p3Norm(append(p3{}, a...))
	q := make(p3, max(len(a)-len(b)+1, 1))
	for len(a) >= len(b) && len(a) > 0 {
		shift := len(a) - len(b)
		c := int8(int(a[len(a)-1]) * int(b[len(b)-1]) % 3)
		q[shift] = c
		for i := range b {
			a[shift+i] = int8((((int(a[shift+i]) - int(c)*int(b[i])) % 3) + 3) % 3)
		}
		a = p3Norm(a)
	}
	return p3Norm(q), a
}

// naiveR3Inv returns the inverse of g in R3 with coefficients in
// {-1, 0, 1}, or nil if g is not invertible. It runs the extended
// Euclidean algorithm over F_3, independently of r3Recip.
func naiveR3Inv(g *[P]int8) []int8 {
	m := make(p3, P+1)
	m[0], m[1], m[P] = 2, 2, 1
	a := make(p3, P)
	for i := range P {
		a[i] = int8((int(g[i]) + 3) % 3)
	}
	r0, r1, s0, s1 := m, p3Norm(a), p3{0}, p3{1}
	for len(p3Norm(r1)) > 0 {
		q, r := p3Divmod(r0, r1)
		r0, r1 = r1, r
		s0, s1 = s1, p3Add(s0, p3Scale(p3Mul(q, s1), 2))
	}
	if r0 = p3Norm(r0); len(r0) != 1 || r0[0] == 0 {
		return nil
	}
	// g*s0 = r0[0], and r0[0] is its own inverse in F_3.
	inv := p3Scale(s0, r0[0])
	if chk := p3Mul(a, inv); len(chk) != 1 || chk[0] != 1 {
		panic("naiveR3Inv: model error")
	}
	out := make([]int8, P)
	for i := range P {
		switch {
		case i >= len(inv), inv[i] == 0:
			out[i] = 0
		case inv[i] == 1:
			out[i] = 1
		default:
			out[i] = -1
		}
	}
	return out
}

// refEncode is a direct recursive port of the reference Encode.c with
// fresh temporaries at every level; R and M are left unchanged.
func refEncode(R, M []uint16) []byte {
	n := len(R)
	if n == 1 {
		var out []byte
		r, m := uint32(R[0]), uint32(M[0])
		for m > 1 {
			out = append(out, byte(r%256))
			r /= 256
			m = (m + 255) / 256
		}
		return out
	}
	var out []byte
	R2, M2 := make([]uint16, (n+1)/2), make([]uint16, (n+1)/2)
	for i := 0; i+2 <= n; i += 2 {
		rp, mp := R[i:i+2], M[i:i+2]
		m0 := uint32(mp[0])
		r := uint32(rp[0]) + uint32(rp[1])*m0
		m := uint32(mp[1]) * m0
		for m >= 16384 {
			out = append(out, byte(r%256))
			r /= 256
			m = (m + 255) / 256
		}
		R2[i/2], M2[i/2] = uint16(r), uint16(m)
	}
	if n%2 == 1 {
		R2[n/2], M2[n/2] = R[n-1], M[n-1]
	}
	return append(out, refEncode(R2, M2)...)
}

// refDecode is a direct recursive port of the reference Decode.c with
// fresh temporaries at every level.
func refDecode(in []byte, M []uint16) []uint16 {
	n := len(M)
	out := make([]uint16, n)
	if n == 1 {
		switch {
		case M[0] == 1:
			out[0] = 0
		case M[0] <= 256:
			out[0] = uint32ModUint14(uint32(in[0]), M[0])
		default:
			out[0] = uint32ModUint14(uint32(in[0])+uint32(in[1])<<8, M[0])
		}
		return out
	}
	h := (n + 1) / 2
	M2 := make([]uint16, h)
	bottomr, bottomt := make([]uint16, n/2), make([]uint32, n/2)
	i := 0
	for ; i+1 < n; i += 2 {
		m := uint32(M[i]) * uint32(M[i+1])
		switch {
		case m > 256*16383:
			bottomt[i/2] = 256 * 256
			bottomr[i/2] = uint16(in[0]) + 256*uint16(in[1])
			in = in[2:]
			M2[i/2] = uint16(((m+255)/256 + 255) / 256)
		case m >= 16384:
			bottomt[i/2] = 256
			bottomr[i/2] = uint16(in[0])
			in = in[1:]
			M2[i/2] = uint16((m + 255) / 256)
		default:
			bottomt[i/2] = 1
			bottomr[i/2] = 0
			M2[i/2] = uint16(m)
		}
	}
	if i < n {
		M2[i/2] = M[i]
	}
	R2 := refDecode(in, M2)
	for i = 0; i+1 < n; i += 2 {
		r := uint32(bottomr[i/2]) + bottomt[i/2]*uint32(R2[i/2])
		r1, r0 := uint32DivmodUint14(r, M[i])
		out[i], out[i+1] = r0, uint32ModUint14(r1, M[i+1])
	}
	if i < n {
		out[i] = R2[i/2]
	}
	return out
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

// padTo returns the first n bytes of b, zero-padded at the end.
func padTo(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out, b)
	return out
}

// wordsFrom returns P pseudorandom words derived from b.
func wordsFrom(b []byte) [P]uint32 {
	var L [P]uint32
	buf := shake(b, 4*P)
	for i := range P {
		L[i] = binary.LittleEndian.Uint32(buf[4*i:])
	}
	return L
}

// randomRq returns a polynomial with coefficients in [-Q12, Q12].
func randomRq(b []byte) [P]int16 {
	var f [P]int16
	buf := shake(b, 2*P)
	for i := range P {
		v := int16(binary.LittleEndian.Uint16(buf[2*i:]) % (Q12 + 1))
		if buf[2*i]&0x80 != 0 {
			v = -v
		}
		f[i] = v
	}
	return f
}

// randomSmall returns a polynomial with coefficients in {-1, 0, 1}.
func randomSmall(b []byte) [P]int8 {
	var f [P]int8
	buf := shake(b, P)
	for i := range P {
		f[i] = int8(buf[i]%3) - 1
	}
	return f
}

// randomDigits returns digits below the moduli M.
func randomDigits(b []byte, M []uint16) []uint16 {
	buf := shake(b, 2*len(M))
	out := make([]uint16, len(M))
	for i := range M {
		out[i] = binary.LittleEndian.Uint16(buf[2*i:]) % M[i]
	}
	return out
}

// one returns the constant polynomial 1.
func one() [P]int16 {
	var r [P]int16
	r[0] = 1
	return r
}

// oneSmall returns the constant polynomial 1 with small coefficients.
func oneSmall() [P]int8 {
	var r [P]int8
	r[0] = 1
	return r
}

// ---- encodings against the model ----

// checkEncodeDecode checks the mixed-radix codec of the byte strings of
// length len(M)-independent size n with moduli M: decoding arbitrary
// strings agrees with the reference and yields in-range digits, in-range
// digits round-trip and encode as the reference does, and encoding is
// injective on digits differing in one position.
func checkEncodeDecode(t *testing.T, s []byte, b []byte, M []uint16) {
	t.Helper()
	var out [P]uint16
	var s16 [3*P + 64]uint16
	var s32 [P]uint32
	decode(out[:], s, M[:], s16[:], s32[:])
	for i := range P {
		if out[i] >= M[i] {
			t.Fatalf("decoded digit %d = %d is not below its modulus %d", i, out[i], M[i])
		}
	}
	if want := refDecode(s, M); !bytes.Equal(u16bytes(out[:]), u16bytes(want)) {
		t.Fatal("decode differs from the reference recursion")
	}

	R := randomDigits(b, M)
	if !bytes.Equal(encodeCopy(R, M), refEncode(R, M)) {
		t.Fatal("encode differs from the reference recursion")
	}
	dec := make([]byte, len(s))
	copy(dec, refEncode(R, M))
	if again := refDecode(dec, M); !bytes.Equal(u16bytes(R), u16bytes(again)) {
		t.Fatal("the reference did not round-trip in-range digits")
	}
	decode(out[:], dec, M[:], s16[:], s32[:])
	if !bytes.Equal(u16bytes(out[:]), u16bytes(R)) {
		t.Fatal("decode(encode(R)) != R")
	}

	// Changing one digit must change the encoding.
	R2 := append([]uint16(nil), R...)
	R2[len(R2)-1] = (R2[len(R2)-1] + 1) % M[len(M)-1]
	if bytes.Equal(encodeCopy(R2, M), dec) {
		t.Fatal("two digit vectors share an encoding")
	}
}

// encodeCopy returns encode(R, M) without modifying its arguments.
func encodeCopy(R, M []uint16) []byte {
	want := refEncode(R, M)
	R, M = append([]uint16(nil), R...), append([]uint16(nil), M...)
	out := make([]byte, len(want))
	encode(out, R, M)
	if len(out) != len(want) {
		panic("encodeCopy: encode wrote an unexpected number of bytes")
	}
	return out
}

// u16bytes returns x as a byte string for comparison.
func u16bytes(x []uint16) []byte {
	out := make([]byte, 2*len(x))
	for i, v := range x {
		binary.LittleEndian.PutUint16(out[2*i:], v)
	}
	return out
}

// FuzzEncodeDecode exercises the mixed-radix codec of sntrup public keys
// (moduli Q) and of ciphertext bodies (moduli (Q+2)/3).
func FuzzEncodeDecode(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Add(append([]byte{0}, bytes.Repeat([]byte{0xff}, RqBytes)...))
	f.Add(append([]byte{1}, bytes.Repeat([]byte{0xff}, RoundedBytes)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			b = []byte{0}
		}
		var M [P]uint16
		if b[0]%2 == 1 {
			for i := range P {
				M[i] = (Q + 2) / 3
			}
			checkEncodeDecode(t, padTo(b[1:], RoundedBytes), b, M[:])
			return
		}
		for i := range P {
			M[i] = Q
		}
		checkEncodeDecode(t, padTo(b[1:], RqBytes), b, M[:])
	})
}

// FuzzRqRoundedCodec checks that rqEncode/rqDecode and roundedEncode/
// roundedDecode round-trip in-range polynomials and agree with the
// reference.
func FuzzRqRoundedCodec(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		var M [P]uint16
		for i := range P {
			M[i] = Q
		}
		r := randomRq(b)
		enc := make([]byte, RqBytes)
		rqEncode(enc, &r)
		var digits [P]uint16
		for i := range P {
			digits[i] = uint16(int32(r[i]) + Q12)
		}
		if !bytes.Equal(enc, refEncode(digits[:], M[:])) {
			t.Fatal("rqEncode differs from the reference")
		}
		var back [P]int16
		rqDecode(&back, enc)
		if back != r {
			t.Fatal("rqDecode(rqEncode(r)) != r")
		}

		rounded := r
		for i := range P {
			rounded[i] = 3 * (r[i] / 3)
			digits[i] = uint16((int32(rounded[i]) + Q12) / 3)
			M[i] = (Q + 2) / 3
		}
		enc = make([]byte, RoundedBytes)
		roundedEncode(enc, &rounded)
		if !bytes.Equal(enc, refEncode(digits[:], M[:])) {
			t.Fatal("roundedEncode differs from the reference")
		}
		roundedDecode(&back, enc)
		if back != rounded {
			t.Fatal("roundedDecode(roundedEncode(r)) != r")
		}
	})
}

// FuzzSmallCodec checks smallEncode/smallDecode against the bit layout of
// the reference: 2 bits per coefficient, LSB first, in the last byte the
// final coefficient followed by zero padding. Like the reference, the
// decoder maps the unused digit 3 to the out-of-range coefficient 2;
// PrivateKey.Unpack, not the codec, rejects such strings.
func FuzzSmallCodec(f *testing.F) {
	f.Add(make([]byte, SmallBytes))
	f.Add(bytes.Repeat([]byte{0xff}, SmallBytes))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := padTo(b, SmallBytes)
		var g [P]int8
		smallDecode(&g, s)
		short := true
		for i := range P {
			digit := (s[i/4] >> (2 * (i % 4))) & 3
			if g[i] != int8(digit)-1 {
				t.Fatalf("coefficient %d = %d, want digit %d - 1", i, g[i], digit)
			}
			short = short && digit != 3
		}
		enc := make([]byte, SmallBytes)
		smallEncode(enc, &g)
		// The padding bits of the last byte are not decoded, and are
		// re-encoded as zero.
		s[SmallBytes-1] &= 3
		if !bytes.Equal(enc, s) {
			t.Fatal("smallEncode(smallDecode(s)) != s without padding bits")
		}
		if short {
			var back [P]int8
			smallDecode(&back, enc)
			if back != g {
				t.Fatal("smallDecode(smallEncode(g)) != g")
			}
		}
	})
}

// FuzzTopInputs checks topEncode/topDecode and inputsEncode.
func FuzzTopInputs(f *testing.F) {
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, b []byte) {
		s := padTo(b, TopBytes)
		var T [I]int8
		topDecode(&T, s)
		for i := range I {
			if T[i] < 0 || T[i] > 15 {
				t.Fatalf("decoded top coefficient %d = %d is not in [0, 16)", i, T[i])
			}
		}
		enc := make([]byte, TopBytes)
		topEncode(enc, &T)
		if !bytes.Equal(enc, s) {
			t.Fatal("topEncode(topDecode(s)) != s")
		}

		r := randomSmall(b)
		if LPR {
			// The NTRU LPRime input is a bit vector.
			for i := range P {
				r[i] &= 1
			}
		}
		var in [InputsBytes]byte
		inputsEncode(&in, &r)
		if LPR {
			for i := range I {
				if bit := (in[i>>3] >> (i & 7)) & 1; bit != byte(r[i]) {
					t.Fatalf("encoded input bit %d = %d, want %d", i, bit, r[i])
				}
			}
			return
		}
		enc = make([]byte, SmallBytes)
		smallEncode(enc, &r)
		if !bytes.Equal(in[:], enc) {
			t.Fatal("inputsEncode differs from smallEncode for sntrup")
		}
	})
}

// ---- ring arithmetic and reciprocals against the models ----

func FuzzRqMultSmall(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, g := randomRq(b), randomSmall(append(bytes.Clone(b), 1))
		if len(b) > 0 && b[0]&1 != 0 {
			// The largest magnitudes the callers pass.
			for i := range P {
				a[i], g[i] = Q12, int8(1-2*(i%2))
			}
		}
		var h [P]int16
		rqMultSmall(&h, &a, &g)
		want := naiveRqMult(&a, &g)
		if h != want {
			t.Fatal("rqMultSmall differs from the exact product")
		}
		h2 := a
		rqMultSmall(&h2, &h2, &g)
		if h2 != want {
			t.Fatal("rqMultSmall with h = f differs from the exact product")
		}

		rqMult3(&h, &h)
		for i := range P {
			if h[i] != centeredReduce(3*int64(want[i])) {
				t.Fatalf("rqMult3 coefficient %d = %d, want %d", i, h[i], centeredReduce(3*int64(want[i])))
			}
		}
		var round3 [P]int16
		round(&round3, &h)
		for i := range P {
			if round3[i]%3 != 0 || round3[i]-h[i] > 1 || h[i]-round3[i] > 1 {
				t.Fatalf("round coefficient %d: %d -> %d", i, h[i], round3[i])
			}
		}
	})
}

func FuzzR3Mult(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		f, g := randomSmall(b), randomSmall(append(bytes.Clone(b), 1))
		var h [P]int8
		r3Mult(&h, &f, &g)
		if want := naiveR3Mult(&f, &g); h != want {
			t.Fatal("r3Mult differs from the exact product")
		}
	})
}

func FuzzR3Recip(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1, 2})
	f.Fuzz(func(t *testing.T, b []byte) {
		g := randomSmall(b)
		if len(b) > 1 {
			switch b[0] % 4 {
			case 0:
				for i := range P {
					g[i] = 1
				}
			case 1:
				for i := range P {
					g[i] = -1
				}
			case 2:
				g = [P]int8{}
				g[int(b[1])%P] = 1
			}
		}
		var ginv [P]int8
		got := r3Recip(&ginv, &g)
		want := naiveR3Inv(&g)
		switch {
		case want == nil && got != -1:
			t.Fatal("r3Recip reported a non-invertible polynomial as invertible")
		case want == nil:
			return
		case got != 0:
			t.Fatal("r3Recip reported an invertible polynomial as non-invertible")
		}
		for i := range P {
			if ginv[i] != want[i] {
				t.Fatalf("1/g coefficient %d = %d, want %d", i, ginv[i], want[i])
			}
		}
		if h := naiveR3Mult(&ginv, &g); h != oneSmall() {
			t.Fatal("(1/g)*g != 1 in R3")
		}
	})
}

func FuzzRqRecip3(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{0, 1}) // a short polynomial
	f.Add([]byte{1, 2})
	f.Fuzz(func(t *testing.T, b []byte) {
		// x^P - x - 1 is irreducible modulo Q, so every nonzero small
		// polynomial has an inverse; short polynomials are a special case.
		in := randomSmall(b)
		if len(b) > 1 && b[0]%2 == 0 {
			L := wordsFrom(b[1:])
			shortFromList(&in, &L)
			if weightwMask(&in) != 0 {
				t.Fatal("shortFromList did not return weight W")
			}
		}
		zero := true
		for _, c := range in {
			zero = zero && c == 0
		}
		var finv [P]int16
		rqRecip3(&finv, &in)
		if zero {
			return
		}
		var h [P]int16
		rqMultSmall(&h, &finv, &in)
		rqMult3(&h, &h)
		if h != one() {
			t.Fatal("3*f*(1/(3f)) != 1 in Rq")
		}
	})
}

// TestArithStructured checks the arithmetic helpers on boundary values.
func TestArithStructured(t *testing.T) {
	if fqRecip(1) != 1 || fqRecip(-1) != -1 || fqFreeze(2*int32(fqRecip(2))) != 1 {
		t.Fatal("fqRecip is not the inverse modulo Q")
	}
	for _, c := range []struct{ x, nz, neg int16 }{
		{0, 0, 0}, {1, -1, 0}, {-1, -1, -1}, {32767, -1, 0}, {-32768, -1, -1}, {16384, -1, 0},
	} {
		if int16(int16NonzeroMask(c.x)) != c.nz || int16(int16NegativeMask(c.x)) != c.neg {
			t.Fatalf("masks of %d: nonzero %d, negative %d", c.x, int16NonzeroMask(c.x), int16NegativeMask(c.x))
		}
	}
	for _, m := range []uint16{2, 3, Q, (Q + 2) / 3, 255, 256, 16383} {
		for _, x := range []uint32{0, 1, uint32(m) - 1, uint32(m), uint32(m) + 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFF - uint32(m)} {
			if q, r := uint32DivmodUint14(x, m); q != x/uint32(m) || r != uint16(x%uint32(m)) {
				t.Fatalf("uint32DivmodUint14(%d, %d) = (%d, %d)", x, m, q, r)
			}
		}
	}
	for _, x := range []int32{0, 1, -1, Q12, -Q12, Q12 + 1, -Q12 - 1, 1 << 30, -1 << 30} {
		if got, want := fqFreeze(x), centeredReduce(int64(x)); got != want {
			t.Fatalf("fqFreeze(%d) = %d, want %d", x, got, want)
		}
	}
}

// TestSmallFromWordsZero documents the word that makes Small_random output
// the zero polynomial: a randomness source repeating it never produces an
// invertible g, which key generation for sntrup requires.
func TestSmallFromWordsZero(t *testing.T) {
	var L [P]uint32
	for i := range P {
		L[i] = 0x20000000 // (0x20000000 * 3) >> 30 = 1
	}
	var g, ginv [P]int8
	smallFromWords(&g, &L)
	if g != ([P]int8{}) {
		t.Fatal("the constant word does not sample the zero polynomial")
	}
	if r3Recip(&ginv, &g) != -1 {
		t.Fatal("r3Recip reported the zero polynomial as invertible")
	}
}

// ---- decapsulation ----

// drbgReader is an io.Reader over a DRBG.
type drbgReader struct{ g *nist.DRBG }

func (r drbgReader) Read(b []byte) (int, error) {
	r.g.Fill(b)
	return len(b), nil
}

var (
	testKeysOnce sync.Once
	testPK       *PublicKey
	testSK       *PrivateKey
)

// testKeys returns a fixed key pair of this parameter set.
func testKeys() (*PublicKey, *PrivateKey) {
	testKeysOnce.Do(func() {
		var seed [48]byte
		for i := range seed {
			seed[i] = byte(0x31 + 5*i)
		}
		g := nist.NewDRBG(&seed)
		pk, sk, err := GenerateKeyPair(drbgReader{&g})
		if err != nil {
			panic(err)
		}
		testPK, testSK = pk, sk
	})
	return testPK, testSK
}

// modelHashPrefix returns the first 32 bytes of SHA-512(b ‖ parts...).
func modelHashPrefix(b byte, parts ...[]byte) [HashBytes]byte {
	x := []byte{b}
	for _, p := range parts {
		x = append(x, p...)
	}
	h := sha512.Sum512(x)
	return [32]byte(h[:32])
}

// rejectionKey returns the key HashSession(0, ., ct) that decapsulation
// derives from a rejected ciphertext.
func rejectionKey(sk *PrivateKey, ct *[CiphertextSize]byte) [SharedKeySize]byte {
	if LPR {
		return modelHashPrefix(0, sk.rho[:], ct[:])
	}
	x := modelHashPrefix(3, sk.rho[:])
	return modelHashPrefix(0, x[:], ct[:])
}

// wordsForShort returns the EncapsulationSeedSize bytes that make
// shortFromList output r, which must have exactly W nonzero coefficients.
func wordsForShort(t *testing.T, r *[P]int8) [EncapsulationSeedSize]byte {
	t.Helper()
	var seed [EncapsulationSeedSize]byte
	var nonzeros, zeros []int
	for i := range P {
		if r[i] == 0 {
			zeros = append(zeros, i)
			continue
		}
		if r[i] != 1 && r[i] != -1 {
			t.Fatalf("decrypted coefficient %d = %d is not short", i, r[i])
		}
		nonzeros = append(nonzeros, i)
	}
	if len(nonzeros) != W {
		t.Fatalf("decrypted %d nonzeros, want %d", len(nonzeros), W)
	}
	// The first W words carry the nonzeros, ranked by output position; the
	// sign is bit 1 and the tag of the remaining words is 1.
	for k, pos := range nonzeros {
		w := uint32(pos) << 2
		if r[pos] == 1 {
			w |= 2
		}
		binary.LittleEndian.PutUint32(seed[4*k:], w)
	}
	for k, pos := range zeros {
		binary.LittleEndian.PutUint32(seed[4*(W+k):], uint32(pos)<<2|1)
	}
	return seed
}

// checkDecrypted checks the shape of the decrypted input.
func checkDecrypted(t *testing.T, r *[P]int8) {
	t.Helper()
	weight := 0
	for i, c := range r {
		if c < -1 || c > 1 || (LPR && (c < 0 || (i >= I && c != 0))) {
			t.Fatalf("decrypted coefficient %d = %d is out of range", i, c)
		}
		weight += int(c & 1)
	}
	if !LPR && weight != W {
		t.Fatalf("decrypted %d nonzero coefficients, want %d", weight, W)
	}
}

// FuzzZDecrypt checks that decapsulation accepts a ciphertext exactly when
// it is an honest encapsulation to the public key, that accepted
// ciphertexts derive the key of that encapsulation, and that rejected
// ciphertexts derive the rejection key.
func FuzzZDecrypt(f *testing.F) {
	pk, sk := testKeys()
	var honest, ct [CiphertextSize]byte
	var honestSs, ss, encSs [SharedKeySize]byte
	pk.EncapsulateTo(&honest, &honestSs, (*[EncapsulationSeedSize]byte)(shake([]byte("honest"), EncapsulationSeedSize)))
	f.Add(append([]byte{0}, honest[:]...))
	f.Add(append([]byte{0}, bytes.Repeat([]byte{0xff}, CiphertextSize)...))
	f.Add(append([]byte{1}, honest[:]...))
	f.Add(append([]byte{2}, 1))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			b = []byte{0}
		}
		mode, data := b[0]%3, b[1:]
		switch mode {
		case 0: // arbitrary bytes
			copy(ct[:], padTo(data, CiphertextSize))
		case 1: // honest ciphertext with zero-padded XOR mutations
			ct = honest
			for i, x := range padTo(data, CiphertextSize) {
				ct[i] ^= x
			}
		default: // honest encapsulation with a sampled input
			pk.EncapsulateTo(&ct, &encSs, (*[EncapsulationSeedSize]byte)(padTo(data, EncapsulationSeedSize)))
		}

		var r [P]int8
		sk.zDecrypt(&r, &ct)
		checkDecrypted(t, &r)
		var cnew [CiphertextSize]byte
		var rEnc [InputsBytes]byte
		pk.hide(&cnew, &rEnc, &r)
		sk.DecapsulateTo(&ss, &ct)

		if cnew == ct {
			// Accepted: an encapsulator whose input is r derives the same.
			var seed [EncapsulationSeedSize]byte
			if LPR {
				copy(seed[:], rEnc[:]) // InputsBytes == EncapsulationSeedSize == 32
			} else {
				seed = wordsForShort(t, &r)
			}
			var ct2 [CiphertextSize]byte
			var ss2 [SharedKeySize]byte
			pk.EncapsulateTo(&ct2, &ss2, &seed)
			if ct2 != ct || ss2 != ss {
				t.Fatal("an accepted ciphertext is not reproduced by encapsulating its decrypted input")
			}
			if mode == 2 && ss != encSs {
				t.Fatal("an honest encapsulation derived different keys on both sides")
			}
			return
		}
		if want := rejectionKey(sk, &ct); ss != want {
			t.Fatal("a rejected ciphertext did not yield the rejection key")
		}
		if mode == 2 {
			t.Fatal("an honest encapsulation was rejected")
		}
	})
}

// FuzzKeyUnpack checks that PublicKey.Unpack and PrivateKey.Unpack never
// panic, return only kem.ErrPubKey and kem.ErrPrivKey, and that an
// accepted private key embeds a valid public key and decapsulates honest
// ciphertexts to the encapsulated key.
func FuzzKeyUnpack(f *testing.F) {
	_, sk := testKeys()
	var honest [PrivateKeySize]byte
	sk.Pack(&honest)
	f.Add(append([]byte{0}, make([]byte, PrivateKeySize)...))
	f.Add([]byte{1}) // the honest key, unmodified
	pos := make([]byte, 2)
	binary.BigEndian.PutUint16(pos, uint16(PrivateKeySize-1))
	f.Add(append(append([]byte{2}, pos...), 0xff))
	// A non-canonical embedded public key (canonical ones never end in
	// 0xff) with a zero Hash4 field: only the public key check rejects it.
	var diff [PrivateKeySize]byte
	diff[SecretKeysBytes+PublicKeySize-1] = honest[SecretKeysBytes+PublicKeySize-1] ^ 0xff
	copy(diff[PrivateKeySize-HashBytes:], honest[PrivateKeySize-HashBytes:])
	f.Add(append([]byte{1}, diff[:]...))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			b = []byte{0}
		}
		mode, data := b[0]%3, b[1:]
		var buf [PrivateKeySize]byte
		switch mode {
		case 0:
			copy(buf[:], padTo(data, PrivateKeySize))
		case 1:
			buf = honest
			for i, x := range padTo(data, PrivateKeySize) {
				buf[i] ^= x
			}
		default:
			buf = honest
			if len(data) >= 2 {
				p := (int(data[0])<<8 | int(data[1])) % PrivateKeySize
				buf[p] ^= data[2%len(data)] | 1
			}
		}

		var pk2 PublicKey
		err := pk2.Unpack((*[PublicKeySize]byte)(buf[SecretKeysBytes : SecretKeysBytes+PublicKeySize]))
		if err != nil && !errors.Is(err, kem.ErrPubKey) {
			t.Fatalf("PublicKey.Unpack returned %v", err)
		}
		var sk2 PrivateKey
		skErr := sk2.Unpack(&buf)
		if skErr != nil && !errors.Is(skErr, kem.ErrPrivKey) {
			t.Fatalf("PrivateKey.Unpack returned %v", skErr)
		}
		// The private key embeds its public key and a hash of it: it is
		// valid only if that public key is.
		if skErr == nil && (err != nil || !sk2.pk.Equal(&pk2)) {
			t.Fatal("PrivateKey.Unpack accepted a key with an invalid public key")
		}
		if skErr != nil {
			return
		}
		var packed [PrivateKeySize]byte
		sk2.Pack(&packed)
		if packed != buf {
			t.Fatal("Pack(Unpack(buf)) != buf")
		}
		// An accepted key matches its public key, and NTRU Prime has no
		// decryption failures: honest ciphertexts always decapsulate.
		var ct [CiphertextSize]byte
		var ss, ss2 [SharedKeySize]byte
		sk2.pk.EncapsulateTo(&ct, &ss, (*[EncapsulationSeedSize]byte)(shake(b, EncapsulationSeedSize)))
		sk2.DecapsulateTo(&ss2, &ct)
		if ss2 != ss {
			t.Fatal("accepted private key does not decapsulate an honest ciphertext")
		}
	})
}
