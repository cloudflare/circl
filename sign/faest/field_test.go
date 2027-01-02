package faest

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/cloudflare/circl/internal/test"
)

var testFields = []struct {
	bits int
	f    *field
}{{128, field128}, {192, field192}, {256, field256}}

func randGF(t testing.TB, f *field) gf {
	t.Helper()
	b := make([]byte, f.size)
	_, err := rand.Read(b)
	test.CheckNoErr(t, err, "reading randomness")
	return f.load(b)
}

func gfBytes(f *field, x *gf) []byte {
	b := make([]byte, f.size)
	f.store(b, x)
	return b
}

func TestFieldVectors(t *testing.T) {
	v := readVectors(t, "fields")
	for _, tf := range testFields {
		f, n := tf.f, tf.bits
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			ns := fmt.Sprintf("bf%d_mul", n)
			x := f.load(v.bytes(t, ns+".lhs"))
			y := f.load(v.bytes(t, ns+".rhs"))
			var z gf
			f.mul(&z, &x, &y)
			if got, want := gfBytes(f, &z), v.bytes(t, ns+".expected"); !bytes.Equal(got, want) {
				test.ReportError(t, got, want, "mul")
			}

			ns = fmt.Sprintf("bf%d_mul_64", n)
			x = f.load(v.bytes(t, ns+".lhs"))
			f.mul64(&z, &x, binary.LittleEndian.Uint64(v.bytes(t, ns+".rhs")))
			if got, want := gfBytes(f, &z), v.bytes(t, ns+".expected"); !bytes.Equal(got, want) {
				test.ReportError(t, got, want, "mul64")
			}

			xs := v.bytes(t, fmt.Sprintf("enc_poly%d_vec_xs", n))
			ys := v.bytes(t, fmt.Sprintf("enc_poly%d_vec_ys", n))
			ps := v.bytes(t, fmt.Sprintf("enc_poly%d_vec_products", n))
			for i := 0; i < len(xs); i += f.size {
				x, y = f.load(xs[i:]), f.load(ys[i:])
				f.mul(&z, &x, &y)
				if got, want := gfBytes(f, &z), ps[i:i+f.size]; !bytes.Equal(got, want) {
					test.ReportError(t, got, want, "mul", i/f.size)
				}
			}

			in := v.bytes(t, fmt.Sprintf("poly%d_from_8_poly1_input", n))
			out := v.byteList(t, fmt.Sprintf("poly%d_from_8_poly1_output", n))
			for i := range in {
				z = f.byteCombineBits(in[i])
				if got, want := gfBytes(f, &z), out[i]; !bytes.Equal(got, want) {
					test.ReportError(t, got, want, "byteCombineBits", in[i])
				}
			}

			in = v.bytes(t, fmt.Sprintf("poly%d_from_8_poly%d_input", n, n))
			out = v.byteList(t, fmt.Sprintf("poly%d_from_8_poly%d_output", n, n))
			for i := range out {
				var e [8]gf
				for j := range e {
					e[j] = f.load(in[(8*i+j)*f.size:])
				}
				z = f.byteCombine(&e)
				if got, want := gfBytes(f, &z), out[i]; !bytes.Equal(got, want) {
					test.ReportError(t, got, want, "byteCombine", i)
				}
			}
		})
	}
}

// The hash of the leaf commitments is u*x0 + x1 in GF(2^3λ), for a key u, an
// element x0 of GF(2^λ) and an element x1 of GF(2^3λ).
func TestMulWideVectors(t *testing.T) {
	v := readVectors(t, "leaf_hash")
	for _, tf := range testFields {
		f, n := tf.f, tf.bits
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			ns := fmt.Sprintf("leaf_hash_%d", n)
			x := v.bytes(t, ns+".x")
			u, x1 := bytesToWords(v.bytes(t, ns+".uhash")), bytesToWords(x[f.size:])
			x0 := f.load(x)
			h := make([]uint64, 3*f.words)
			f.mulWide(h, u, &x0)
			got := make([]byte, 3*f.size)
			for i := range h {
				binary.LittleEndian.PutUint64(got[8*i:], h[i]^x1[i])
			}
			if want := v.bytes(t, ns+".expected_h"); !bytes.Equal(got, want) {
				test.ReportError(t, got, want, "leaf hash")
			}
		})
	}
}

func TestFieldLaws(t *testing.T) {
	for _, tf := range testFields {
		f := tf.f
		t.Run(fmt.Sprint(tf.bits), func(t *testing.T) {
			one := gf{1}
			for i := 0; i < 64; i++ {
				a, b, c := randGF(t, f), randGF(t, f), randGF(t, f)
				var ab, ba, abc1, abc2, bc, t1, t2, sum gf
				f.mul(&ab, &a, &b)
				f.mul(&ba, &b, &a)
				if ab != ba {
					t.Fatal("multiplication is not commutative")
				}
				f.mul(&abc1, &ab, &c)
				f.mul(&bc, &b, &c)
				f.mul(&abc2, &a, &bc)
				if abc1 != abc2 {
					t.Fatal("multiplication is not associative")
				}
				gfAdd(&sum, &b, &c)
				f.mul(&t1, &a, &sum)
				f.mul(&t2, &a, &c)
				gfAdd(&t2, &t2, &ab)
				if t1 != t2 {
					t.Fatal("multiplication does not distribute over addition")
				}
				f.mul(&t1, &a, &one)
				if t1 != a {
					t.Fatal("one is not the multiplicative identity")
				}
				f.mul64(&t1, &a, b[0])
				lo := gf{b[0]}
				f.mul(&t2, &a, &lo)
				if t1 != t2 {
					t.Fatal("mul64 disagrees with mul")
				}
				f.sqr(&t1, &a)
				f.mul(&t2, &a, &a)
				if t1 != t2 {
					t.Fatal("sqr disagrees with mul")
				}
				if gfEqual(&a, &a) != 1 || gfEqual(&a, &t1) != 0 {
					t.Fatal("gfEqual is wrong")
				}
			}
		})
	}
}

// The generator α of GF(2^8) inside GF(2^λ) must be a root of the AES
// polynomial x^8 + x^4 + x^3 + x + 1, and ByteCombine must be a ring
// homomorphism from GF(2^8).
func TestFieldSubfield(t *testing.T) {
	for _, tf := range testFields {
		f := tf.f
		t.Run(fmt.Sprint(tf.bits), func(t *testing.T) {
			var a8 gf
			f.mul(&a8, &f.alpha[6], &f.alpha[0])
			want := gf{1}
			gfAdd(&want, &want, &f.alpha[0])
			gfAdd(&want, &want, &f.alpha[2])
			gfAdd(&want, &want, &f.alpha[3])
			if a8 != want {
				t.Fatal("α is not a root of the AES polynomial")
			}
			for a := 0; a < 256; a++ {
				ea := f.byteCombineBits(byte(a))
				for _, b := range []byte{0x00, 0x01, 0x02, 0x53, 0xca, 0xff} {
					eb := f.byteCombineBits(b)
					var prod gf
					f.mul(&prod, &ea, &eb)
					if prod != f.byteCombineBits(gf8Mul(byte(a), b)) {
						t.Fatalf("ByteCombine(%#x)*ByteCombine(%#x) is wrong", a, b)
					}
				}
				var bitsOfA [8]gf
				for i := range bitsOfA {
					bitsOfA[i][0] = uint64(a>>i) & 1
				}
				if f.byteCombineSqr(&bitsOfA) != f.byteCombineBits(gf8Mul(byte(a), byte(a))) {
					t.Fatalf("byteCombineSqr(%#x) is wrong", a)
				}
			}
		})
	}
}

func TestGF8(t *testing.T) {
	if gf8Mul(0x57, 0x83) != 0xc1 { // FIPS 197, Section 4.2.
		t.Fatal("gf8Mul is wrong")
	}
	if gf8Inv(0) != 0 {
		t.Fatal("gf8Inv(0) must be 0")
	}
	for a := 1; a < 256; a++ {
		if gf8Mul(byte(a), gf8Inv(byte(a))) != 1 {
			t.Fatalf("gf8Inv(%#x) is wrong", a)
		}
	}
}

func BenchmarkFieldMul(b *testing.B) {
	for _, tf := range testFields {
		f := tf.f
		x, y := randGF(b, f), randGF(b, f)
		b.Run(fmt.Sprint(tf.bits), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				f.mul(&x, &x, &y)
			}
		})
	}
}
