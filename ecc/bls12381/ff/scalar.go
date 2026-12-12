package ff

import (
	"io"

	"github.com/cloudflare/circl/internal/conv"
)

// ScalarSize is the length in bytes of a Scalar.
const ScalarSize = 32

// scMont represents an element in the Montgomery domain (little-endian).
type scMont = [ScalarSize / 8]uint64

// scRaw represents a scalar in the integers domain (little-endian).
type scRaw = [ScalarSize / 8]uint64

// Scalar represents positive integers less than ScalarOrder.
type Scalar struct{ i scMont }

func (z Scalar) String() string            { x := z.fromMont(); return conv.Uint64Le2Hex(x[:]) }
func (z *Scalar) Set(x *Scalar)            { z.i = x.i }
func (z *Scalar) SetUint64(n uint64)       { z.toMont(&scRaw{n}) }
func (z *Scalar) SetOne()                  { z.SetUint64(1) }
func (z *Scalar) Random(r io.Reader) error { return randomInt(z.i[:], r, scOrder[:]) }
func (z Scalar) IsZero() int               { return ctUint64Eq(z.i[:], (&scMont{})[:]) }
func (z Scalar) IsEqual(x *Scalar) int     { return ctUint64Eq(z.i[:], x.i[:]) }
func (z *Scalar) Neg()                     { fiatScMontSub(&z.i, &scMont{}, &z.i) }
func (z *Scalar) Add(x, y *Scalar)         { fiatScMontAdd(&z.i, &x.i, &y.i) }
func (z *Scalar) Sub(x, y *Scalar)         { fiatScMontSub(&z.i, &x.i, &y.i) }
func (z *Scalar) Mul(x, y *Scalar)         { fiatScMontMul(&z.i, &x.i, &y.i) }
func (z *Scalar) Sqr(x *Scalar)            { fiatScMontSquare(&z.i, &x.i) }
func (z *Scalar) toMont(in *scRaw)         { fiatScMontMul(&z.i, in, &scRSquare) }
func (z Scalar) fromMont() (out scRaw)     { fiatScMontMul(&out, &z.i, &scMont{1}); return }

// ScalarOrder is the order of the scalar field of the pairing groups, order is
// returned as a big-endian slice.
//
//	ScalarOrder = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
func ScalarOrder() []byte { o := scOrder; return o[:] }

// Inv sets z to the multiplicative inverse of x, or zero if x is zero.
func (z *Scalar) Inv(x *Scalar) {
	// Addition chain from https://github.com/verifyhash/bls12-381-addition-chains
	// VerifyHash. (2026). https://doi.org/10.5281/zenodo.25039706
	// Computes z = x^(r-2) using 253 squarings and 39 multiplications.
	var i1, i3, i9, i18, i153, i306, i307, i309, i315, i925, i118707, i237414, i238339, i474828, i475135 Scalar

	i1.Set(x)
	i3.Sqr(x)
	i3.Mul(&i3, x)
	i9.Sqr(&i3)
	i9.Mul(&i9, &i3)
	i18.Sqr(&i9)
	i153.Sqr(&i18)
	i153.Sqr(&i153)
	i153.Sqr(&i153)
	i153.Mul(&i153, &i9)
	i306.Sqr(&i153)
	i307.Mul(x, &i306)
	i309.Mul(&i306, &i3)
	i925.Sqr(&i309)
	i925.Mul(&i925, &i307)
	i118707.Sqr(&i925)
	i118707.Sqr(&i118707)
	i118707.Sqr(&i118707)
	i118707.Sqr(&i118707)
	i118707.Sqr(&i118707)
	i118707.Sqr(&i118707)
	i118707.Sqr(&i118707)
	i118707.Mul(&i118707, &i307)
	i237414.Sqr(&i118707)
	i315.Mul(&i306, &i9)
	i474828.Sqr(&i237414)
	i475135.Mul(&i307, &i474828)
	i238339.Mul(&i925, &i237414)
	z.Set(&i474828)

	for _, s := range []struct {
		l int
		x *Scalar
	}{
		{6, &i925},
		{9, &i153},
		{4, &i3},
		{9, &i925},
		{3, &i3},
		{16, &i153},
		{2, &i238339},
		{7, &i118707},
		{9, &i315},
		{8, &i1},
		{16, &i307},
		{8, &i315},
		{17, &i307},
		{3, &i153},
		{8, &i307},
		{3, &i238339},
		{6, &i118707},
		{6, &i3},
		{8, &i475135},
		{10, &i925},
		{4, &i315},
		{8, &i238339},
		{2, &i238339},
		{10, &i238339},
		{4, &i118707},
		{14, &i475135},
		{18, &i238339},
		{4, &i118707},
		{14, &i475135},
	} {
		for i := 0; i < s.l; i++ {
			z.Sqr(z)
		}
		z.Mul(z, s.x)
	}
}

// SetBytes assigns to z the number modulo ScalarOrder stored in the slice
// (in big-endian order).
func (z *Scalar) SetBytes(data []byte) {
	in64 := setBytesUnbounded(data, scOrder[:])
	s := &scRaw{}
	copy(s[:], in64[:ScalarSize/8])
	z.toMont(s)
}

// MarshalBinary returns a slice of ScalarSize bytes that contains the minimal
// residue of z such that 0 <= z < ScalarOrder (in big-endian order).
func (z *Scalar) MarshalBinary() ([]byte, error) {
	x := z.fromMont()
	return conv.Uint64Le2BytesBe(x[:]), nil
}

// UnmarshalBinary reconstructs a Scalar from a slice that must have at least
// ScalarSize bytes and contain a number (in big-endian order) from 0
// to ScalarOrder-1.
func (z *Scalar) UnmarshalBinary(data []byte) error {
	if len(data) < ScalarSize {
		return errInputLength
	}
	in64, err := setBytesBounded(data[:ScalarSize], scOrder[:])
	if err == nil {
		s := &scRaw{}
		copy(s[:], in64[:ScalarSize/8])
		z.toMont(s)
	}
	return err
}

// SetString reconstructs a Fp from a numeric string from 0 to ScalarOrder-1.
func (z *Scalar) SetString(s string) error {
	in64, err := setString(s, scOrder[:])
	if err == nil {
		s := &scRaw{}
		copy(s[:], in64[:ScalarSize/8])
		z.toMont(s)
	}
	return err
}

func fiatScMontCmovznzU64(z *uint64, b, x, y uint64) { cselectU64(z, b, x, y) }

var (
	// scOrder is the order of the Scalar field (big-endian).
	scOrder = [ScalarSize]byte{
		0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48,
		0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
		0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe,
		0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
	}
	// scRSquare is R^2 mod scOrder, where R=2^256 (little-endian).
	scRSquare = scMont{
		0xc999e990f3f29c6d, 0x2b6cedcb87925c23,
		0x05d314967254398f, 0x0748d9d99f59ff11,
	}
)
