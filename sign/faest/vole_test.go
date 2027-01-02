package faest

import (
	"bytes"
	"testing"
)

func gfsBytes(f *field, xs []gf) []byte {
	out := make([]byte, len(xs)*f.size)
	for i := range xs {
		f.store(out[i*f.size:], &xs[i])
	}
	return out
}

func TestVOLEVectors(t *testing.T) {
	v := readVectors(t, "vole")
	for _, p := range allParams {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			ns := vectorName(p)
			var iv [ivSize]byte

			vc := p.voleCommit(testRootKey(p), &iv)
			checkBytes(t, vc.bavc.com, v.bytes(t, ns+".h"), "commitment")
			checkBytes(t, digest(vc.c), v.bytes(t, ns+".hashed_c"), "corrections")
			checkBytes(t, digest(vc.u), v.bytes(t, ns+".hashed_u"), "u")
			checkBytes(t, digest(gfsBytes(p.f, vc.uBar[:])), v.bytes(t, ns+".hashed_barU"), "masks")
			checkBytes(t, digest(vc.cMult), v.bytes(t, ns+".hashed_c_mult"), "gate corrections")
			checkBytes(t, digest(gfsBytes(p.f, vc.vBar[:])), v.bytes(t, ns+".hashed_barV"), "mask tags")
			checkBytes(t, digest(gfsBytes(p.f, vc.v)), v.bytes(t, ns+".hashed_v"), "v")

			// The challenge of the test vector has arbitrary grinding bits,
			// which the reference only checks when it verifies a signature.
			chall := v.bytes(t, ns+".chall")
			for i := p.lambda - p.wGrind; i < p.lambda; i++ {
				chall[i/8] &^= 1 << (i % 8)
			}
			hidden, ok := p.decodeChall3(chall)
			if !ok {
				t.Fatal("challenge rejected")
			}
			opening, ok := p.bavcOpen(vc.bavc, hidden)
			if !ok {
				t.Fatal("opening failed")
			}
			vo, ok := p.voleReconstruct(chall, opening, vc.c, vc.cMult, &iv)
			if !ok {
				t.Fatal("reconstruction failed")
			}
			checkBytes(t, vo.com, vc.bavc.com, "reconstructed commitment")
			checkBytes(t, digest(gfsBytes(p.f, vo.q)), v.bytes(t, ns+".hashed_q"), "q")
			checkBytes(t, digest(gfsBytes(p.f, vo.qBar[:])), v.bytes(t, ns+".hashed_barQ"), "mask keys")

			// The correlations must hold: q = v + u*Δ.
			for j := range vo.q {
				want := gfMulBit(&vo.delta, uint64(vc.u[j/8]>>(j%8)&1))
				gfAdd(&want, &want, &vc.v[j])
				if vo.q[j] != want {
					t.Fatalf("correlation %d does not hold", j)
				}
			}
			for m := range vo.qBar {
				var want gf
				p.f.mul(&want, &vc.uBar[m], &vo.delta)
				gfAdd(&want, &want, &vc.vBar[m])
				if vo.qBar[m] != want {
					t.Fatalf("mask correlation %d does not hold", m)
				}
			}

			// A challenge whose grinding bits are not zero is rejected.
			bad := bytes.Clone(chall)
			bad[len(bad)-1] |= 0x80
			if _, ok := p.voleReconstruct(bad, opening, vc.c, vc.cMult, &iv); ok {
				t.Fatal("challenge with non-zero grinding bits accepted")
			}
		})
	}
}

func BenchmarkVOLECommit(b *testing.B) {
	for _, p := range []*params{faest128s, faest128f, faest256s, faest256f} {
		var iv [ivSize]byte
		r := testRootKey(p)
		p.crt()
		b.Run(p.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				p.voleCommit(r, &iv)
			}
		})
	}
}
