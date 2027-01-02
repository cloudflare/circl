package faest

import (
	"fmt"
	"testing"
)

func TestVOLEHashVectors(t *testing.T) {
	v := readVectors(t, "vole_hash")
	for _, p := range []*params{faest128s, faest192s, faest256s} {
		t.Run(fmt.Sprint(p.lambda), func(t *testing.T) {
			ns := fmt.Sprintf("vole_hash_%d_7_tv", p.lambda)
			sd, raw := v.bytes(t, ns+".sd"), v.bytes(t, ns+".x")
			x := make([]gf, len(raw)/p.f.size)
			for i := range x {
				x[i] = p.f.load(raw[i*p.f.size:])
			}
			x0, x1 := x[:len(x)-4], x[len(x)-4:]
			h := p.voleHash(sd, x0, x1)
			checkBytes(t, gfsBytes(p.f, h[:]), v.bytes(t, ns+".digest"), "hash")

			// The hash is linear: H(x0, x1) + Δ*H(y0, y1) = H(x0 + Δ*y0, x1 + Δ*y1).
			delta := randGF(t, p.f)
			y, z := make([]gf, len(x)), make([]gf, len(x))
			for i := range y {
				y[i] = randGF(t, p.f)
				p.f.mul(&z[i], &y[i], &delta)
				gfAdd(&z[i], &z[i], &x[i])
			}
			hy := p.voleHash(sd, y[:len(y)-4], y[len(y)-4:])
			hz := p.voleHash(sd, z[:len(z)-4], z[len(z)-4:])
			for j := range h {
				var want gf
				p.f.mul(&want, &hy[j], &delta)
				gfAdd(&want, &want, &h[j])
				if hz[j] != want {
					t.Fatal("hash is not linear")
				}
			}
		})
	}
}
