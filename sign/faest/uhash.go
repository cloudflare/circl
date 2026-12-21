package faest

// voleHash is the universal hash of the VOLE consistency check
// (specification v3.0, Figure 4.4). It is linear over GF(2^λ), so applying
// it to the committed values, to their tags and to their keys gives values
// that satisfy the same VOLE correlation.
//
// The input x0 is read as the coefficients of a polynomial, which is
// evaluated at four random points s[0..4) of GF(2^λ) and at a fifth 64-bit
// point t. The five results y are combined into four outputs
// h[j] = r[j]*y[0] + y[j+1] + x1[j] with random r[j]. The last term makes
// the hash hide x0 when x1 is uniform.
//
// The seed sd holds r[0..4), s[0..4) and t: 8λ+64 bits.
func (p *params) voleHash(sd []byte, x0, x1 []gf) (h [4]gf) {
	f, n := p.f, p.lambdaBytes()
	var r, s [4]gf
	for i := range r {
		r[i] = f.load(sd[i*n:])
		s[i] = f.load(sd[(4+i)*n:])
	}
	t := loadUint64(sd[8*n:])

	var y [5]gf
	for i := range x0 {
		for j := range s {
			f.mul(&y[j], &y[j], &s[j])
			gfAdd(&y[j], &y[j], &x0[i])
		}
		f.mul64(&y[4], &y[4], t)
		gfAdd(&y[4], &y[4], &x0[i])
	}
	for j := range h {
		f.mul(&h[j], &r[j], &y[0])
		gfAdd(&h[j], &h[j], &y[j+1])
		gfAdd(&h[j], &h[j], &x1[j])
	}
	clear(y[:])
	return h
}
