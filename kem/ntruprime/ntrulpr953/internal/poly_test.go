// Code generated from sntrup761/internal/poly_test.go by gen.go

package internal

import "testing"

// polyTestCount is the number of random polynomials each test inverts.
const polyTestCount = 3

// isOne reports whether the coefficients of h are those of the constant 1.
func isOne[T int8 | int16](h *[P]T) bool {
	if h[0] != 1 {
		return false
	}
	for _, c := range h[1:] {
		if c != 0 {
			return false
		}
	}
	return true
}

func TestR3RecipZero(t *testing.T) {
	var zero, out [P]int8
	if r3Recip(&out, &zero) == 0 {
		t.Fatal("r3Recip reported the zero polynomial as invertible")
	}
}

func TestR3Recip(t *testing.T) {
	words := randomWords(4 * polyTestCount * P)
	var L [P]uint32
	var g, ginv, h [P]int8
	inverted := 0
	for k := 0; inverted < polyTestCount; k++ {
		if (k+1)*P > len(words) {
			t.Fatalf("only %d of %d random polynomials were invertible", inverted, k)
		}
		copy(L[:], words[k*P:])
		smallFromWords(&g, &L)
		if r3Recip(&ginv, &g) != 0 {
			continue
		}
		inverted++
		for i, c := range ginv {
			if c < -1 || c > 1 {
				t.Fatalf("1/g coefficient %d is %d, not in {-1, 0, 1}", i, c)
			}
		}
		r3Mult(&h, &ginv, &g)
		if !isOne(&h) {
			t.Fatalf("polynomial %d: (1/g)*g != 1 in R3", k)
		}
	}
}

func TestRqRecip3(t *testing.T) {
	if LPR {
		t.Skip("rqRecip3 is used by Streamlined NTRU Prime only")
	}
	words := randomWords(polyTestCount * P)
	var L [P]uint32
	var f [P]int8
	var finv, h [P]int16
	for k := range polyTestCount {
		copy(L[:], words[k*P:])
		shortFromList(&f, &L)
		if weightwMask(&f) != 0 {
			t.Fatalf("polynomial %d: shortFromList did not return weight %d", k, W)
		}
		rqRecip3(&finv, &f)
		for i, c := range finv {
			if c < -Q12 || c > Q12 {
				t.Fatalf("1/(3f) coefficient %d is %d, not in [-Q12, Q12]", i, c)
			}
		}
		rqMultSmall(&h, &finv, &f)
		rqMult3(&h, &h)
		if !isOne(&h) {
			t.Fatalf("polynomial %d: 3*f*(1/(3f)) != 1 in Rq", k)
		}
	}
}
