// Package ctsort provides a constant-time sorting network for int32 slices.
//
// Int32 is Batcher's merge-exchange sort (Knuth, TAOCP Vol. 3, §5.2.2,
// Algorithm M). The sequence of compare-exchange operations, and hence the
// loop bounds and memory access pattern, depend only on the length of the
// input, never on its contents. Sorted output is fully determined by the
// input values, so it matches any other correct sort, including the
// reference implementations' crypto_sort_int32.
package ctsort

// minmax sets (a, b) to (min(a, b), max(a, b)) without branching.
func minmax(a, b *int32) {
	// The 64-bit difference cannot overflow; its sign bit is set iff b < a.
	c := int32((int64(*b) - int64(*a)) >> 63)
	c &= *a ^ *b
	*a ^= c
	*b ^= c
}

// Int32 sorts x in ascending order in constant time with respect to the
// values of x. The running time and memory access pattern depend only on
// len(x).
func Int32(x []int32) {
	n := len(x)
	if n < 2 {
		return
	}

	// top = 2^(t-1), where t = ceil(lg n).
	top := 1
	for top < n-top {
		top += top
	}

	// Variable names follow Algorithm M; the branch on i depends only on
	// public indices.
	for p := top; p > 0; p >>= 1 {
		q, r, d := top, 0, p
		for {
			for i := range n - d {
				if i&p == r {
					minmax(&x[i], &x[i+d])
				}
			}
			if q == p {
				break
			}
			d, q, r = q-p, q>>1, p
		}
	}
}
