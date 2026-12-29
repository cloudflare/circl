package faest

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/internal/test"
)

// digest is the hash the reference test vectors apply to long values:
// 64 bytes of SHAKE256.
func digest(data []byte) []byte {
	out := make([]byte, 64)
	sha3.ShakeSum256(out, data)
	return out
}

func checkBytes(t testing.TB, got, want []byte, what string) {
	t.Helper()
	if !bytes.Equal(got, want) {
		test.ReportError(t, got, want, what)
	}
}

func testRootKey(p *params) []byte {
	r := make([]byte, p.lambdaBytes())
	for i := range r {
		r[i] = byte(i)
	}
	return r
}

func testHidden(t testing.TB, v vectors, p *params) []uint16 {
	t.Helper()
	l := v.ints(t, vectorName(p)+".i_delta")
	if len(l) != p.tau {
		t.Fatal("wrong number of hidden indices in test vector")
	}
	hidden := make([]uint16, len(l))
	for i := range l {
		hidden[i] = uint16(l[i])
	}
	return hidden
}

func TestBAVCVectors(t *testing.T) {
	v := readVectors(t, "bavc")
	for _, p := range allParams {
		t.Run(p.name, func(t *testing.T) {
			ns := vectorName(p)
			var iv [ivSize]byte
			hidden := testHidden(t, v, p)

			b := p.bavcCommit(testRootKey(p), &iv)
			checkBytes(t, b.com, v.bytes(t, ns+".h"), "commitment")
			checkBytes(t, digest(b.nodes), v.bytes(t, ns+".hashed_k"), "tree nodes")
			checkBytes(t, digest(b.seeds), v.bytes(t, ns+".hashed_sd"), "seeds")

			opening, ok := p.bavcOpen(b, hidden)
			if !ok {
				t.Fatal("opening failed")
			}
			checkBytes(t, digest(opening), v.bytes(t, ns+".hashed_decom_i"), "opening")

			com, seeds, ok := p.bavcReconstruct(opening, hidden, &iv)
			if !ok {
				t.Fatal("reconstruction failed")
			}
			checkBytes(t, com, b.com, "reconstructed commitment")
			checkBytes(t, digest(seeds), v.bytes(t, ns+".hashed_rec_sd"), "reconstructed seeds")

			// A flipped bit anywhere in the opening must change the
			// commitment or be rejected.
			for _, i := range []int{0, p.tau*p.comSize() - 1, p.tau * p.comSize(), len(opening) - 1} {
				bad := bytes.Clone(opening)
				bad[i] ^= 0x80
				com, _, ok := p.bavcReconstruct(bad, hidden, &iv)
				if ok && bytes.Equal(com, b.com) {
					t.Fatalf("modified opening accepted (byte %d)", i)
				}
			}
		})
	}
}

func TestLeafCommitVectors(t *testing.T) {
	v := readVectors(t, "bavc")
	for _, p := range allParams {
		t.Run(p.name, func(t *testing.T) {
			ns := vectorName(p)
			var iv [ivSize]byte
			copy(iv[:], v.bytes(t, ns+".leaf_commit_iv"))
			var uhash []uint64
			if !p.em {
				raw := v.bytes(t, ns+".leaf_commit_uhash")
				uhash = make([]uint64, len(raw)/8)
				for i := range uhash {
					uhash[i] = binary.LittleEndian.Uint64(raw[8*i:])
				}
			}
			sd := make([]byte, p.lambdaBytes())
			com := make([]byte, p.comSize())
			buf := make([]byte, 4*p.lambdaBytes())
			p.leafCommit(sd, com, v.bytes(t, ns+".leaf_commit_key"), &iv, uint32(v.int(t, ns+".tweak")), uhash, buf)
			checkBytes(t, sd, v.bytes(t, ns+".leaf_commit_expected_sd"), "seed")
			checkBytes(t, com, v.bytes(t, ns+".leaf_commit_expected_com"), "commitment")
		})
	}
}

// The opening must be rejected by the signer when it needs too many nodes.
func TestBAVCOpenTooLarge(t *testing.T) {
	p := *faest128f
	p.tOpen = 0
	var iv [ivSize]byte
	b := p.bavcCommit(testRootKey(&p), &iv)
	if _, ok := p.bavcOpen(b, make([]uint16, p.tau)); ok {
		t.Fatal("opening above the threshold was not rejected")
	}
}

// Every leaf of the tree must hold exactly one entry of one vector.
func TestPosInTree(t *testing.T) {
	for _, p := range allParams {
		seen := make([]bool, 2*p.leaves-1)
		total := 0
		for i := 0; i < p.tau; i++ {
			if p.leafOffset(i) != total {
				t.Fatalf("%v: wrong leaf offset", p.name)
			}
			for j := 0; j < 1<<p.depth(i); j++ {
				a := p.posInTree(i, j)
				if a < p.leaves-1 || a >= len(seen) || seen[a] {
					t.Fatalf("%v: entry (%d,%d) at bad node %d", p.name, i, j, a)
				}
				seen[a] = true
				total++
			}
		}
		if total != p.leaves || p.leafOffset(p.tau) != p.leaves {
			t.Fatalf("%v: %d leaves, want %d", p.name, total, p.leaves)
		}
	}
}

func BenchmarkBAVCCommit(b *testing.B) {
	for _, p := range []*params{faest128s, faest128f, faest256s} {
		var iv [ivSize]byte
		r := testRootKey(p)
		b.Run(p.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				p.bavcCommit(r, &iv)
			}
		})
	}
}
