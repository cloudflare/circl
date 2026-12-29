package faest

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/internal/test"
)

// testKeys returns the key pair of the test vectors of a parameter set.
func testKeys(t testing.TB, v vectors, p *params) (k, x, y []byte) {
	t.Helper()
	ns := vectorName(p)
	sk, pk := v.bytes(t, ns+".sk"), v.bytes(t, ns+".pk")
	in := p.owfInSize()
	if len(sk) != in+p.lambdaBytes() || len(pk) != in+p.owfOutSize() || !bytes.Equal(sk[:in], pk[:in]) {
		t.Fatal("unexpected key sizes in test vector")
	}
	return sk[in:], pk[:in], pk[in:]
}

func TestSizes(t *testing.T) {
	// Signature sizes, from Table 3.2.
	want := map[string]int{
		"FAEST-128s": 4066, "FAEST-128f": 5170, "FAEST-192s": 9410, "FAEST-192f": 11738,
		"FAEST-256s": 16626, "FAEST-256f": 20856,
		"FAEST-EM-128s": 3466, "FAEST-EM-128f": 4170, "FAEST-EM-192s": 7874, "FAEST-EM-192f": 9818,
		"FAEST-EM-256s": 14554, "FAEST-EM-256f": 18084,
	}
	for _, p := range allParams {
		if got := p.sigSize(); got != want[p.name] {
			test.ReportError(t, got, want[p.name], p.name)
		}
	}
}

func TestWitnessVectors(t *testing.T) {
	v := readVectors(t, "faest")
	for _, p := range allParams {
		t.Run(p.name, func(t *testing.T) {
			k, x, y := testKeys(t, v, p)
			got := make([]byte, p.owfOutSize())
			p.owf(got, k, x)
			checkBytes(t, got, y, "public key")
			checkBytes(t, p.extendWitness(k, x), v.bytes(t, vectorName(p)+".witness"), "witness")
		})
	}
}

func TestSignVectors(t *testing.T) {
	v := readVectors(t, "faest")
	msg, rho := v.bytes(t, "message"), v.bytes(t, "random_seed")
	for _, p := range allParams {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			k, x, y := testKeys(t, v, p)
			sig := p.sign(msg, k, x, y, rho)
			checkBytes(t, digest(sig), v.bytes(t, vectorName(p)+".hashed_signature"), "signature")
			if !p.verify(msg, x, y, sig) {
				t.Fatal("signature rejected")
			}
		})
	}
}

func TestSignVerify(t *testing.T) {
	for _, p := range allParams {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			k, x, y, err := p.keyGen(rand.Reader)
			test.CheckNoErr(t, err, "generating key")
			if !validKey(k) {
				t.Fatal("invalid key generated")
			}
			msg := []byte("FAEST signs messages with AES")
			rho := make([]byte, p.lambdaBytes())
			_, err = rand.Read(rho)
			test.CheckNoErr(t, err, "reading randomness")

			sig := p.sign(msg, k, x, y, rho)
			if !p.verify(msg, x, y, sig) {
				t.Fatal("signature rejected")
			}
			if p.verify(append(msg, 0), x, y, sig) {
				t.Fatal("signature accepted for another message")
			}
			badY := bytes.Clone(y)
			badY[0] ^= 1
			if p.verify(msg, x, badY, sig) {
				t.Fatal("signature accepted for another public key")
			}

			// A change in any part of the signature must be rejected.
			off := 0
			for i, size := range p.sigSizes() {
				positions := []int{off + size/2}
				if *runLong {
					positions = []int{off, off + size/2, off + size - 1}
				}
				for _, pos := range positions {
					bad := bytes.Clone(sig)
					bad[pos] ^= 0x04
					if p.verify(msg, x, y, bad) {
						t.Fatalf("modified signature accepted (part %d, byte %d)", i, pos)
					}
				}
				off += size
			}

			// Signing is deterministic given rho, and depends on it.
			if !bytes.Equal(sig, p.sign(msg, k, x, y, rho)) {
				t.Fatal("signing is not deterministic")
			}
			rho[0] ^= 1
			if bytes.Equal(sig, p.sign(msg, k, x, y, rho)) {
				t.Fatal("signature does not depend on the randomness")
			}
		})
	}
}

// benchKeys returns a key pair that is the same on every run. The signer
// retries until its challenge meets the grinding condition, so what a
// signature costs depends on the key and the message: a fixed key makes two
// runs comparable.
func benchKeys(b *testing.B, p *params) (k, x, y []byte) {
	b.Helper()
	stream := sha3.NewShake128()
	k, x, y, err := p.keyGen(&stream)
	if err != nil {
		b.Fatal(err)
	}
	return k, x, y
}

func BenchmarkSign(b *testing.B) {
	for _, p := range allParams {
		k, x, y := benchKeys(b, p)
		msg := make([]byte, 32)
		p.crt()
		b.Run(p.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				p.sign(msg, k, x, y, nil)
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, p := range allParams {
		k, x, y := benchKeys(b, p)
		msg := make([]byte, 32)
		sig := p.sign(msg, k, x, y, nil)
		b.Run(p.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if !p.verify(msg, x, y, sig) {
					b.Fatal("signature rejected")
				}
			}
		})
	}
}
