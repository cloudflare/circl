package faest

import (
	"bytes"
	"crypto/aes"
	"fmt"
	"strings"
	"testing"

	"github.com/cloudflare/circl/internal/test"
)

// vectorName returns the name of a parameter set as used in the test
// vectors, for example FAEST_EM_128F.
func vectorName(p *params) string {
	return strings.ToUpper(strings.ReplaceAll(p.name, "-", "_"))
}

func TestParams(t *testing.T) {
	// Witness length and number of constraints, from Table 3.3.
	want := map[string][2]int{
		"FAEST-128s": {960, 1121}, "FAEST-192s": {1728, 1985}, "FAEST-256s": {2208, 2537},
		"FAEST-EM-128s": {640, 721}, "FAEST-EM-192s": {1152, 1297}, "FAEST-EM-256s": {1792, 2017},
	}
	for _, p := range allParams {
		w, ok := want[p.name[:len(p.name)-1]+"s"]
		if !ok {
			t.Fatalf("%v: no expected values", p.name)
		}
		if p.l != w[0] || p.c != w[1] {
			test.ReportError(t, [2]int{p.l, p.c}, w, p.name)
		}
	}
}

func TestPRG(t *testing.T) {
	v := readVectors(t, "prg")
	for _, lambda := range []int{128, 192, 256} {
		t.Run(fmt.Sprint(lambda), func(t *testing.T) {
			var iv [ivSize]byte
			copy(iv[:], v.bytes(t, fmt.Sprintf("iv_%d", lambda)))
			key := v.bytes(t, fmt.Sprintf("key_%d", lambda))
			tweak := uint32(v.int(t, fmt.Sprintf("tweak_%d", lambda)))
			want := v.bytes(t, fmt.Sprintf("expected_%d", lambda))

			// Every prefix of the output must match, including those that
			// end in the middle of a block.
			for _, n := range []int{0, 1, 15, 16, 17, 100, len(want)} {
				got := make([]byte, n)
				prg(got, key, &iv, tweak)
				if !bytes.Equal(got, want[:n]) {
					test.ReportError(t, got, want[:n], n)
				}
			}
		})
	}
}

// The counter is the lower 32 bits of the initialization vector and wraps
// around without carrying into the next word.
func TestPRGCounterWraps(t *testing.T) {
	key := make([]byte, 16)
	iv := [ivSize]byte{0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 0xff, 0xff, 0xff, 0xff}
	got := make([]byte, 2*aes.BlockSize)
	prg(got, key, &iv, 1)

	block, err := aes.NewCipher(key)
	test.CheckNoErr(t, err, "creating cipher")
	want := make([]byte, 2*aes.BlockSize)
	block.Encrypt(want, []byte{0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0})
	block.Encrypt(want[aes.BlockSize:], []byte{0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0})
	if !bytes.Equal(got, want) {
		test.ReportError(t, got, want)
	}
}

func TestOWF(t *testing.T) {
	v := readVectors(t, "owf")
	for _, p := range allParams {
		// The reference only has vectors for the fast parameter sets; the
		// one-way function is the same for the small ones.
		ns := strings.TrimSuffix(vectorName(p), "S")
		ns = strings.TrimSuffix(ns, "F") + "F"
		t.Run(p.name, func(t *testing.T) {
			key, in, want := v.bytes(t, ns+".key"), v.bytes(t, ns+".input"), v.bytes(t, ns+".output")
			if len(in) != p.owfInSize() || len(want) != p.owfOutSize() || len(key) != p.lambdaBytes() {
				t.Fatal("unexpected sizes in test vector")
			}
			got := make([]byte, p.owfOutSize())
			p.owf(got, key, in)
			if !bytes.Equal(got, want) {
				test.ReportError(t, got, want)
			}
		})
	}
}

// For 128-bit blocks Rijndael is AES, so it must agree with crypto/aes.
func TestRijndaelIsAES(t *testing.T) {
	for _, keyLen := range []int{16, 24, 32} {
		key := make([]byte, keyLen)
		in := make([]byte, aes.BlockSize)
		for i := range key {
			key[i] = byte(7*i + 1)
		}
		for i := range in {
			in[i] = byte(11*i + 3)
		}
		block, err := aes.NewCipher(key)
		test.CheckNoErr(t, err, "creating cipher")
		want := make([]byte, aes.BlockSize)
		block.Encrypt(want, in)

		nk := keyLen / 4
		got := make([]byte, aes.BlockSize)
		rijndaelEncrypt(got, in, keyExpansion(key, nk, 4, nk+6), nk+6)
		if !bytes.Equal(got, want) {
			test.ReportError(t, got, want, keyLen)
		}
	}
}

func TestSbox(t *testing.T) {
	// FIPS 197, Figure 7.
	for in, want := range map[byte]byte{0x00: 0x63, 0x01: 0x7c, 0x53: 0xed, 0xff: 0x16} {
		if got := sbox(in); got != want {
			test.ReportError(t, got, want, in)
		}
	}
}
