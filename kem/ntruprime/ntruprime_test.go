package ntruprime

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem"
)

// newTestReader returns the reference randombytes stream of a fixed non-zero
// DRBG seed for the set with degree p. An all-zero seed is avoided on
// purpose: it would not exercise a generic key.
func newTestReader(p int) *drbgReader {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(0xa5 + 7*i)
	}
	g := nist.NewDRBG(&seed)
	return &drbgReader{&g, 4 * p}
}

// newTestKeys generates a key pair from newTestReader and returns the reader,
// positioned after key generation, for further deterministic input.
func newTestKeys(t *testing.T, p int, gen katGen) (
	kem.Scheme, kem.PublicKey, kem.PrivateKey, *drbgReader,
) {
	t.Helper()
	rd := newTestReader(p)
	pk, sk, err := gen(rd)
	test.CheckNoErr(t, err, "GenerateKeyPair failed")
	return pk.Scheme(), pk, sk, rd
}

// hashPrefix returns the first 32 bytes of SHA-512(b ‖ parts...), the
// reference Hash_prefix.
func hashPrefix(b byte, parts ...[]byte) []byte {
	x := []byte{b}
	for _, part := range parts {
		x = append(x, part...)
	}
	h := sha512.Sum512(x)
	return h[:32]
}

// rejectionInput returns the value that decapsulation hashes in place of the
// encoded inputs when it rejects a ciphertext: Hash3(rho) for sntrup, rho for
// ntrulpr. The offset of rho in the private key is derived from p alone.
func rejectionInput(t *testing.T, p, pkSize int, lpr bool, skBytes []byte) []byte {
	t.Helper()
	smallBytes := (p + 3) / 4
	secretKeysBytes, inputsBytes := 2*smallBytes, smallBytes
	if lpr {
		secretKeysBytes, inputsBytes = smallBytes, 32
	}
	off := secretKeysBytes + pkSize
	if len(skBytes) != off+inputsBytes+32 {
		t.Fatalf("private key size %d, want %d", len(skBytes), off+inputsBytes+32)
	}
	rho := skBytes[off : off+inputsBytes]
	if lpr {
		return rho
	}
	return hashPrefix(3, rho)
}

func TestImplicitRejection(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			lpr := strings.HasPrefix(kat.name, "ntrulpr")
			scheme, pk, sk, rd := newTestKeys(t, kat.p, kat.gen)

			eseed := make([]byte, scheme.EncapsulationSeedSize())
			_, err := io.ReadFull(rd, eseed)
			test.CheckNoErr(t, err, "read encapsulation seed")
			ct, ss, err := scheme.EncapsulateDeterministically(pk, eseed)
			test.CheckNoErr(t, err, "EncapsulateDeterministically failed")
			ss2, err := scheme.Decapsulate(sk, ct)
			test.CheckNoErr(t, err, "Decapsulate failed")
			if !bytes.Equal(ss, ss2) {
				t.Fatal("shared secret mismatch")
			}

			skBytes, err := sk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal private key")
			x := rejectionInput(t, kat.p, scheme.PublicKeySize(), lpr, skBytes)

			// Byte 0 lies in the ciphertext proper; the last byte lies in
			// the confirmation hash (the trailing 32 bytes).
			for _, i := range []int{0, len(ct) - 1} {
				bad := bytes.Clone(ct)
				bad[i] ^= 1
				got, err2 := scheme.Decapsulate(sk, bad)
				test.CheckNoErr(t, err2, "Decapsulate of modified ciphertext failed")
				if bytes.Equal(got, ss) {
					t.Fatalf("ct[%d] modified: decapsulation returned the shared secret", i)
				}
				if want := hashPrefix(0, x, bad); !bytes.Equal(got, want) {
					t.Fatalf("ct[%d] modified: got %x, want rejection key %x", i, got, want)
				}
			}
		})
	}
}

func TestPublicKeyCanonical(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			scheme, _, _, _ := newTestKeys(t, kat.p, kat.gen)

			var seed [48]byte
			g := nist.NewDRBG(&seed)
			buf := make([]byte, scheme.PublicKeySize())
			rejected := 0
			for range 64 {
				g.Fill(buf)
				pk, err := scheme.UnmarshalBinaryPublicKey(buf)
				if err != nil {
					if !errors.Is(err, kem.ErrPubKey) {
						t.Fatalf("got error %v, want %v", err, kem.ErrPubKey)
					}
					rejected++
					continue
				}
				got, err := pk.MarshalBinary()
				test.CheckNoErr(t, err, "marshal public key")
				if !bytes.Equal(got, buf) {
					t.Fatalf("accepted public key %x re-encodes to %x", buf, got)
				}
			}
			if rejected == 0 {
				t.Fatal("no non-canonical public key was rejected")
			}
		})
	}
}

// skMutation is an invalid modification of a valid private key.
type skMutation struct {
	desc   string
	mutate func(b []byte)
}

// smallDigit returns the 2-bit digit (coefficient + 1) of coefficient i in
// the Small encoding s.
func smallDigit(s []byte, i int) byte {
	return (s[i/4] >> (2 * (i % 4))) & 3
}

// setSmallDigit sets the 2-bit digit of coefficient i in the Small encoding
// s to d.
func setSmallDigit(s []byte, i int, d byte) {
	sh := 2 * (i % 4)
	s[i/4] = s[i/4]&^(3<<sh) | d<<sh
}

// negateSmall negates the p coefficients in the Small encoding s. A
// canonical encoding stays canonical and the weight is unchanged.
func negateSmall(s []byte, p int) {
	for i := range p {
		setSmallDigit(s, i, 2-smallDigit(s, i))
	}
}

// swapSmall swaps coefficient 0 of the Small encoding s with the first
// coefficient that differs from it. A canonical encoding stays canonical
// and the weight is unchanged.
func swapSmall(s []byte, p int) {
	d0 := smallDigit(s, 0)
	for i := 1; i < p; i++ {
		if di := smallDigit(s, i); di != d0 {
			setSmallDigit(s, 0, di)
			setSmallDigit(s, i, d0)
			return
		}
	}
	panic("constant Small polynomial")
}

// privateKeyMutations returns invalid modifications of a valid private key
// of the set with degree p, each of which Unpack must reject.
func privateKeyMutations(p, pkSize int, lpr bool) []skMutation {
	smallBytes := (p + 3) / 4
	pkOff := 2 * smallBytes
	if lpr {
		pkOff = smallBytes
	}
	secret := func(b []byte) []byte { return b[:smallBytes] }
	ms := []skMutation{
		{"flipped byte in Hash4(pk)", func(b []byte) { b[len(b)-16] ^= 0xff }},
		{"2-bit field equal to 3", func(b []byte) { b[0] = 0xff }},
		// p = 1 mod 4 for every set: only the low 2 bits of the last
		// Small byte are used.
		{"unused bit set in the last byte of f", func(b []byte) { b[smallBytes-1] |= 4 }},
		// The last byte of a canonical public key is never 0xff (see
		// TestPublicKeyLastByte). PrivateKey.Unpack compares the stored
		// Hash4 with the one cached by PublicKey.Unpack, which stays zero
		// when the public key is rejected. With a zero Hash4 field, only
		// the public key check can reject the key; with the Hash4 of the
		// modified public key, the Hash4 check rejects it too.
		{"non-canonical public key with zero Hash4", func(b []byte) {
			b[pkOff+pkSize-1] = 0xff
			clear(b[len(b)-32:])
		}},
		{"non-canonical public key with its Hash4", func(b []byte) {
			pk := b[pkOff : pkOff+pkSize]
			pk[pkSize-1] = 0xff
			copy(b[len(b)-32:], hashPrefix(4, pk))
		}},
		// The following keep every encoding canonical and the public key
		// and its Hash4 intact; only the consistency checks reject them.
		{"f replaced by the zero polynomial", func(b []byte) {
			for i := range p {
				setSmallDigit(secret(b), i, 1)
			}
		}},
		// Weight W is kept. For sntrup, 3*f*h is then not small.
		{"two coefficients of f swapped", func(b []byte) { swapSmall(secret(b), p) }},
		// Weight W is kept. For sntrup, 3*f*h = -g is small, so only the
		// check of 1/g in R3 rejects it.
		{"f negated", func(b []byte) { negateSmall(secret(b), p) }},
	}
	if !lpr {
		ginv := func(b []byte) []byte { return b[smallBytes:pkOff] }
		ms = append(ms,
			skMutation{"2-bit field of 1/g equal to 3", func(b []byte) { b[smallBytes] = 0xff }},
			skMutation{"1/g negated", func(b []byte) { negateSmall(ginv(b), p) }},
			skMutation{"two coefficients of 1/g swapped", func(b []byte) { swapSmall(ginv(b), p) }},
		)
	}
	return ms
}

func TestPrivateKeyChecks(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			lpr := strings.HasPrefix(kat.name, "ntrulpr")
			scheme, pk, sk, rd := newTestKeys(t, kat.p, kat.gen)
			ct, ss := honestCiphertext(t, scheme, pk, rd)
			skBytes, err := sk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal private key")
			sk2, err := scheme.UnmarshalBinaryPrivateKey(skBytes)
			test.CheckNoErr(t, err, "UnmarshalBinaryPrivateKey of a valid key failed")

			for _, tc := range privateKeyMutations(kat.p, scheme.PublicKeySize(), lpr) {
				bad := bytes.Clone(skBytes)
				tc.mutate(bad)
				if _, err = scheme.UnmarshalBinaryPrivateKey(bad); !errors.Is(err, kem.ErrPrivKey) {
					t.Fatalf("%s: got error %v, want %v", tc.desc, err, kem.ErrPrivKey)
				}
				// A failed Unpack must leave an existing key untouched.
				if err = sk2.(unpacker).Unpack(bad); !errors.Is(err, kem.ErrPrivKey) {
					t.Fatalf("%s: Unpack got error %v, want %v", tc.desc, err, kem.ErrPrivKey)
				}
				if !sk2.Equal(sk) {
					t.Fatalf("%s: failed Unpack modified the private key", tc.desc)
				}
				checkDecapsulates(t, scheme, sk2, ct, ss, tc.desc)
			}
		})
	}
}

func TestDeriveKeyPair(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			scheme, _, _, _ := newTestKeys(t, kat.p, kat.gen)
			if scheme.SeedSize() != 32 {
				t.Fatalf("SeedSize() = %d, want 32", scheme.SeedSize())
			}

			var seed [48]byte
			seed[0] = 1
			g := nist.NewDRBG(&seed)
			s1 := make([]byte, 32)
			s2 := make([]byte, 32)
			g.Fill(s1)
			g.Fill(s2)

			pk1, sk1 := scheme.DeriveKeyPair(s1)
			pk2, sk2 := scheme.DeriveKeyPair(bytes.Clone(s1))
			if !pk1.Equal(pk2) || !sk1.Equal(sk2) {
				t.Fatal("same seed derived different keys")
			}
			if !sk1.Public().Equal(pk1) {
				t.Fatal("derived private key does not match derived public key")
			}
			pk3, sk3 := scheme.DeriveKeyPair(s2)
			if pk1.Equal(pk3) || sk1.Equal(sk3) {
				t.Fatal("different seeds derived equal keys")
			}

			for _, n := range []int{0, 31, 33} {
				err := test.CheckPanic(func() { scheme.DeriveKeyPair(make([]byte, n)) })
				test.CheckNoErr(t, err, "DeriveKeyPair accepted a wrong-length seed")
			}
		})
	}
}

// unpacker is implemented by the public and private keys of every set.
type unpacker interface{ Unpack([]byte) error }

// honestCiphertext encapsulates to pk with randomness drawn from rd.
func honestCiphertext(t *testing.T, scheme kem.Scheme, pk kem.PublicKey, rd io.Reader) (ct, ss []byte) {
	t.Helper()
	eseed := make([]byte, scheme.EncapsulationSeedSize())
	_, err := io.ReadFull(rd, eseed)
	test.CheckNoErr(t, err, "read encapsulation seed")
	ct, ss, err = scheme.EncapsulateDeterministically(pk, eseed)
	test.CheckNoErr(t, err, "EncapsulateDeterministically failed")
	return ct, ss
}

// checkDecapsulates checks that sk decapsulates ct to ss.
func checkDecapsulates(t *testing.T, scheme kem.Scheme, sk kem.PrivateKey, ct, ss []byte, desc string) {
	t.Helper()
	got, err := scheme.Decapsulate(sk, ct)
	test.CheckNoErr(t, err, "Decapsulate failed")
	if !bytes.Equal(got, ss) {
		t.Fatalf("%s: decapsulation no longer returns the shared secret", desc)
	}
}

// malformedCiphertexts returns an all-zero, an all-0xFF and a pseudorandom
// ciphertext of the given size.
func malformedCiphertexts(size int) [][]byte {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(0x5a + 3*i)
	}
	g := nist.NewDRBG(&seed)
	random := make([]byte, size)
	g.Fill(random)
	return [][]byte{make([]byte, size), bytes.Repeat([]byte{0xff}, size), random}
}

// referenceRejectionKeys are the shared keys returned by crypto_kem_dec of
// the ntruprime-20201007 reference implementation for the private key of
// newTestKeys and the three ciphertexts of malformedCiphertexts, in that
// order. They were produced once by building the reference sntrup761 and
// ntrulpr761 with a small C harness that reads a hex private key and
// ciphertext and prints the output of crypto_kem_dec.
var referenceRejectionKeys = map[string][3]string{
	"sntrup761": {
		"eedb89514ce20d616f30d917667192643b75d7c04cf0a7101d7c9dbc244dd994",
		"fad46af34ee8c09a9602db12ef76486a9a2ce64517e205aedd61d1ee893c32d7",
		"c7997fb70ec9aeb2919f53fc66c9d83618e1236a7b52171eca008c0a4b267e7e",
	},
	"ntrulpr761": {
		"d41061527cfbdafdd59d91dd136043d191bbb5efef3bc50d873a987a1d714664",
		"fddcaed1a9279de56b8a5f23b43598c39bd9c7e178be5584bfb8e3fced19bed0",
		"fa15ed3eb51653a5a640a49b2c3aa593c0cddefa4c23bba2f64e87acc8c6f15b",
	},
}

func TestMalformedCiphertexts(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			lpr := strings.HasPrefix(kat.name, "ntrulpr")
			scheme, _, sk, _ := newTestKeys(t, kat.p, kat.gen)
			skBytes, err := sk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal private key")
			x := rejectionInput(t, kat.p, scheme.PublicKeySize(), lpr, skBytes)
			ref, hasRef := referenceRejectionKeys[kat.name]

			for i, ct := range malformedCiphertexts(scheme.CiphertextSize()) {
				got, err2 := scheme.Decapsulate(sk, ct)
				test.CheckNoErr(t, err2, "Decapsulate of a malformed ciphertext failed")
				if want := hashPrefix(0, x, ct); !bytes.Equal(got, want) {
					t.Fatalf("ciphertext %d: got %x, want rejection key %x", i, got, want)
				}
				if hasRef {
					if want, _ := hex.DecodeString(ref[i]); !bytes.Equal(got, want) {
						t.Fatalf("ciphertext %d: got %x, want reference output %s", i, got, ref[i])
					}
				}
			}
		})
	}
}

// TestPublicKeyLastByte checks a mutation that is non-canonical for every
// set by construction. The last byte of an encoding is emitted by the final
// stage of Encode, whose modulus m after the last carry is at most 160 for
// every set (Rq: 86, 7, 25, 50, 2, 15 and Rounded: 11, 14, 160, 124, 2, 2
// for p = 653, 761, 857, 953, 1013, 1277), and the byte emitted there is
// less than m. Hence a public key ending in 0xff never re-encodes to itself.
func TestPublicKeyLastByte(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			scheme, pk, _, rd := newTestKeys(t, kat.p, kat.gen)
			eseed := make([]byte, scheme.EncapsulationSeedSize())
			_, err := io.ReadFull(rd, eseed)
			test.CheckNoErr(t, err, "read encapsulation seed")
			ct, ss, err := scheme.EncapsulateDeterministically(pk, eseed)
			test.CheckNoErr(t, err, "EncapsulateDeterministically failed")

			pkBytes, err := pk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal public key")
			bad := bytes.Clone(pkBytes)
			bad[len(bad)-1] = 0xff
			if _, err = scheme.UnmarshalBinaryPublicKey(bad); !errors.Is(err, kem.ErrPubKey) {
				t.Fatalf("got error %v, want %v", err, kem.ErrPubKey)
			}

			pk2, err := scheme.UnmarshalBinaryPublicKey(pkBytes)
			test.CheckNoErr(t, err, "UnmarshalBinaryPublicKey of a valid key failed")
			if err = pk2.(unpacker).Unpack(bad); !errors.Is(err, kem.ErrPubKey) {
				t.Fatalf("Unpack got error %v, want %v", err, kem.ErrPubKey)
			}
			if !pk2.Equal(pk) {
				t.Fatal("failed Unpack modified the public key")
			}
			ct2, ss2, err := scheme.EncapsulateDeterministically(pk2, eseed)
			test.CheckNoErr(t, err, "EncapsulateDeterministically failed")
			if !bytes.Equal(ct, ct2) || !bytes.Equal(ss, ss2) {
				t.Fatal("failed Unpack changed the encapsulation of the public key")
			}
		})
	}
}

var errInjected = errors.New("injected read error")

// recordingReader passes reads through to r and records their sizes.
type recordingReader struct {
	r     io.Reader
	sizes []int
}

func (r *recordingReader) Read(b []byte) (int, error) {
	r.sizes = append(r.sizes, len(b))
	return r.r.Read(b)
}

// failingReader passes reads through to r, except that read number fail
// (counting from 0) returns errInjected.
type failingReader struct {
	r       io.Reader
	n, fail int
}

func (r *failingReader) Read(b []byte) (int, error) {
	n := r.n
	r.n++
	if n == r.fail {
		return 0, errInjected
	}
	return r.r.Read(b)
}

// isNilKey reports whether k is nil or a nil pointer.
func isNilKey(k any) bool {
	if k == nil {
		return true
	}
	v := reflect.ValueOf(k)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

func checkGenerateKeyPairError(t *testing.T, gen katGen, rd io.Reader, want error, desc string) {
	t.Helper()
	pk, sk, err := gen(rd)
	if !errors.Is(err, want) {
		t.Fatalf("%s: got error %v, want %v", desc, err, want)
	}
	if !isNilKey(pk) || !isNilKey(sk) {
		t.Fatalf("%s: GenerateKeyPair returned keys along with an error", desc)
	}
}

func TestGenerateKeyPairReadErrors(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			// Reads: ntrulpr S, a, rho; sntrup one g per candidate until
			// one is invertible, then f, rho. With this seed the first
			// candidate g is rejected for sntrup1277, so an error in a
			// retried read is covered too.
			rec := &recordingReader{r: newTestReader(kat.p)}
			_, _, err := kat.gen(rec)
			test.CheckNoErr(t, err, "GenerateKeyPair failed")
			want := []int{32, 4 * kat.p, 32}
			if !strings.HasPrefix(kat.name, "ntrulpr") {
				want = []int{4 * kat.p, 4 * kat.p, (kat.p + 3) / 4}
				for len(want) < len(rec.sizes) {
					want = slices.Insert(want, 0, 4*kat.p)
				}
			}
			if !slices.Equal(rec.sizes, want) {
				t.Fatalf("read sizes %v, want %v", rec.sizes, want)
			}

			before := 0
			for k, size := range want {
				desc := fmt.Sprintf("read %d", k)
				checkGenerateKeyPairError(t, kat.gen,
					&failingReader{r: newTestReader(kat.p), fail: k}, errInjected, desc)
				short := io.LimitReader(newTestReader(kat.p), int64(before+size/2))
				checkGenerateKeyPairError(t, kat.gen, short, io.ErrUnexpectedEOF, desc+" short")
				before += size
			}
		})
	}
}

// encapsulator is implemented by the PublicKey type of every set.
type encapsulator interface{ EncapsulateTo(ct, ss, seed []byte) }

// decapsulator is implemented by the PrivateKey type of every set.
type decapsulator interface{ DecapsulateTo(ss, ct []byte) }

// TestAPI checks GenerateKeyPair with a nil reader, which must fall back
// to crypto/rand, and the length checks of the encapsulation entry points.
func TestAPI(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			pk, sk, err := kat.gen(nil)
			test.CheckNoErr(t, err, "GenerateKeyPair(nil)")
			if !sk.Public().Equal(pk) {
				t.Fatal("GenerateKeyPair(nil): public key mismatch")
			}
			scheme := pk.Scheme()
			ct, ss, err := scheme.Encapsulate(pk)
			test.CheckNoErr(t, err, "Encapsulate failed")
			checkDecapsulates(t, scheme, sk, ct, ss, "GenerateKeyPair(nil)")
			checkBufferLengths(t, scheme, pk, sk)
		})
	}
}

// checkBufferLengths checks that EncapsulateDeterministically rejects a
// seed one byte too short or too long, and that EncapsulateTo and
// DecapsulateTo panic on such a seed, ciphertext or shared key buffer.
func checkBufferLengths(t *testing.T, scheme kem.Scheme, pk kem.PublicKey, sk kem.PrivateKey) {
	t.Helper()
	ctSize, ssSize, seedSize := scheme.CiphertextSize(), scheme.SharedKeySize(), scheme.EncapsulationSeedSize()
	enc, dec := pk.(encapsulator), sk.(decapsulator)
	for _, d := range []int{-1, 1} {
		seed := make([]byte, seedSize+d)
		if _, _, err := scheme.EncapsulateDeterministically(pk, seed); !errors.Is(err, kem.ErrSeedSize) {
			t.Fatalf("EncapsulateDeterministically with a %d-byte seed: got %v, want %v",
				len(seed), err, kem.ErrSeedSize)
		}
		cases := []struct {
			desc string
			call func()
		}{
			{"EncapsulateTo seed", func() {
				enc.EncapsulateTo(make([]byte, ctSize), make([]byte, ssSize), seed)
			}},
			{"EncapsulateTo ct", func() {
				enc.EncapsulateTo(make([]byte, ctSize+d), make([]byte, ssSize), make([]byte, seedSize))
			}},
			{"EncapsulateTo ss", func() {
				enc.EncapsulateTo(make([]byte, ctSize), make([]byte, ssSize+d), make([]byte, seedSize))
			}},
			{"DecapsulateTo ct", func() { dec.DecapsulateTo(make([]byte, ssSize), make([]byte, ctSize+d)) }},
			{"DecapsulateTo ss", func() { dec.DecapsulateTo(make([]byte, ssSize+d), make([]byte, ctSize)) }},
		}
		for _, c := range cases {
			if test.CheckPanic(c.call) != nil {
				t.Fatalf("%s %+d bytes: did not panic", c.desc, d)
			}
		}
	}
}

func TestPublicIndependence(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			scheme, pk, sk, rd := newTestKeys(t, kat.p, kat.gen)
			ct, ss := honestCiphertext(t, scheme, pk, rd)
			otherPk, otherSk := scheme.DeriveKeyPair(bytes.Repeat([]byte{0x77}, scheme.SeedSize()))
			otherPkBytes, err := otherPk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal public key")
			otherSkBytes, err := otherSk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal private key")

			// Overwriting the key returned by Public must not reach sk.
			err = sk.Public().(unpacker).Unpack(otherPkBytes)
			test.CheckNoErr(t, err, "Unpack of a valid public key failed")
			checkDecapsulates(t, scheme, sk, ct, ss, "Unpack on sk.Public()")
			if !sk.Public().Equal(pk) {
				t.Fatal("Unpack on sk.Public() changed the public key of sk")
			}

			// Overwriting sk must not reach a key Public returned before.
			skBytes, err := sk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal private key")
			sk2, err := scheme.UnmarshalBinaryPrivateKey(skBytes)
			test.CheckNoErr(t, err, "UnmarshalBinaryPrivateKey failed")
			pub := sk2.Public()
			err = sk2.(unpacker).Unpack(otherSkBytes)
			test.CheckNoErr(t, err, "Unpack of a valid private key failed")
			if !pub.Equal(pk) {
				t.Fatal("Unpack on the private key changed a previously returned public key")
			}
			if !sk2.Public().Equal(otherPk) {
				t.Fatal("Public does not return the public key of the unpacked private key")
			}
		})
	}
}

// derivedKeyHashes pins sha256(pk ‖ sk) of DeriveKeyPair on the seed
// 0x01, 0x02, ..., 0x20. This pins the CIRCL-specific SHAKE256 seed
// expansion (and the stored key format), which no reference vector covers.
// Computed once with this implementation; equivalently, the reference
// crypto_kem_keypair with randombytes = SHAKE256(name ‖ 0x00 ‖ seed).
var derivedKeyHashes = map[string]string{
	"sntrup653":   "6bd42b0fde78bf79c9325fa2a017863021eb277d9a5c185267ac780f2dd521bd",
	"sntrup761":   "ffd5b9c0f947346fdd83359916bfabf8823da6172e5444ec2fdfc802c93d94f5",
	"sntrup857":   "965d3c4cc3cf3179b633aec726c637a7d872740fa64b4d13216f9d24793a6c44",
	"sntrup953":   "abb91864c0cc7362f78e42a623d567721c9d71e96eb7b332b590f8fe93cf0e9a",
	"sntrup1013":  "7f4dab055df9a7c4e27411fddf873b480a50312c7e1a1179760fa59d1ec3ffbf",
	"sntrup1277":  "d3a46578bc8cc135207de454351ef4af061aaeaf87f92910c112c9fdad27688a",
	"ntrulpr653":  "bace7ccf7d0f33d7aa50799042e809c84485566defe737a4991bab288b7e7474",
	"ntrulpr761":  "0bfbbb89d01167b33fa42b7a37c00b8043c67032bb5e27dc9b560add71cef59f",
	"ntrulpr857":  "2d93fc77999b3b9d0653028282b90b4a3829472c7cd3226e206aa27648bd8e4c",
	"ntrulpr953":  "0c63a1c1c39f5abdd150b14eb8d53d43dc9903cf421b490a8cc525f60c2a9119",
	"ntrulpr1013": "82397c9c913a7c7b319b4093420de774ab5b3ccbbaf119c8647462665267d4ff",
	"ntrulpr1277": "5bb4a292ee6aa852e7726f3f021a538659ab254a4e222957818ec21ad10da497",
}

func TestDeriveKeyPairPinned(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			scheme, _, _, _ := newTestKeys(t, kat.p, kat.gen)
			pk, sk := scheme.DeriveKeyPair(seed)
			pkBytes, err := pk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal public key")
			skBytes, err := sk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal private key")
			h := sha256.Sum256(append(pkBytes, skBytes...))
			if got := hex.EncodeToString(h[:]); got != derivedKeyHashes[kat.name] {
				t.Fatalf("sha256(pk ‖ sk) = %s, want %s", got, derivedKeyHashes[kat.name])
			}
		})
	}
}

// TestDeriveKeyPairDomainSeparation checks that DeriveKeyPair expands the
// same seed into a different randomness stream for every parameter set. An
// ntrulpr public key starts with the first 32 bytes of that stream (the
// public seed S), which sntrup key generation would otherwise consume as
// secret randomness for g.
func TestDeriveKeyPairDomainSeparation(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	var unseparated [32]byte
	xof := sha3.NewShake256()
	_, _ = xof.Write(seed)
	_, _ = xof.Read(unseparated[:])

	seen := map[string]string{hex.EncodeToString(unseparated[:]): "SHAKE256(seed)"}
	for _, kat := range kats {
		if !strings.HasPrefix(kat.name, "ntrulpr") {
			continue
		}
		scheme, _, _, _ := newTestKeys(t, kat.p, kat.gen)
		pk, _ := scheme.DeriveKeyPair(seed)
		pkBytes, err := pk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal public key")
		s := hex.EncodeToString(pkBytes[:32])
		if other, ok := seen[s]; ok {
			t.Fatalf("%s: public seed equals that of %s", kat.name, other)
		}
		seen[s] = kat.name
	}
}

// TestCiphertextBitFlips checks that decapsulation rejects a ciphertext
// with a single flipped bit: every bit of every 16th byte, of the first
// and of the last byte.
func TestCiphertextBitFlips(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			lpr := strings.HasPrefix(kat.name, "ntrulpr")
			scheme, pk, sk, rd := newTestKeys(t, kat.p, kat.gen)
			ct, ss := honestCiphertext(t, scheme, pk, rd)
			skBytes, err := sk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal private key")
			x := rejectionInput(t, kat.p, scheme.PublicKeySize(), lpr, skBytes)

			pos := []int{0, len(ct) - 1}
			for i := 0; i < len(ct); i += 16 {
				pos = append(pos, i)
			}
			for _, i := range pos {
				for b := range 8 {
					bad := bytes.Clone(ct)
					bad[i] ^= 1 << b
					got, err := scheme.Decapsulate(sk, bad)
					test.CheckNoErr(t, err, "decapsulate")
					if bytes.Equal(got, ss) {
						t.Fatalf("byte %d bit %d flipped: decapsulation returned the shared secret", i, b)
					}
					if want := hashPrefix(0, x, bad); !bytes.Equal(got, want) {
						t.Fatalf("byte %d bit %d flipped: got %x, want rejection key %x", i, b, got, want)
					}
				}
			}
		})
	}
}

// TestCrossParameterSets checks that the keys and ciphertexts of one set
// are never usable with another one: the packed sizes are all distinct, so
// Unmarshal and Decapsulate fail with the size errors, and keys of another
// type are a type mismatch or simply not equal.
func TestCrossParameterSets(t *testing.T) {
	type packed struct {
		name                string
		scheme              kem.Scheme
		pk                  kem.PublicKey
		priv                kem.PrivateKey
		ppk, psk, ct, eseed []byte
	}
	var all []packed
	// Within each kind (public key, private key, ciphertext) the sizes are
	// distinct, so another set rejects the bytes by their length.
	seen := map[[2]int]string{}
	for _, kat := range kats {
		scheme, pk, sk, rd := newTestKeys(t, kat.p, kat.gen)
		ct, _ := honestCiphertext(t, scheme, pk, rd)
		ppk, err := pk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal public key")
		psk, err := sk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal private key")
		for kind, size := range []int{scheme.PublicKeySize(), scheme.PrivateKeySize(), scheme.CiphertextSize()} {
			if other, ok := seen[[2]int{kind, size}]; ok {
				t.Fatalf("%s and %s share the size %d", kat.name, other, size)
			}
			seen[[2]int{kind, size}] = kat.name
		}
		all = append(all, packed{
			kat.name, scheme, pk, sk, ppk, psk, ct,
			make([]byte, scheme.EncapsulationSeedSize()),
		})
	}
	for _, a := range all {
		for _, b := range all {
			if a.name == b.name {
				continue
			}
			scheme := b.scheme
			desc := a.name + " with " + b.name
			if _, err := scheme.UnmarshalBinaryPublicKey(a.ppk); !errors.Is(err, kem.ErrPubKeySize) {
				t.Fatalf("%s: public key: got %v, want %v", desc, err, kem.ErrPubKeySize)
			}
			if _, err := scheme.UnmarshalBinaryPrivateKey(a.psk); !errors.Is(err, kem.ErrPrivKeySize) {
				t.Fatalf("%s: private key: got %v, want %v", desc, err, kem.ErrPrivKeySize)
			}
			if _, err := scheme.Decapsulate(a.priv, a.ct); !errors.Is(err, kem.ErrCiphertextSize) {
				t.Fatalf("%s: ciphertext: got %v, want %v", desc, err, kem.ErrCiphertextSize)
			}
			if _, err := scheme.Decapsulate(a.priv, make([]byte, scheme.CiphertextSize())); !errors.Is(err, kem.ErrTypeMismatch) {
				t.Fatalf("%s: Decapsulate: got %v, want %v", desc, err, kem.ErrTypeMismatch)
			}
			if _, _, err := scheme.Encapsulate(a.pk); !errors.Is(err, kem.ErrTypeMismatch) {
				t.Fatalf("%s: Encapsulate: got %v, want %v", desc, err, kem.ErrTypeMismatch)
			}
			if _, _, err := scheme.EncapsulateDeterministically(a.pk, b.eseed); !errors.Is(err, kem.ErrTypeMismatch) {
				t.Fatalf("%s: EncapsulateDeterministically: got %v, want %v", desc, err, kem.ErrTypeMismatch)
			}
			if a.pk.Equal(b.pk) || a.priv.Equal(b.priv) {
				t.Fatalf("%s: keys of different types compare equal", desc)
			}
		}
	}
}
