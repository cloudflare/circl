package ntru

import (
	"bytes"
	stdsha3 "crypto/sha3"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/ntru/ntruhps2048677"
	"github.com/cloudflare/circl/kem/ntru/ntruhps40961229"
	"github.com/cloudflare/circl/kem/ntru/ntruhps4096821"
	"github.com/cloudflare/circl/kem/ntru/ntruhrss1373"
	"github.com/cloudflare/circl/kem/ntru/ntruhrss701"
)

type generateFunc func(io.Reader) (kem.PublicKey, kem.PrivateKey, error)

// allSchemes lists every NTRU mode; paddingBits marks the sets whose packed
// public keys and ciphertexts end in 4 unused bits (LogQ*(N-1) % 8 != 0).
var allSchemes = []struct {
	scheme      kem.Scheme
	n           int
	paddingBits bool
	generate    generateFunc
}{
	{ntruhps2048677.Scheme(), 677, true, wrapGenerate(ntruhps2048677.GenerateKeyPair)},
	{ntruhps4096821.Scheme(), 821, false, wrapGenerate(ntruhps4096821.GenerateKeyPair)},
	{ntruhps40961229.Scheme(), 1229, false, wrapGenerate(ntruhps40961229.GenerateKeyPair)},
	{ntruhrss701.Scheme(), 701, true, wrapGenerate(ntruhrss701.GenerateKeyPair)},
	{ntruhrss1373.Scheme(), 1373, false, wrapGenerate(ntruhrss1373.GenerateKeyPair)},
}

// paddingMasks are the unused high bits of the final byte of a packed
// public key, ciphertext or h^-1 for the sets with paddingBits.
var paddingMasks = []byte{0x10, 0x20, 0x40, 0x80}

// unpacker is implemented by the PublicKey and PrivateKey types of every
// mode.
type unpacker interface{ Unpack(buf []byte) error }

// encapsulator is implemented by the PublicKey type of every mode.
type encapsulator interface{ EncapsulateTo(ct, ss, seed []byte) }

// decapsulator is implemented by the PrivateKey type of every mode.
type decapsulator interface{ DecapsulateTo(ss, ct []byte) }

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

// wrapGenerate adapts a package-level GenerateKeyPair, mapping nil key
// pointers to nil interfaces so that callers can check for them.
func wrapGenerate[PK interface {
	*P
	kem.PublicKey
}, SK interface {
	*S
	kem.PrivateKey
}, P, S any](gen func(io.Reader) (PK, SK, error)) generateFunc {
	return func(rand io.Reader) (kem.PublicKey, kem.PrivateKey, error) {
		pk, sk, err := gen(rand)
		var ipk kem.PublicKey
		var isk kem.PrivateKey
		if pk != nil {
			ipk = pk
		}
		if sk != nil {
			isk = sk
		}
		return ipk, isk, err
	}
}

// newDRBG returns a DRBG with a fixed seed.
func newDRBG() nist.DRBG {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i) + 1
	}
	return nist.NewDRBG(&seed)
}

func deriveKeys(t *testing.T, scheme kem.Scheme, g *nist.DRBG) (kem.PublicKey, kem.PrivateKey) {
	t.Helper()
	kseed := make([]byte, scheme.SeedSize())
	g.Fill(kseed)
	return scheme.DeriveKeyPair(kseed)
}

// fixture holds two key pairs, their packed forms and an honest
// encapsulation (ct, ss) to the first one.
type fixture struct {
	scheme     kem.Scheme
	pk, pk2    kem.PublicKey
	sk         kem.PrivateKey
	ppk, ppk2  []byte
	psk, psk2  []byte
	ct, ss     []byte
	trinaryLen int // size of one packed S3 polynomial
}

func newFixture(t *testing.T, scheme kem.Scheme) *fixture {
	t.Helper()
	g := newDRBG()
	fx := &fixture{scheme: scheme}
	fx.pk, fx.sk = deriveKeys(t, scheme, &g)
	var sk2 kem.PrivateKey
	fx.pk2, sk2 = deriveKeys(t, scheme, &g)

	var err error
	fx.ppk, err = fx.pk.MarshalBinary()
	test.CheckNoErr(t, err, "marshal public key")
	fx.psk, err = fx.sk.MarshalBinary()
	test.CheckNoErr(t, err, "marshal private key")
	fx.ppk2, err = fx.pk2.MarshalBinary()
	test.CheckNoErr(t, err, "marshal second public key")
	fx.psk2, err = sk2.MarshalBinary()
	test.CheckNoErr(t, err, "marshal second private key")
	if bytes.Equal(fx.ppk, fx.ppk2) {
		t.Fatal("the two key pairs are equal")
	}

	eseed := make([]byte, scheme.EncapsulationSeedSize())
	g.Fill(eseed)
	fx.ct, fx.ss, err = scheme.EncapsulateDeterministically(fx.pk, eseed)
	test.CheckNoErr(t, err, "encapsulate")
	ss2, err := scheme.Decapsulate(fx.sk, fx.ct)
	test.CheckNoErr(t, err, "decapsulate")
	if !bytes.Equal(fx.ss, ss2) {
		t.Fatal("decapsulation of a valid ciphertext failed")
	}

	// Private key = f ‖ fp ‖ h^-1 ‖ prf, with h^-1 packed like a public key.
	fx.trinaryLen = (scheme.PrivateKeySize() - scheme.PublicKeySize() - 32) / 2
	return fx
}

// checkKeyIntact asserts that sk still is the first key pair of fx: it
// equals the original private key, its public key marshals to the original
// bytes and it decapsulates the honest ciphertext to the original secret.
func (fx *fixture) checkKeyIntact(t *testing.T, sk kem.PrivateKey, what string) {
	t.Helper()
	orig, err := fx.scheme.UnmarshalBinaryPrivateKey(fx.psk)
	test.CheckNoErr(t, err, "unmarshal original private key")
	if !sk.Equal(orig) {
		t.Fatalf("%s: private key changed", what)
	}
	ppk, err := sk.Public().MarshalBinary()
	test.CheckNoErr(t, err, "marshal public key")
	if !bytes.Equal(ppk, fx.ppk) {
		t.Fatalf("%s: public key changed", what)
	}
	if !sk.Public().Equal(fx.pk) {
		t.Fatalf("%s: public key not equal to the original", what)
	}
	ss, err := fx.scheme.Decapsulate(sk, fx.ct)
	test.CheckNoErr(t, err, "decapsulate")
	if !bytes.Equal(ss, fx.ss) {
		t.Fatalf("%s: decapsulation no longer returns the shared secret", what)
	}
}

// rejectionKey is PQClean's implicit-rejection output SHA3-256(prf ‖ ct),
// where prf is the last 32 bytes of the packed private key.
func rejectionKey(t *testing.T, sk kem.PrivateKey, ct []byte) []byte {
	t.Helper()
	skBytes, err := sk.MarshalBinary()
	test.CheckNoErr(t, err, "marshal private key")
	buf := append(append([]byte{}, skBytes[len(skBytes)-32:]...), ct...)
	rej := sha3.Sum256(buf)
	return rej[:]
}

func checkRejected(t *testing.T, scheme kem.Scheme, sk kem.PrivateKey, ct, ss []byte, what string) {
	t.Helper()
	got, err := scheme.Decapsulate(sk, ct)
	test.CheckNoErr(t, err, "decapsulate "+what)
	if bytes.Equal(got, ss) {
		t.Fatalf("%s: decapsulation returned the original shared secret", what)
	}
	if want := rejectionKey(t, sk, ct); !bytes.Equal(got, want) {
		t.Fatalf("%s: got %x, want rejection key %x", what, got, want)
	}
}

func TestImplicitRejection(t *testing.T) {
	for _, s := range allSchemes {
		t.Run(s.scheme.Name(), func(t *testing.T) {
			fx := newFixture(t, s.scheme)

			ct2 := bytes.Clone(fx.ct)
			ct2[0] ^= 0x01
			checkRejected(t, fx.scheme, fx.sk, ct2, fx.ss, "modified ciphertext")

			if !s.paddingBits {
				return
			}
			// Regression test for D1: draft-04 ignores the padding bits,
			// which would make these distinct ciphertexts with the same
			// shared secret (an IND-CCA2 break).
			for _, mask := range paddingMasks {
				ct3 := bytes.Clone(fx.ct)
				ct3[len(ct3)-1] |= mask
				checkRejected(t, fx.scheme, fx.sk, ct3, fx.ss,
					fmt.Sprintf("ciphertext with padding bit %#02x set", mask))
			}
		})
	}
}

func TestRejectNonCanonicalKeys(t *testing.T) {
	for _, s := range allSchemes {
		t.Run(s.scheme.Name(), func(t *testing.T) {
			scheme := s.scheme
			fx := newFixture(t, scheme)

			_, err := scheme.UnmarshalBinaryPublicKey(fx.ppk)
			test.CheckNoErr(t, err, "unmarshal valid public key")
			_, err = scheme.UnmarshalBinaryPrivateKey(fx.psk)
			test.CheckNoErr(t, err, "unmarshal valid private key")

			if s.paddingBits {
				for _, mask := range paddingMasks {
					bad := bytes.Clone(fx.ppk)
					bad[len(bad)-1] |= mask
					_, err = scheme.UnmarshalBinaryPublicKey(bad)
					if !errors.Is(err, kem.ErrPubKey) {
						t.Fatalf("public key with padding bit %#02x set: got %v, want %v",
							mask, err, kem.ErrPubKey)
					}
				}
			}

			// The highest data bit of the final byte: 0x08 below the padding
			// bits, 0x80 when the final byte is full.
			dataBit := byte(0x80)
			if s.paddingBits {
				dataBit = 0x08
			}
			ppk := bytes.Clone(fx.ppk)
			ppk[len(ppk)-1] ^= dataBit
			pk, err := scheme.UnmarshalBinaryPublicKey(ppk)
			test.CheckNoErr(t, err, "unmarshal public key with a flipped data bit")
			got, err := pk.MarshalBinary()
			test.CheckNoErr(t, err, "marshal public key")
			if !bytes.Equal(got, ppk) {
				t.Fatal("public key with a flipped data bit does not round-trip")
			}

			// 0xFF >= 3^5 is not a valid packed S3 byte.
			psk := bytes.Clone(fx.psk)
			psk[0] = 0xFF
			_, err = scheme.UnmarshalBinaryPrivateKey(psk)
			if !errors.Is(err, kem.ErrPrivKey) {
				t.Fatalf("private key with invalid S3 byte: got %v, want %v", err, kem.ErrPrivKey)
			}
		})
	}
}

// namedKey is a named packed key.
type namedKey struct {
	name string
	key  []byte
}

// partialBound returns 3^((N-1)%5), the bound on the final packed S3 byte,
// or 0 if the final byte is full.
func partialBound(n int) byte {
	if (n-1)%5 == 0 {
		return 0
	}
	bound := byte(1)
	for range (n - 1) % 5 {
		bound *= 3
	}
	return bound
}

// invalidPrivateKeys returns named encodings derived from fx.psk that must
// be rejected with kem.ErrPrivKey. n is the parameter N of the scheme.
func (fx *fixture) invalidPrivateKeys(t *testing.T, n int, paddingBits bool) []namedKey {
	t.Helper()
	tl := fx.trinaryLen
	invhEnd := len(fx.psk) - 32
	var bad []namedKey
	mutate := func(name string, f func(psk []byte)) {
		psk := bytes.Clone(fx.psk)
		f(psk)
		bad = append(bad, namedKey{name, psk})
	}

	mutate("f full byte 0xFF", func(psk []byte) { psk[0] = 0xFF })
	mutate("fp full byte 0xFF", func(psk []byte) { psk[tl] = 0xFF })

	// A full byte b + 3^5 decodes to the same five coefficients as b, so
	// only the encoding check rejects it (f*fp and h*invh still hold).
	for _, off := range []int{0, tl} {
		i := slices.IndexFunc(fx.psk[off:off+(n-1)/5], func(b byte) bool { return b < 256-243 })
		if i < 0 {
			t.Fatal("no packed S3 byte below 13")
		}
		mutate(fmt.Sprintf("full byte %d + 243", off+i), func(psk []byte) { psk[off+i] += 243 })
	}

	if bound := partialBound(n); bound != 0 {
		mutate("f partial byte", func(psk []byte) { psk[tl-1] = bound })
		mutate("fp partial byte", func(psk []byte) { psk[2*tl-1] = bound })
		// Same coefficients as the canonical byte, as above.
		mutate("f partial byte alias", func(psk []byte) { psk[tl-1] += bound })
		mutate("fp partial byte alias", func(psk []byte) { psk[2*tl-1] += bound })
	}

	if paddingBits {
		for _, mask := range paddingMasks {
			mutate(fmt.Sprintf("invh padding bit %#02x", mask),
				func(psk []byte) { psk[invhEnd-1] |= mask })
		}
	}

	mutate("invh zero", func(psk []byte) { clear(psk[2*tl : invhEnd]) })

	// Canonical encodings, but f*fp != 1 in S3.
	mutate("fp of another key", func(psk []byte) { copy(psk[tl:2*tl], fx.psk2[tl:2*tl]) })
	mutate("f of another key", func(psk []byte) { copy(psk[:tl], fx.psk2[:tl]) })

	// f*fp = 1 and h^-1 is invertible, but f is not a private key for the
	// public key recomputed from h^-1.
	mutate("invh of another key", func(psk []byte) { copy(psk[2*tl:invhEnd], fx.psk2[2*tl:invhEnd]) })
	// Changing the first coefficient of h^-1 by 2 (bit 1 of the first packed
	// byte) keeps it invertible modulo (2, Phi_N), hence modulo (q, Phi_N).
	mutate("invh coefficient 0 +-2", func(psk []byte) { psk[2*tl] ^= 0x02 })
	return bad
}

func TestPrivateKeyRejection(t *testing.T) {
	for _, s := range allSchemes {
		t.Run(s.scheme.Name(), func(t *testing.T) {
			scheme := s.scheme
			fx := newFixture(t, scheme)
			sk, err := scheme.UnmarshalBinaryPrivateKey(fx.psk)
			test.CheckNoErr(t, err, "unmarshal private key")

			for _, bad := range fx.invalidPrivateKeys(t, s.n, s.paddingBits) {
				_, err = scheme.UnmarshalBinaryPrivateKey(bad.key)
				if !errors.Is(err, kem.ErrPrivKey) {
					t.Fatalf("%s: UnmarshalBinaryPrivateKey: got %v, want %v", bad.name, err, kem.ErrPrivKey)
				}
				if err = sk.(unpacker).Unpack(bad.key); !errors.Is(err, kem.ErrPrivKey) {
					t.Fatalf("%s: Unpack: got %v, want %v", bad.name, err, kem.ErrPrivKey)
				}
				fx.checkKeyIntact(t, sk, bad.name)
			}

			// The largest valid value of the partial final S3 byte must
			// not trip the encoding check into a panic; f may still be
			// rejected for being inconsistent with fp.
			if bound := partialBound(s.n); bound != 0 {
				psk := bytes.Clone(fx.psk)
				psk[fx.trinaryLen-1] = bound - 1
				_, _ = scheme.UnmarshalBinaryPrivateKey(psk)
			}
		})
	}
}

func TestPublicIndependence(t *testing.T) {
	for _, s := range allSchemes {
		t.Run(s.scheme.Name(), func(t *testing.T) {
			scheme := s.scheme
			fx := newFixture(t, scheme)

			// Unpacking another key into sk must not change public keys
			// returned earlier.
			sk, err := scheme.UnmarshalBinaryPrivateKey(fx.psk)
			test.CheckNoErr(t, err, "unmarshal private key")
			pub := sk.Public()
			test.CheckNoErr(t, sk.(unpacker).Unpack(fx.psk2), "unpack second private key")
			got, err := pub.MarshalBinary()
			test.CheckNoErr(t, err, "marshal public key")
			if !bytes.Equal(got, fx.ppk) {
				t.Fatal("Unpack of the private key changed a previously returned public key")
			}
			got, err = sk.Public().MarshalBinary()
			test.CheckNoErr(t, err, "marshal public key")
			if !bytes.Equal(got, fx.ppk2) {
				t.Fatal("Public() does not match the unpacked private key")
			}

			// Modifying a returned public key must not change sk.
			sk, err = scheme.UnmarshalBinaryPrivateKey(fx.psk)
			test.CheckNoErr(t, err, "unmarshal private key")
			test.CheckNoErr(t, sk.Public().(unpacker).Unpack(fx.ppk2), "unpack second public key")
			fx.checkKeyIntact(t, sk, "after unpacking into Public()")
		})
	}
}

// TestDeriveKeyPair checks DeriveKeyPair against GenerateKeyPair, which the
// KATs pin, reading from SHAKE256(name ‖ 0x00 ‖ seed) as computed by the
// standard library. The all-zero seed must work too: fed to the sampler
// directly, it would give f = 0.
func TestDeriveKeyPair(t *testing.T) {
	seq := make([]byte, 32)
	for i := range seq {
		seq[i] = byte(i + 1)
	}
	for _, s := range allSchemes {
		t.Run(s.scheme.Name(), func(t *testing.T) {
			scheme := s.scheme
			if scheme.SeedSize() != 32 {
				t.Fatalf("SeedSize() = %d, want 32", scheme.SeedSize())
			}
			for _, seed := range [][]byte{seq, make([]byte, 32)} {
				xof := stdsha3.NewSHAKE256()
				_, _ = xof.Write([]byte(scheme.Name()))
				_, _ = xof.Write([]byte{0})
				_, _ = xof.Write(seed)
				wantPk, wantSk, err := s.generate(xof)
				test.CheckNoErr(t, err, "generate key pair")

				pk, sk := scheme.DeriveKeyPair(seed)
				if !pk.Equal(wantPk) || !sk.Equal(wantSk) {
					t.Fatalf("seed %x: unexpected key pair", seed)
				}

				ct, ss, err := scheme.Encapsulate(pk)
				test.CheckNoErr(t, err, "encapsulate")
				ss2, err := scheme.Decapsulate(sk, ct)
				test.CheckNoErr(t, err, "decapsulate")
				if !bytes.Equal(ss, ss2) {
					t.Fatalf("seed %x: decapsulation failed", seed)
				}
			}
		})
	}
}

func TestAPI(t *testing.T) {
	for _, s := range allSchemes {
		t.Run(s.scheme.Name(), func(t *testing.T) {
			scheme := s.scheme

			pk, sk, err := s.generate(nil)
			test.CheckNoErr(t, err, "GenerateKeyPair(nil)")
			if !sk.Public().Equal(pk) {
				t.Fatal("GenerateKeyPair(nil): public key mismatch")
			}
			ct, ss, err := scheme.Encapsulate(pk)
			test.CheckNoErr(t, err, "encapsulate")
			ss2, err := scheme.Decapsulate(sk, ct)
			test.CheckNoErr(t, err, "decapsulate")
			if !bytes.Equal(ss, ss2) {
				t.Fatal("GenerateKeyPair(nil): decapsulation failed")
			}

			// Key generation reads as many sampler bytes as encapsulation,
			// and a 32-byte PRF key.
			short := bytes.NewReader(make([]byte, scheme.EncapsulationSeedSize()+32-1))
			pk, sk, err = s.generate(short)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("GenerateKeyPair(short reader): got %v, want %v", err, io.ErrUnexpectedEOF)
			}
			if pk != nil || sk != nil {
				t.Fatal("GenerateKeyPair(short reader) returned keys")
			}

			pk, sk, err = s.generate(nil)
			test.CheckNoErr(t, err, "GenerateKeyPair(nil)")
			for _, d := range []int{-1, 1} {
				kseed := make([]byte, scheme.SeedSize()+d)
				if test.CheckPanic(func() { scheme.DeriveKeyPair(kseed) }) != nil {
					t.Fatalf("DeriveKeyPair with a %d-byte seed did not panic", len(kseed))
				}
			}
			checkBufferLengths(t, scheme, pk, sk)

			for _, d := range []int{-1, 1, -scheme.PublicKeySize()} {
				_, err = scheme.UnmarshalBinaryPublicKey(make([]byte, scheme.PublicKeySize()+d))
				if !errors.Is(err, kem.ErrPubKeySize) {
					t.Fatalf("UnmarshalBinaryPublicKey(%d bytes): got %v, want %v",
						scheme.PublicKeySize()+d, err, kem.ErrPubKeySize)
				}
			}
			for _, d := range []int{-1, 1, -scheme.PrivateKeySize()} {
				_, err = scheme.UnmarshalBinaryPrivateKey(make([]byte, scheme.PrivateKeySize()+d))
				if !errors.Is(err, kem.ErrPrivKeySize) {
					t.Fatalf("UnmarshalBinaryPrivateKey(%d bytes): got %v, want %v",
						scheme.PrivateKeySize()+d, err, kem.ErrPrivKeySize)
				}
			}
		})
	}
}

// TestCiphertextBitFlips checks that decapsulation rejects a ciphertext
// with a single flipped bit: every bit of every 16th byte, of the first
// and of the last byte, and for NTRU-HRSS of the bytes holding the two low
// bits of c[N-2].
//
// For NTRU-HRSS, flipping one of the two low bits of the last packed
// coefficient c[N-2] can instead give a valid encryption of another message.
// As the coefficients of c sum to zero, the flip adds d*(x^(N-2) - x^(N-1))
// to c, with d = +-1 or +-2. Since Lift(m) = (x-1)*b for a ternary b, this
// replaces b[N-2] by b[N-2] - d, which may be ternary again. The shared key
// is then the unrelated one of that message. (Lower coefficients would need
// this to hold for all of b[i], ..., b[N-2] at once.)
func TestCiphertextBitFlips(t *testing.T) {
	for _, s := range allSchemes {
		t.Run(s.scheme.Name(), func(t *testing.T) {
			fx := newFixture(t, s.scheme)
			hrss := strings.HasPrefix(s.scheme.Name(), "NTRU-HRSS")
			logQ := 8 * len(fx.ct) / (s.n - 1)
			lastCoeff := logQ * (s.n - 2) // bit offset of c[N-2]
			pos := []int{0, len(fx.ct) - 1}
			if hrss {
				pos = append(pos, lastCoeff/8, (lastCoeff+1)/8)
			}
			for i := 0; i < len(fx.ct); i += 16 {
				pos = append(pos, i)
			}
			slices.Sort(pos)
			pos = slices.Compact(pos)
			lowBits := 0
			for _, i := range pos {
				for b := range 8 {
					ct := bytes.Clone(fx.ct)
					ct[i] ^= 1 << b
					if bit := 8*i + b; hrss && (bit == lastCoeff || bit == lastCoeff+1) {
						lowBits++
						ss, err := fx.scheme.Decapsulate(fx.sk, ct)
						test.CheckNoErr(t, err, "decapsulate")
						if bytes.Equal(ss, fx.ss) {
							t.Fatalf("byte %d bit %d flipped: same shared secret", i, b)
						}
						continue
					}
					checkRejected(t, fx.scheme, fx.sk, ct, fx.ss,
						fmt.Sprintf("byte %d bit %d flipped", i, b))
				}
			}
			if hrss && lowBits != 2 {
				t.Fatalf("flipped %d of the 2 low bits of c[N-2]", lowBits)
			}
		})
	}
}

// TestCrossParameterSets checks that the keys and ciphertexts of one mode
// are never usable with another one: the packed sizes are all distinct, so
// Unmarshal and Decapsulate fail with the size errors, and keys of another
// type are a type mismatch or simply not equal.
func TestCrossParameterSets(t *testing.T) {
	type packed struct {
		scheme              kem.Scheme
		pk                  kem.PublicKey
		priv                kem.PrivateKey
		ppk, psk, ct, eseed []byte
	}
	var all []packed
	// Within each kind (public key, private key, ciphertext) the sizes are
	// distinct, so another mode rejects the bytes by their length.
	seen := map[[2]int]string{}
	for _, s := range allSchemes {
		fx := newFixture(t, s.scheme)
		for kind, size := range []int{s.scheme.PublicKeySize(), s.scheme.PrivateKeySize(), s.scheme.CiphertextSize()} {
			if other, ok := seen[[2]int{kind, size}]; ok {
				t.Fatalf("%s and %s share the size %d", s.scheme.Name(), other, size)
			}
			seen[[2]int{kind, size}] = s.scheme.Name()
		}
		all = append(all, packed{
			s.scheme, fx.pk, fx.sk, fx.ppk, fx.psk, fx.ct,
			make([]byte, s.scheme.EncapsulationSeedSize()),
		})
	}
	for _, a := range all {
		for _, b := range all {
			if a.scheme.Name() == b.scheme.Name() {
				continue
			}
			scheme := b.scheme
			desc := a.scheme.Name() + " with " + scheme.Name()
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
