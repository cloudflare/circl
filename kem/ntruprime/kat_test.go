package ntruprime

// Code to generate the NIST "PQCkemKAT" test vectors of the round-3
// reference implementation, which draws every random word of
// Short_random/Small_random with a separate randombytes call (urandom32).

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/ntruprime/ntrulpr1013"
	"github.com/cloudflare/circl/kem/ntruprime/ntrulpr1277"
	"github.com/cloudflare/circl/kem/ntruprime/ntrulpr653"
	"github.com/cloudflare/circl/kem/ntruprime/ntrulpr761"
	"github.com/cloudflare/circl/kem/ntruprime/ntrulpr857"
	"github.com/cloudflare/circl/kem/ntruprime/ntrulpr953"
	"github.com/cloudflare/circl/kem/ntruprime/sntrup1013"
	"github.com/cloudflare/circl/kem/ntruprime/sntrup1277"
	"github.com/cloudflare/circl/kem/ntruprime/sntrup653"
	"github.com/cloudflare/circl/kem/ntruprime/sntrup761"
	"github.com/cloudflare/circl/kem/ntruprime/sntrup857"
	"github.com/cloudflare/circl/kem/ntruprime/sntrup953"
)

type katGen func(io.Reader) (kem.PublicKey, kem.PrivateKey, error)

// kats lists every NTRU Prime parameter set with the sha256 of its KAT file.
//
// sha256 of bcgit/bc-test-data pqc/crypto/ntruprime/{sntrup,ntrulpr}/<name>.rsp,
// byte-identical to the official ntruprime-20201007 KAT/kem/<name>/kat_kem.rsp.
var kats = []struct {
	name string
	p    int
	gen  katGen
	want string
}{
	{"sntrup653", 653, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return sntrup653.GenerateKeyPair(r) }, "65181e2fb8de0455248c25ec1b1aa628a96bd6cc604d411af2ea46c06b9f9693"},
	{"sntrup761", 761, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return sntrup761.GenerateKeyPair(r) }, "e720b256c12c50fa4281708342aae2c6a47b01ae83b152f3fd03d7680e376172"},
	{"sntrup857", 857, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return sntrup857.GenerateKeyPair(r) }, "ca8d4c876bbb2c3b105fa997f6ee0a5a839363e8c697ced2175ea9348f71c4b3"},
	{"sntrup953", 953, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return sntrup953.GenerateKeyPair(r) }, "d95e16d37e97d40496b9f2e5c67b002252254485522ac180e27d92ab8627f3d3"},
	{"sntrup1013", 1013, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return sntrup1013.GenerateKeyPair(r) }, "8e282b2fdb83a95d01c6a4336875b3e303eec31d40c61437c05db8185d08d98b"},
	{"sntrup1277", 1277, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return sntrup1277.GenerateKeyPair(r) }, "9e208aabc5c340932ef547abe0b14e16cf75eb7bebaafe2c3469c8d7d8b688f0"},
	{"ntrulpr653", 653, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return ntrulpr653.GenerateKeyPair(r) }, "ecba9b6eea104678ee931694faaa74ba240771c4b677808211e29f6396810815"},
	{"ntrulpr761", 761, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return ntrulpr761.GenerateKeyPair(r) }, "f1ec1be5e7a562edf94c4ae361cafa11360648c70f95a720d7bd0f8b7905819c"},
	{"ntrulpr857", 857, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return ntrulpr857.GenerateKeyPair(r) }, "e58a062ae6e4cbce858c28b42805747f583076b0581ed9a57a8690445584cb6a"},
	{"ntrulpr953", 953, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return ntrulpr953.GenerateKeyPair(r) }, "5efef3c75eddcff263af737e11e3d5b71b12ca95d18a5d1ae4b3d8ae15c7f3bc"},
	{"ntrulpr1013", 1013, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return ntrulpr1013.GenerateKeyPair(r) }, "c17f43f1059fa8bbaee8524635ab806bed040683d58517ad9675e11e72b6efd5"},
	{"ntrulpr1277", 1277, func(r io.Reader) (kem.PublicKey, kem.PrivateKey, error) { return ntrulpr1277.GenerateKeyPair(r) }, "f6429ab9c2a74e5553fee76a3174b4b9bb922a04e57247e4f4920d55a94a0ae6"},
}

// drbgReader replays the reference randombytes call pattern: a read of exactly
// 4*p bytes is p separate 4-byte DRBG calls (urandom32); any other read is one call.
type drbgReader struct {
	g     *nist.DRBG
	split int
}

func (r *drbgReader) Read(buf []byte) (int, error) {
	if len(buf) == r.split {
		for i := 0; i+4 <= len(buf); i += 4 {
			r.g.Fill(buf[i : i+4])
		}
	} else {
		r.g.Fill(buf)
	}
	return len(buf), nil
}

func TestPQCgenKATKem(t *testing.T) {
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			testPQCgenKATKem(t, kat.name, kat.p, kat.gen, kat.want)
		})
	}
}

func testPQCgenKATKem(t *testing.T, name string, p int, gen katGen, expected string) {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	f := sha256.New()
	g := nist.NewDRBG(&seed)
	mustWrite(t, f, "# kem/%s\n\n", name)
	for i := range 100 {
		g.Fill(seed[:])
		mustWrite(t, f, "count = %d\n", i)
		mustWrite(t, f, "seed = %X\n", seed)

		g2 := nist.NewDRBG(&seed)
		rd := &drbgReader{&g2, 4 * p}

		pk, sk, err := gen(rd)
		test.CheckNoErr(t, err, "GenerateKeyPair failed")
		scheme := pk.Scheme()
		if scheme.Name() != name {
			t.Fatalf("scheme name %q, want %q", scheme.Name(), name)
		}
		ppk, err := pk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal public key")
		psk, err := sk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal private key")

		eseed := make([]byte, scheme.EncapsulationSeedSize())
		_, err = io.ReadFull(rd, eseed)
		test.CheckNoErr(t, err, "read encapsulation seed")
		ct, ss, err := scheme.EncapsulateDeterministically(pk, eseed)
		test.CheckNoErr(t, err, "EncapsulateDeterministically failed")

		ss2, err := scheme.Decapsulate(sk, ct)
		test.CheckNoErr(t, err, "Decapsulate failed")
		if !bytes.Equal(ss, ss2) {
			t.Fatalf("count %d: shared secret mismatch", i)
		}

		checkPrivateKeyRoundTrip(t, scheme, psk, ppk, ct, ss)

		mustWrite(t, f, "pk = %X\n", ppk)
		mustWrite(t, f, "sk = %X\n", psk)
		mustWrite(t, f, "ct = %X\n", ct)
		mustWrite(t, f, "ss = %X\n\n", ss)
	}
	if got := fmt.Sprintf("%x", f.Sum(nil)); got != expected {
		t.Fatalf("KAT hash %s, want %s", got, expected)
	}
}

// checkPrivateKeyRoundTrip unmarshals psk and checks that the decoded key
// reproduces the public key ppk and decapsulates ct to ss.
func checkPrivateKeyRoundTrip(t *testing.T, scheme kem.Scheme, psk, ppk, ct, ss []byte) {
	t.Helper()
	sk2, err := scheme.UnmarshalBinaryPrivateKey(psk)
	test.CheckNoErr(t, err, "UnmarshalBinaryPrivateKey failed")
	ppk2, err := sk2.Public().MarshalBinary()
	test.CheckNoErr(t, err, "marshal public key of unmarshaled private key")
	if !bytes.Equal(ppk, ppk2) {
		t.Fatal("unmarshaled private key has a different public key")
	}
	ss3, err := scheme.Decapsulate(sk2, ct)
	test.CheckNoErr(t, err, "Decapsulate with unmarshaled private key failed")
	if !bytes.Equal(ss, ss3) {
		t.Fatal("unmarshaled private key decapsulates to a different shared secret")
	}
}

func mustWrite(t *testing.T, f io.Writer, format string, data any) {
	_, err := fmt.Fprintf(f, format, data)
	test.CheckNoErr(t, err, "fprintf failed")
}
