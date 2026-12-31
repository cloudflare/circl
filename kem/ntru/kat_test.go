package ntru

// Code to generate the NIST "PQCkemKAT" test vectors.
// See PQCgenKAT_kem.c and rng.c in the reference implementation.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/kem/ntru/ntruhps2048677"
	"github.com/cloudflare/circl/kem/ntru/ntruhps40961229"
	"github.com/cloudflare/circl/kem/ntru/ntruhps4096821"
	"github.com/cloudflare/circl/kem/ntru/ntruhrss1373"
	"github.com/cloudflare/circl/kem/ntru/ntruhrss701"
)

func TestPQCgenKATKem(t *testing.T) {
	kats := []struct {
		name     string
		header   string
		generate generateFunc
		want     string
	}{
		// sha256 of bcgit/bc-test-data pqc/crypto/ntru/<header>/PQCkemKAT_<sk>.rsp (= PQClean round3 KATs)
		{"NTRU-HPS-2048-677", "ntruhps2048677", wrapGenerate(ntruhps2048677.GenerateKeyPair), "0e1d2eccfbc6e4f4d6f139b21de27417316202a5c113602d25704316aebb9303"},
		{"NTRU-HPS-4096-821", "ntruhps4096821", wrapGenerate(ntruhps4096821.GenerateKeyPair), "95235f04c6206a82477fd5a877f184e99906d658a242dcd7ebb8337048129a4b"},
		{"NTRU-HPS-4096-1229", "ntruhps40961229", wrapGenerate(ntruhps40961229.GenerateKeyPair), "64cd59d85211cedd65578d6cb3a8eab87d1ac08cf74fedf00759ab0b5f0aa413"},
		{"NTRU-HRSS-701", "ntruhrss701", wrapGenerate(ntruhrss701.GenerateKeyPair), "1e7c8e02f7dc1a9796332d60d1b08995fff5dfe81f2ae7394ec2f4816dedf4b6"},
		{"NTRU-HRSS-1373", "ntruhrss1373", wrapGenerate(ntruhrss1373.GenerateKeyPair), "953856fbf1f57f2a1d6592d320082d6f945ecf9e9f06fea7ce8c0dced792d8a8"},
	}
	for _, kat := range kats {
		t.Run(kat.name, func(t *testing.T) {
			testPQCgenKATKem(t, kat.name, kat.generate, kat.header, kat.want)
		})
	}
}

// keygenReader replays the randombytes calls of PQClean's key generation:
// GenerateKeyPair reads the f, g sampler input and the 32-byte PRF key at
// once, whereas PQClean draws them in two separate calls.
type keygenReader struct{ g *nist.DRBG }

func (r keygenReader) Read(b []byte) (int, error) {
	r.g.Fill(b[:len(b)-32])
	r.g.Fill(b[len(b)-32:])
	return len(b), nil
}

func testPQCgenKATKem(t *testing.T, name string, generate generateFunc, header, expected string) {
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	f := sha256.New()
	g := nist.NewDRBG(&seed)
	mustWrite(t, f, "# %s\n\n", header)
	for i := range 100 {
		g.Fill(seed[:])
		mustWrite(t, f, "count = %d\n", i)
		mustWrite(t, f, "seed = %X\n", seed)

		g2 := nist.NewDRBG(&seed)

		pk, sk, err := generate(keygenReader{&g2})
		test.CheckNoErr(t, err, "generate key pair")
		scheme := pk.Scheme()
		if scheme.Name() != name {
			t.Fatalf("scheme name: got %q, want %q", scheme.Name(), name)
		}
		ppk, err := pk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal public key")
		psk, err := sk.MarshalBinary()
		test.CheckNoErr(t, err, "marshal private key")

		// Key generation never decodes a packed private key, so the
		// round trip through UnmarshalBinaryPrivateKey is the only KAT
		// coverage of private key decoding and public key recovery.
		sk2, err := scheme.UnmarshalBinaryPrivateKey(psk)
		test.CheckNoErr(t, err, "unmarshal private key")
		if !sk2.Equal(sk) {
			t.Fatalf("count %d: unmarshaled private key differs", i)
		}
		ppk2, err := sk2.Public().MarshalBinary()
		test.CheckNoErr(t, err, "marshal recovered public key")
		if !bytes.Equal(ppk, ppk2) {
			t.Fatalf("count %d: public key recovered from private key differs", i)
		}

		eseed := make([]byte, scheme.EncapsulationSeedSize())
		g2.Fill(eseed)
		ct, ss, err := scheme.EncapsulateDeterministically(pk, eseed)
		test.CheckNoErr(t, err, "encapsulate")
		ss2, err := scheme.Decapsulate(sk2, ct)
		test.CheckNoErr(t, err, "decapsulate")
		if !bytes.Equal(ss, ss2) {
			t.Fatalf("count %d: shared secrets differ", i)
		}
		mustWrite(t, f, "pk = %X\n", ppk)
		mustWrite(t, f, "sk = %X\n", psk)
		mustWrite(t, f, "ct = %X\n", ct)
		mustWrite(t, f, "ss = %X\n\n", ss)
	}
	if got := fmt.Sprintf("%x", f.Sum(nil)); got != expected {
		t.Fatalf("KAT hash: got %s, want %s", got, expected)
	}
}

func mustWrite(t *testing.T, f io.Writer, format string, data any) {
	t.Helper()
	_, err := fmt.Fprintf(f, format, data)
	test.CheckNoErr(t, err, "fprintf failed")
}
