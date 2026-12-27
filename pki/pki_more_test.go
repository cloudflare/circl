package pki_test

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/pki"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/schemes"
)

// pkixPrivKey mirrors the private key structure that pki expects on the wire.
type pkixPrivKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

func firstCertificateScheme(t *testing.T) sign.Scheme {
	t.Helper()
	for _, scheme := range schemes.All() {
		if _, ok := scheme.(pki.CertificateScheme); ok {
			return scheme
		}
	}
	t.Fatal("no registered scheme implements pki.CertificateScheme")
	return nil
}

func TestSchemeByTLSID(t *testing.T) {
	n := 0
	used := make(map[uint]bool)
	for _, scheme := range schemes.All() {
		tlsScheme, ok := scheme.(pki.TLSScheme)
		if !ok {
			continue
		}
		id := tlsScheme.TLSIdentifier()
		used[id] = true
		n++
		got := pki.SchemeByTLSID(id)
		if got == nil || got.Name() != scheme.Name() {
			t.Errorf("SchemeByTLSID(%d) = %v, want %s", id, got, scheme.Name())
		}
	}
	if n == 0 {
		t.Fatal("no TLS scheme registered; this test covers nothing")
	}

	// Negative control: an identifier that no scheme uses must return nil.
	var unused uint
	for used[unused] {
		unused++
	}
	if got := pki.SchemeByTLSID(unused); got != nil {
		t.Errorf("SchemeByTLSID(%d) = %s, want nil for an unknown TLS identifier", unused, got.Name())
	}
}

func TestPEMTrailingAndTypeErrors(t *testing.T) {
	scheme := firstCertificateScheme(t)
	pk, sk, err := scheme.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := pki.MarshalPEMPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := pki.MarshalPEMPrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	pubBlock, _ := pem.Decode(pubPEM)
	privBlock, _ := pem.Decode(privPEM)

	cases := []struct {
		name string
		call func() error
		want string
	}{
		{
			name: "public trailing data",
			call: func() error {
				_, err := pki.UnmarshalPEMPublicKey(append(append([]byte{}, pubPEM...), 'x'))
				return err
			},
			want: "trailing data",
		},
		{
			name: "private trailing data",
			call: func() error {
				_, err := pki.UnmarshalPEMPrivateKey(append(append([]byte{}, privPEM...), 'x'))
				return err
			},
			want: "trailing",
		},
		{
			name: "public key in a non-public block",
			call: func() error {
				_, err := pki.UnmarshalPEMPublicKey(pem.EncodeToMemory(&pem.Block{Type: scheme.Name() + " PRIVATE KEY", Bytes: pubBlock.Bytes}))
				return err
			},
			want: "pem block type is not public key",
		},
		{
			name: "private key in a non-private block",
			call: func() error {
				_, err := pki.UnmarshalPEMPrivateKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: privBlock.Bytes}))
				return err
			},
			want: "pem block type is not private key",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil {
				t.Fatalf("got nil error, want %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestPKIXTrailingAndUnknownAlgorithm(t *testing.T) {
	scheme := firstCertificateScheme(t)
	pk, sk, err := scheme.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := pki.MarshalPKIXPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := pki.MarshalPKIXPrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := pki.UnmarshalPKIXPublicKey(append(append([]byte{}, pubDER...), 0)); err == nil || !strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("public key with trailing data: got %v, want trailing data", err)
	}
	if _, err := pki.UnmarshalPKIXPrivateKey(append(append([]byte{}, privDER...), 0)); err == nil || !strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("private key with trailing data: got %v, want trailing data", err)
	}

	unknown := asn1.ObjectIdentifier{1, 2, 3, 4}
	pubBad, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: unknown}, asn1.BitString{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.UnmarshalPKIXPublicKey(pubBad); err == nil || !strings.Contains(err.Error(), "unsupported public key algorithm") {
		t.Fatalf("public key with unknown algorithm: got %v, want unsupported public key algorithm", err)
	}
	privBad, err := asn1.Marshal(pkixPrivKey{0, pkix.AlgorithmIdentifier{Algorithm: unknown}, []byte{0x04, 0x00}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.UnmarshalPKIXPrivateKey(privBad); err == nil || !strings.Contains(err.Error(), "unsupported public key algorithm") {
		t.Fatalf("private key with unknown algorithm: got %v, want unsupported public key algorithm", err)
	}

	// A generic scheme whose inner key bytes have the wrong length must fail.
	var parsed pkixPrivKey
	if _, err := asn1.Unmarshal(privDER, &parsed); err != nil {
		t.Fatal(err)
	}
	shortKey, err := asn1.Marshal([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	parsed.PrivateKey = shortKey
	shortDER, err := asn1.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.UnmarshalPKIXPrivateKey(shortDER); err == nil {
		t.Fatal("private key with a truncated inner key: got nil error")
	}

	// Inner trailing data after the key OCTET STRING must fail.
	parsed.PrivateKey = append(append([]byte{}, shortKey...), 0)
	trailingDER, err := asn1.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.UnmarshalPKIXPrivateKey(trailingDER); err == nil || !strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("private key with inner trailing data: got %v, want trailing data", err)
	}
}

func readMLDSAPrivKey(t *testing.T, fn string) (pkixPrivKey, []byte) {
	t.Helper()
	pemBytes, err := test.ReadGzip("testdata/" + fn)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatalf("%s: no PEM block", fn)
	}
	var parsed pkixPrivKey
	if _, err := asn1.Unmarshal(block.Bytes, &parsed); err != nil {
		t.Fatal(err)
	}
	return parsed, append([]byte{}, parsed.PrivateKey...)
}

func TestMLDSAPrivateKeyMalformed(t *testing.T) {
	seedKey, seedRaw := readMLDSAPrivKey(t, "ML-DSA-44-seed.priv.gz")
	bothKey, bothRaw := readMLDSAPrivKey(t, "ML-DSA-44-both.priv.gz")

	mustError := func(name string, key pkixPrivKey, want string) {
		t.Helper()
		der, err := asn1.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pki.UnmarshalPKIXPrivateKey(der)
		if err == nil {
			t.Fatalf("%s: got nil error, want %q", name, want)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got error %q, want it to contain %q", name, err, want)
		}
	}

	// Seed-only encodings.
	var b cryptobyte.Builder
	b.AddASN1(casn1.Tag(0).ContextSpecific(), func(b *cryptobyte.Builder) {
		b.AddBytes(make([]byte, 31))
	})
	seed31, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	k := seedKey
	k.PrivateKey = seed31
	mustError("seed of the wrong size", k, "incorrect seed size")

	k = seedKey
	k.PrivateKey = append(append([]byte{}, seedRaw...), 0)
	mustError("trailing data after seed", k, "trailing data")

	k = seedKey
	k.PrivateKey = append([]byte{}, seedRaw[:len(seedRaw)-1]...)
	mustError("truncated seed", k, "truncated seed")

	octet, err := asn1.Marshal([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	k = seedKey
	k.PrivateKey = octet
	mustError("expanded-only key", k, "require seed in private key")

	// Seed and expanded key encodings.
	var both struct {
		Seed     []byte
		Expanded []byte
	}
	if _, err := asn1.Unmarshal(bothRaw, &both); err != nil {
		t.Fatal(err)
	}

	seed, expanded := append([]byte{}, both.Seed...), append([]byte{}, both.Expanded...)
	seed[0] ^= 0xff
	mismatch, err := asn1.Marshal(struct {
		Seed     []byte
		Expanded []byte
	}{seed, expanded})
	if err != nil {
		t.Fatal(err)
	}
	k = bothKey
	k.PrivateKey = mismatch
	mustError("seed and expanded key disagree", k, "mismatching seed and expanded private key")

	badSeed, err := asn1.Marshal(struct {
		Seed     []byte
		Expanded []byte
	}{make([]byte, 31), expanded})
	if err != nil {
		t.Fatal(err)
	}
	k = bothKey
	k.PrivateKey = badSeed
	mustError("both-encoding with a short seed", k, "incorrect seed size")

	k = bothKey
	k.PrivateKey = append(append([]byte{}, bothRaw...), 0)
	mustError("both-encoding with trailing data", k, "trailing data")
}
