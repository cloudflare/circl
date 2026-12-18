package hpke_test

import (
	"bytes"
	"crypto/rand"
	"sync"
	"testing"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
)

// TestXKEMConcurrentFirstUse shares a private key between goroutines right
// after it was created and checks that each one sees the right public key and
// can open a message. Keys parsed with UnmarshalBinaryPrivateKey used to
// publish an all-zero public key before filling it in. Run with -race.
func TestXKEMConcurrentFirstUse(t *testing.T) {
	suites := []struct {
		name string
		kem  hpke.KEM
		kdf  hpke.KDF
	}{
		{"X25519", hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256},
		{"X448", hpke.KEM_X448_HKDF_SHA512, hpke.KDF_HKDF_SHA512},
		{"X25519Kyber768", hpke.KEM_X25519_KYBER768_DRAFT00, hpke.KDF_HKDF_SHA256},
	}
	for _, s := range suites {
		suite := hpke.NewSuite(s.kem, s.kdf, hpke.AEAD_AES128GCM)
		t.Run(s.name+"/Parsed", func(t *testing.T) {
			testConcurrentFirstUse(t, suite, s.kem.Scheme(), true)
		})
		t.Run(s.name+"/Generated", func(t *testing.T) {
			testConcurrentFirstUse(t, suite, s.kem.Scheme(), false)
		})
	}
}

func testConcurrentFirstUse(t *testing.T, suite hpke.Suite, scheme kem.Scheme, parse bool) {
	const rounds, goroutines = 50, 8
	info, aad, msg := []byte("info"), []byte("aad"), []byte("message")

	for r := 0; r < rounds; r++ {
		pk, sk, err := scheme.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		want, err := pk.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		encs, cts := make([][]byte, goroutines), make([][]byte, goroutines)
		for g := range encs {
			sender, err := suite.NewSender(pk, info)
			if err != nil {
				t.Fatal(err)
			}
			enc, sealer, err := sender.Setup(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if cts[g], err = sealer.Seal(msg, aad); err != nil {
				t.Fatal(err)
			}
			encs[g] = enc
		}
		if parse {
			skBytes, err := sk.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if sk, err = scheme.UnmarshalBinaryPrivateKey(skBytes); err != nil {
				t.Fatal(err)
			}
		}

		var start, done sync.WaitGroup
		errs := make([]string, goroutines)
		start.Add(1)
		for g := 0; g < goroutines; g++ {
			done.Add(1)
			go func(g int) {
				defer done.Done()
				start.Wait()
				errs[g] = useKey(suite, sk, want, info, aad, msg, encs[g], cts[g], g%2 == 0)
			}(g)
		}
		start.Done()
		done.Wait()
		for _, e := range errs {
			if e != "" {
				t.Fatalf("round %d: %s", r, e)
			}
		}
	}
}

func useKey(suite hpke.Suite, sk kem.PrivateKey, want, info, aad, msg, enc, ct []byte, checkPublic bool) string {
	if checkPublic {
		got, err := sk.Public().MarshalBinary()
		if err != nil {
			return err.Error()
		}
		if !bytes.Equal(got, want) {
			return "wrong public key"
		}
	}
	receiver, err := suite.NewReceiver(sk, info)
	if err != nil {
		return err.Error()
	}
	opener, err := receiver.Setup(enc)
	if err != nil {
		return err.Error()
	}
	pt, err := opener.Open(ct, aad)
	if err != nil {
		return "open: " + err.Error()
	}
	if !bytes.Equal(pt, msg) {
		return "wrong plaintext"
	}
	return ""
}
