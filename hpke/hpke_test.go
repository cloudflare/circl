package hpke_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/cloudflare/circl/hpke"
)

func Example() {
	// import "github.com/cloudflare/circl/hpke"
	// import "crypto/rand"

	// HPKE suite is a domain parameter.
	kemID := hpke.KEM_P384_HKDF_SHA384
	kdfID := hpke.KDF_HKDF_SHA384
	aeadID := hpke.AEAD_AES256GCM
	suite := hpke.NewSuite(kemID, kdfID, aeadID)
	info := []byte("public info string, known to both Alice and Bob")

	// Bob prepares to receive messages and announces his public key.
	publicBob, privateBob, err := kemID.Scheme().GenerateKeyPair()
	if err != nil {
		panic(err)
	}
	Bob, err := suite.NewReceiver(privateBob, info)
	if err != nil {
		panic(err)
	}

	// Alice gets Bob's public key.
	Alice, err := suite.NewSender(publicBob, info)
	if err != nil {
		panic(err)
	}
	enc, sealer, err := Alice.Setup(rand.Reader)
	if err != nil {
		panic(err)
	}

	// Alice encrypts some plaintext and sends the ciphertext to Bob.
	ptAlice := []byte("text encrypted to Bob's public key")
	aad := []byte("additional public data")
	ct, err := sealer.Seal(ptAlice, aad)
	if err != nil {
		panic(err)
	}

	// Bob decrypts the ciphertext.
	opener, err := Bob.Setup(enc)
	if err != nil {
		panic(err)
	}
	ptBob, err := opener.Open(ct, aad)
	if err != nil {
		panic(err)
	}

	// Plaintext was sent successfully.
	fmt.Println(bytes.Equal(ptAlice, ptBob))
	// Output: true
}

func testPSKRotationWithFreshPeers(
	t *testing.T,
	newPair func(*testing.T) (*hpke.Sender, *hpke.Receiver),
	newSender func() (*hpke.Sender, error),
	newReceiver func() (*hpke.Receiver, error),
	check func(*testing.T, *hpke.Sender, *hpke.Receiver, string, []byte, []byte),
) {
	t.Helper()
	t.Run("reused sender with fresh receiver", func(t *testing.T) {
		sender, receiver := newPair(t)
		check(t, sender, receiver, "psk", []byte("psk one"), []byte("id one"))
		freshReceiver, err := newReceiver()
		if err != nil {
			t.Fatal(err)
		}
		check(t, sender, freshReceiver, "psk", []byte("psk two"), []byte("id two"))
	})
	t.Run("reused receiver with fresh sender", func(t *testing.T) {
		sender, receiver := newPair(t)
		check(t, sender, receiver, "psk", []byte("psk one"), []byte("id one"))
		freshSender, err := newSender()
		if err != nil {
			t.Fatal(err)
		}
		check(t, freshSender, receiver, "psk", []byte("psk two"), []byte("id two"))
	})
}

func TestHybridKEMMalformedInputs(t *testing.T) {
	scheme := hpke.KEM_X25519_KYBER768_DRAFT00.Scheme()
	pk, sk, err := scheme.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	_, err = scheme.Decapsulate(sk, []byte{})
	if err == nil {
		t.Error("Decapsulate with short ciphertext should fail")
	}

	_, err = scheme.UnmarshalBinaryPrivateKey([]byte{})
	if err == nil {
		t.Error("UnmarshalBinaryPrivateKey with short data should fail")
	}

	_, err = scheme.UnmarshalBinaryPublicKey([]byte{})
	if err == nil {
		t.Error("UnmarshalBinaryPublicKey with short data should fail")
	}

	seed := make([]byte, scheme.EncapsulationSeedSize())
	_, _, err = scheme.EncapsulateDeterministically(pk, []byte{})
	if err == nil {
		t.Error("EncapsulateDeterministically with short seed should fail")
	}

	_, _, err = scheme.EncapsulateDeterministically(pk, seed)
	if err != nil {
		t.Errorf("EncapsulateDeterministically with correct seed failed: %v", err)
	}
}

// TestSetupModeInputsPerCall checks that each Setup* call uses only the mode
// inputs supplied by that call. The Setup* documentation describes creation
// of a new HPKE context; RFC 9180 Section 5.1 binds PSK and PSK ID to the
// selected mode, and requires them together or not at all. A previous call's
// mode-specific inputs must not affect a later context. Concurrent calls on
// the same Sender or Receiver are outside this test and its contract.
func TestSetupModeInputsPerCall(t *testing.T) {
	const info = "mode input test"
	suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
	scheme := hpke.KEM_X25519_HKDF_SHA256.Scheme()
	pkR, skR := scheme.DeriveKeyPair(bytes.Repeat([]byte{1}, scheme.SeedSize()))
	skSSeed := bytes.Repeat([]byte{2}, scheme.SeedSize())
	pkS, skS := scheme.DeriveKeyPair(skSSeed)

	newPair := func(t *testing.T) (*hpke.Sender, *hpke.Receiver) {
		t.Helper()
		sender, err := suite.NewSender(pkR, []byte(info))
		if err != nil {
			t.Fatal(err)
		}
		receiver, err := suite.NewReceiver(skR, []byte(info))
		if err != nil {
			t.Fatal(err)
		}
		return sender, receiver
	}
	check := func(t *testing.T, sender *hpke.Sender, receiver *hpke.Receiver, mode string, psk, pskID []byte) {
		t.Helper()
		var enc []byte
		var sealer hpke.Sealer
		var opener hpke.Opener
		var err error
		switch mode {
		case "base":
			enc, sealer, err = sender.Setup(bytes.NewReader(bytes.Repeat([]byte{3}, 64)))
			if err == nil {
				opener, err = receiver.Setup(enc)
			}
		case "psk":
			enc, sealer, err = sender.SetupPSK(bytes.NewReader(bytes.Repeat([]byte{4}, 64)), psk, pskID)
			if err == nil {
				opener, err = receiver.SetupPSK(enc, psk, pskID)
			}
		case "auth":
			enc, sealer, err = sender.SetupAuth(bytes.NewReader(bytes.Repeat([]byte{5}, 64)), skS)
			if err == nil {
				opener, err = receiver.SetupAuth(enc, pkS)
			}
		case "authpsk":
			enc, sealer, err = sender.SetupAuthPSK(bytes.NewReader(bytes.Repeat([]byte{6}, 64)), skS, psk, pskID)
			if err == nil {
				opener, err = receiver.SetupAuthPSK(enc, psk, pskID, pkS)
			}
		default:
			t.Fatalf("unknown mode %q", mode)
		}
		if err != nil {
			t.Fatalf("%s setup: %v", mode, err)
		}
		plaintext := []byte("round trip")
		ciphertext, err := sealer.Seal(plaintext, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := opener.Open(ciphertext, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("%s round trip got %q, want %q", mode, got, plaintext)
		}
	}

	t.Run("fresh modes", func(t *testing.T) {
		for _, mode := range []string{"base", "psk", "auth", "authpsk"} {
			t.Run(mode, func(t *testing.T) {
				sender, receiver := newPair(t)
				check(t, sender, receiver, mode, []byte("psk one"), []byte("id one"))
			})
		}
	})
	t.Run("same-mode reuse", func(t *testing.T) {
		t.Run("Base twice", func(t *testing.T) {
			sender, receiver := newPair(t)
			check(t, sender, receiver, "base", nil, nil)
			check(t, sender, receiver, "base", nil, nil)
		})
		t.Run("PSK twice with different inputs", func(t *testing.T) {
			testPSKRotationWithFreshPeers(t, newPair,
				func() (*hpke.Sender, error) { return suite.NewSender(pkR, []byte(info)) },
				func() (*hpke.Receiver, error) { return suite.NewReceiver(skR, []byte(info)) },
				check,
			)
		})
	})
	transitions := []struct {
		name, first, second string
	}{
		{"psk to base", "psk", "base"},
		{"authpsk to auth", "authpsk", "auth"},
		{"auth to base", "auth", "base"},
		{"authpsk to base", "authpsk", "base"},
	}
	for _, tc := range transitions {
		t.Run("Sender transitions/"+tc.name, func(t *testing.T) {
			sender, receiver := newPair(t)
			check(t, sender, receiver, tc.first, []byte("psk one"), []byte("id one"))
			var err error
			receiver, err = suite.NewReceiver(skR, []byte(info))
			if err != nil {
				t.Fatal(err)
			}
			check(t, sender, receiver, tc.second, []byte("psk two"), []byte("id two"))
		})
		t.Run("Receiver transitions/"+tc.name, func(t *testing.T) {
			sender, receiver := newPair(t)
			check(t, sender, receiver, tc.first, []byte("psk one"), []byte("id one"))
			var err error
			sender, err = suite.NewSender(pkR, []byte(info))
			if err != nil {
				t.Fatal(err)
			}
			check(t, sender, receiver, tc.second, []byte("psk two"), []byte("id two"))
		})
	}
}

func runHpkeBenchmark(b *testing.B, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD) {
	suite := hpke.NewSuite(kem, kdf, aead)

	pkR, skR, err := kem.Scheme().GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}

	info := []byte("public info string")
	sender, err := suite.NewSender(pkR, info)
	if err != nil {
		b.Fatal(err)
	}

	b.Run(fmt.Sprintf("SetupSender-%04x-%04x-%04x", kem, kdf, aead), func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _, err = sender.Setup(rand.Reader)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	enc, _, err := sender.Setup(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}

	receiver, err := suite.NewReceiver(skR, info)
	if err != nil {
		b.Fatal(err)
	}

	b.Run(fmt.Sprintf("SetupReceiver-%04x-%04x-%04x", kem, kdf, aead), func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, err := receiver.Setup(enc)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run(fmt.Sprintf("Encrypt-%04x-%04x-%04x", kem, kdf, aead), func(b *testing.B) {
		pt := []byte("plaintext")
		aad := []byte("additional authenticated data")
		cts := make([][]byte, b.N)
		_, sealer, err := sender.Setup(rand.Reader)
		if err != nil {
			b.Fatal(err)
		}

		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			cts[i], err = sealer.Seal(pt, aad)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run(fmt.Sprintf("Decrypt-%04x-%04x-%04x", kem, kdf, aead), func(b *testing.B) {
		pt := []byte("plaintext")
		aad := []byte("additional authenticated data")
		cts := make([][]byte, b.N)
		enc, sealer, err := sender.Setup(rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		opener, err := receiver.Setup(enc)
		if err != nil {
			b.Fatal(err)
		}
		for i := 0; i < b.N; i++ {
			cts[i], err = sealer.Seal(pt, aad)
			if err != nil {
				b.Fatal(err)
			}
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err = opener.Open(cts[i], aad)
			if err != nil {
				b.Log(i)
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkHpkeRoundTrip(b *testing.B) {
	tests := []struct {
		kem  hpke.KEM
		kdf  hpke.KDF
		aead hpke.AEAD
	}{
		{hpke.KEM_P256_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM},
		{hpke.KEM_P384_HKDF_SHA384, hpke.KDF_HKDF_SHA384, hpke.AEAD_AES256GCM},
		{hpke.KEM_P521_HKDF_SHA512, hpke.KDF_HKDF_SHA512, hpke.AEAD_AES256GCM},
		{hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM},
		{hpke.KEM_X25519_KYBER768_DRAFT00, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM},
		{hpke.KEM_XWING, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM},
	}
	for _, test := range tests {
		runHpkeBenchmark(b, test.kem, test.kdf, test.aead)
	}
}
