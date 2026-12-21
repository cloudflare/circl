package faest_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/faest"
	"golang.org/x/crypto/cryptobyte"
)

var allIDs = []faest.ID{
	faest.FAEST_128s, faest.FAEST_128f, faest.FAEST_192s, faest.FAEST_192f,
	faest.FAEST_256s, faest.FAEST_256f,
	faest.FAEST_EM_128s, faest.FAEST_EM_128f, faest.FAEST_EM_192s, faest.FAEST_EM_192f,
	faest.FAEST_EM_256s, faest.FAEST_EM_256f,
}

func TestID(t *testing.T) {
	for _, id := range allIDs {
		got, err := faest.IDByName(id.String())
		test.CheckNoErr(t, err, "looking up "+id.String())
		if got != id || !id.IsValid() {
			test.ReportError(t, got, id)
		}
	}
	if _, err := faest.IDByName("faest-em-128S"); err != nil {
		t.Fatal("names must be case insensitive")
	}
	if _, err := faest.IDByName("FAEST-512s"); err == nil {
		t.Fatal("unknown name accepted")
	}
	if faest.ID(0).IsValid() || faest.ID(13).IsValid() {
		t.Fatal("invalid identifier accepted")
	}
	if _, _, err := faest.GenerateKey(rand.Reader, faest.ID(0)); err == nil {
		t.Fatal("key generated for an invalid identifier")
	}
}

func TestKeys(t *testing.T) {
	for _, id := range allIDs {
		t.Run(id.String(), func(t *testing.T) {
			t.Parallel()
			pub, priv, err := faest.GenerateKey(rand.Reader, id)
			test.CheckNoErr(t, err, "generating key")
			if !priv.Public().(faest.PublicKey).Equal(pub) || !pub.Equal(priv.PublicKey()) {
				t.Fatal("public key of the private key is wrong")
			}

			pubBytes, err := pub.MarshalBinary()
			test.CheckNoErr(t, err, "marshaling public key")
			privBytes, err := priv.MarshalBinary()
			test.CheckNoErr(t, err, "marshaling private key")
			if len(pubBytes) != id.PublicKeySize() || len(privBytes) != id.PrivateKeySize() {
				t.Fatal("wrong key sizes")
			}

			pub2, priv2 := faest.PublicKey{ID: id}, faest.PrivateKey{ID: id}
			test.CheckNoErr(t, pub2.UnmarshalBinary(pubBytes), "unmarshaling public key")
			test.CheckNoErr(t, priv2.UnmarshalBinary(privBytes), "unmarshaling private key")
			if !pub.Equal(pub2) || !priv.Equal(priv2) || !priv2.PublicKey().Equal(pub) {
				t.Fatal("keys changed by marshaling")
			}

			// Keys of the wrong size are rejected. The longer ones start
			// with another key, which must not be kept.
			otherPub, otherPriv := bytes.Clone(pubBytes), bytes.Clone(privBytes)
			otherPub[0] ^= 1
			otherPriv[0] ^= 1
			test.CheckIsErr(t, pub2.UnmarshalBinary(pubBytes[1:]), "short public key")
			test.CheckIsErr(t, pub2.UnmarshalBinary(append(otherPub, 0)), "long public key")
			test.CheckIsErr(t, priv2.UnmarshalBinary(privBytes[1:]), "short private key")
			test.CheckIsErr(t, priv2.UnmarshalBinary(append(otherPriv, 0)), "long private key")

			// A secret key with its two low bits set is not valid.
			bad := bytes.Clone(privBytes)
			bad[len(bad)-secretKeySize(id)] |= 3
			test.CheckIsErr(t, priv2.UnmarshalBinary(bad), "invalid private key")

			// A failed import leaves the key as it was.
			short := cryptobyte.String(pubBytes[1:])
			if pub2.Unmarshal(&short) {
				t.Fatal("short public key accepted")
			}
			short = cryptobyte.String(privBytes[1:])
			if priv2.Unmarshal(&short) {
				t.Fatal("short private key accepted")
			}
			if !pub2.Equal(pub) || !priv2.Equal(priv) || !priv2.PublicKey().Equal(pub) {
				t.Fatal("failed import changed the key")
			}

			// Keys of different parameter sets are different.
			other := allIDs[int(id)%len(allIDs)]
			pub3, priv3, err := faest.GenerateKey(rand.Reader, other)
			test.CheckNoErr(t, err, "generating key")
			if pub.Equal(pub3) || priv.Equal(priv3) || pub.Equal(priv) {
				t.Fatal("different keys compare equal")
			}
		})
	}
}

// secretKeySize returns the size of the secret key of the one-way function,
// which is the last part of a private key.
func secretKeySize(id faest.ID) int {
	switch id {
	case faest.FAEST_128s, faest.FAEST_128f, faest.FAEST_EM_128s, faest.FAEST_EM_128f:
		return 16
	case faest.FAEST_192s, faest.FAEST_192f, faest.FAEST_EM_192s, faest.FAEST_EM_192f:
		return 24
	default:
		return 32
	}
}

func TestSign(t *testing.T) {
	msg := []byte("a message")
	for _, id := range allIDs {
		t.Run(id.String(), func(t *testing.T) {
			t.Parallel()
			pub, priv, err := faest.GenerateKey(rand.Reader, id)
			test.CheckNoErr(t, err, "generating key")

			sig, err := faest.SignRandomized(&priv, rand.Reader, msg)
			test.CheckNoErr(t, err, "signing")
			if len(sig) != id.SignatureSize() {
				test.ReportError(t, len(sig), id.SignatureSize())
			}
			if !faest.Verify(&pub, msg, sig) {
				t.Fatal("signature rejected")
			}
			if faest.Verify(&pub, msg[1:], sig) {
				t.Fatal("signature accepted for another message")
			}
			if faest.Verify(&pub, msg, sig[1:]) || faest.Verify(&pub, msg, append(sig, 0)) || faest.Verify(&pub, msg, nil) {
				t.Fatal("signature of the wrong size accepted")
			}

			// Randomized signatures differ, deterministic ones do not.
			sig2, err := faest.SignRandomized(&priv, rand.Reader, msg)
			test.CheckNoErr(t, err, "signing")
			if bytes.Equal(sig, sig2) {
				t.Fatal("randomized signatures are equal")
			}
			det := faest.SignDeterministic(&priv, msg)
			if !bytes.Equal(det, faest.SignDeterministic(&priv, msg)) || !faest.Verify(&pub, msg, det) {
				t.Fatal("deterministic signing is wrong")
			}

			// The crypto.Signer interface.
			var signer crypto.Signer = priv
			sig3, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
			test.CheckNoErr(t, err, "signing")
			if !faest.Verify(&pub, msg, sig3) {
				t.Fatal("signature rejected")
			}
			_, err = faest.SignRandomized(&priv, bytes.NewReader(nil), msg)
			test.CheckIsErr(t, err, "signing without randomness")
		})
	}
}

func TestScheme(t *testing.T) {
	msg := []byte("a message")
	for _, id := range allIDs {
		t.Run(id.String(), func(t *testing.T) {
			t.Parallel()
			s := id.Scheme()
			if s.Name() != id.String() || s.SupportsContext() {
				t.Fatal("wrong scheme description")
			}
			if s.PublicKeySize() != id.PublicKeySize() || s.PrivateKeySize() != id.PrivateKeySize() ||
				s.SignatureSize() != id.SignatureSize() {
				t.Fatal("wrong sizes")
			}

			seed := make([]byte, s.SeedSize())
			pub, priv := s.DeriveKey(seed)
			pub2, priv2 := s.DeriveKey(seed)
			if !pub.Equal(pub2) || !priv.Equal(priv2) || pub.Scheme() != s || priv.Scheme() != s {
				t.Fatal("key derivation is not deterministic")
			}
			seed[0] = 1
			if pub3, _ := s.DeriveKey(seed); pub.Equal(pub3) {
				t.Fatal("key derivation does not depend on the seed")
			}

			sig := s.Sign(priv, msg, nil)
			if !s.Verify(pub, msg, sig, nil) || s.Verify(pub, msg[1:], sig, nil) {
				t.Fatal("verification is wrong")
			}

			opts := &sign.SignatureOpts{Context: "context"}
			test.CheckOk(test.CheckPanic(func() { s.Sign(priv, msg, opts) }) == nil, "context accepted", t)
			test.CheckOk(test.CheckPanic(func() { s.Verify(pub, msg, sig, opts) }) == nil, "context accepted", t)
			test.CheckOk(test.CheckPanic(func() { s.DeriveKey(seed[1:]) }) == nil, "short seed accepted", t)
			other := allIDs[int(id)%len(allIDs)].Scheme()
			test.CheckOk(test.CheckPanic(func() { other.Sign(priv, msg, nil) }) == nil, "wrong key accepted", t)
			test.CheckOk(test.CheckPanic(func() { other.Verify(pub, msg, sig, nil) }) == nil, "wrong key accepted", t)
		})
	}
}

func Example() {
	// Generate a key pair, sign a message and verify the signature.
	pub, priv, err := faest.GenerateKey(rand.Reader, faest.FAEST_128f)
	if err != nil {
		panic(err)
	}
	msg := []byte("FAEST only relies on AES and SHAKE")
	sig, err := faest.SignRandomized(&priv, rand.Reader, msg)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(sig), faest.Verify(&pub, msg, sig))
	// Output: 5170 true
}
