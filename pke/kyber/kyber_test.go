package kyber_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/cloudflare/circl/pke/kyber/kyber1024"
	"github.com/cloudflare/circl/pke/kyber/kyber512"
	"github.com/cloudflare/circl/pke/kyber/kyber768"
)

type publicKey interface {
	EncryptTo(ct, pt, seed []byte)
	Pack([]byte)
	Unpack([]byte)
	UnpackMLKEM([]byte) error
}

type privateKey interface {
	DecryptTo(pt, ct []byte)
	Pack([]byte)
	Unpack([]byte)
}

type scheme struct {
	name               string
	keySeedSize        int
	encryptionSeedSize int
	publicKeySize      int
	privateKeySize     int
	ciphertextSize     int
	plaintextSize      int
	generateKey        func(io.Reader) (publicKey, privateKey, error)
	fromSeed           func([]byte) (publicKey, privateKey)
	fromMLKEMSeed      func([]byte) (publicKey, privateKey)
	newPublicKey       func() publicKey
	newPrivateKey      func() privateKey
	equalPrivate       func(privateKey, privateKey) bool
}

var schemes = []scheme{
	{
		name:               "kyber512",
		keySeedSize:        kyber512.KeySeedSize,
		encryptionSeedSize: kyber512.EncryptionSeedSize,
		publicKeySize:      kyber512.PublicKeySize,
		privateKeySize:     kyber512.PrivateKeySize,
		ciphertextSize:     kyber512.CiphertextSize,
		plaintextSize:      kyber512.PlaintextSize,
		generateKey: func(r io.Reader) (publicKey, privateKey, error) {
			pk, sk, err := kyber512.GenerateKey(r)
			return pk, sk, err
		},
		fromSeed: func(seed []byte) (publicKey, privateKey) {
			pk, sk := kyber512.NewKeyFromSeed(seed)
			return pk, sk
		},
		fromMLKEMSeed: func(seed []byte) (publicKey, privateKey) {
			pk, sk := kyber512.NewKeyFromSeedMLKEM(seed)
			return pk, sk
		},
		newPublicKey:  func() publicKey { return new(kyber512.PublicKey) },
		newPrivateKey: func() privateKey { return new(kyber512.PrivateKey) },
		equalPrivate: func(a, b privateKey) bool {
			return a.(*kyber512.PrivateKey).Equal(b.(*kyber512.PrivateKey))
		},
	},
	{
		name:               "kyber768",
		keySeedSize:        kyber768.KeySeedSize,
		encryptionSeedSize: kyber768.EncryptionSeedSize,
		publicKeySize:      kyber768.PublicKeySize,
		privateKeySize:     kyber768.PrivateKeySize,
		ciphertextSize:     kyber768.CiphertextSize,
		plaintextSize:      kyber768.PlaintextSize,
		generateKey: func(r io.Reader) (publicKey, privateKey, error) {
			pk, sk, err := kyber768.GenerateKey(r)
			return pk, sk, err
		},
		fromSeed: func(seed []byte) (publicKey, privateKey) {
			pk, sk := kyber768.NewKeyFromSeed(seed)
			return pk, sk
		},
		fromMLKEMSeed: func(seed []byte) (publicKey, privateKey) {
			pk, sk := kyber768.NewKeyFromSeedMLKEM(seed)
			return pk, sk
		},
		newPublicKey:  func() publicKey { return new(kyber768.PublicKey) },
		newPrivateKey: func() privateKey { return new(kyber768.PrivateKey) },
		equalPrivate: func(a, b privateKey) bool {
			return a.(*kyber768.PrivateKey).Equal(b.(*kyber768.PrivateKey))
		},
	},
	{
		name:               "kyber1024",
		keySeedSize:        kyber1024.KeySeedSize,
		encryptionSeedSize: kyber1024.EncryptionSeedSize,
		publicKeySize:      kyber1024.PublicKeySize,
		privateKeySize:     kyber1024.PrivateKeySize,
		ciphertextSize:     kyber1024.CiphertextSize,
		plaintextSize:      kyber1024.PlaintextSize,
		generateKey: func(r io.Reader) (publicKey, privateKey, error) {
			pk, sk, err := kyber1024.GenerateKey(r)
			return pk, sk, err
		},
		fromSeed: func(seed []byte) (publicKey, privateKey) {
			pk, sk := kyber1024.NewKeyFromSeed(seed)
			return pk, sk
		},
		fromMLKEMSeed: func(seed []byte) (publicKey, privateKey) {
			pk, sk := kyber1024.NewKeyFromSeedMLKEM(seed)
			return pk, sk
		},
		newPublicKey:  func() publicKey { return new(kyber1024.PublicKey) },
		newPrivateKey: func() privateKey { return new(kyber1024.PrivateKey) },
		equalPrivate: func(a, b privateKey) bool {
			return a.(*kyber1024.PrivateKey).Equal(b.(*kyber1024.PrivateKey))
		},
	},
}

func TestGenerateKey(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			pk, sk, err := s.generateKey(nil)
			if err != nil {
				t.Fatalf("GenerateKey(nil): %v", err)
			}
			if pk == nil || sk == nil {
				t.Fatal("GenerateKey(nil) returned a nil key")
			}

			if _, _, err := s.generateKey(failingReader{}); err == nil {
				t.Fatal("GenerateKey accepted a reader that returns an error")
			}
		})
	}
}

func TestSeededKeyGeneration(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			seed := testBytes(s.keySeedSize, 0x31)
			pk1, sk1 := s.fromSeed(seed)
			pk2, sk2 := s.fromSeed(seed)
			if !bytes.Equal(packPublic(pk1, s.publicKeySize), packPublic(pk2, s.publicKeySize)) {
				t.Fatal("NewKeyFromSeed did not generate a deterministic public key")
			}
			if !s.equalPrivate(sk1, sk2) {
				t.Fatal("NewKeyFromSeed did not generate a deterministic private key")
			}

			mlkemPK, mlkemSK := s.fromMLKEMSeed(seed)
			if bytes.Equal(packPublic(pk1, s.publicKeySize), packPublic(mlkemPK, s.publicKeySize)) {
				t.Fatal("NewKeyFromSeedMLKEM did not apply domain separation to the public key")
			}
			if s.equalPrivate(sk1, mlkemSK) {
				t.Fatal("NewKeyFromSeedMLKEM did not apply domain separation to the private key")
			}
		})
	}
}

func TestEncryptionAndKeySerialization(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			pk, sk := s.fromSeed(testBytes(s.keySeedSize, 0x42))
			plaintext := testBytes(s.plaintextSize, 0x17)
			encryptionSeed := testBytes(s.encryptionSeedSize, 0x63)
			ciphertext := make([]byte, s.ciphertextSize)
			pk.EncryptTo(ciphertext, plaintext, encryptionSeed)

			recovered := make([]byte, s.plaintextSize)
			sk.DecryptTo(recovered, ciphertext)
			if !bytes.Equal(recovered, plaintext) {
				t.Fatal("EncryptTo/DecryptTo round trip changed the plaintext")
			}

			publicKeyBytes := packPublic(pk, s.publicKeySize)
			privateKeyBytes := packPrivate(sk, s.privateKeySize)
			decodedPK := s.newPublicKey()
			decodedPK.Unpack(publicKeyBytes)
			decodedSK := s.newPrivateKey()
			decodedSK.Unpack(privateKeyBytes)

			if !bytes.Equal(publicKeyBytes, packPublic(decodedPK, s.publicKeySize)) {
				t.Fatal("public key Pack/Unpack round trip changed the key")
			}
			if !bytes.Equal(privateKeyBytes, packPrivate(decodedSK, s.privateKeySize)) {
				t.Fatal("private key Pack/Unpack round trip changed the key")
			}

			decodedPK.EncryptTo(ciphertext, plaintext, encryptionSeed)
			decodedSK.DecryptTo(recovered, ciphertext)
			if !bytes.Equal(recovered, plaintext) {
				t.Fatal("unpacked keys could not encrypt and decrypt")
			}
		})
	}
}

func TestUnpackMLKEM(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			pk, _ := s.fromMLKEMSeed(testBytes(s.keySeedSize, 0x73))
			encoded := packPublic(pk, s.publicKeySize)
			decoded := s.newPublicKey()
			if err := decoded.UnpackMLKEM(encoded); err != nil {
				t.Fatalf("UnpackMLKEM rejected a valid key: %v", err)
			}
			if !bytes.Equal(encoded, packPublic(decoded, s.publicKeySize)) {
				t.Fatal("UnpackMLKEM changed the public key")
			}

			if err := s.newPublicKey().UnpackMLKEM(encoded[:len(encoded)-1]); err == nil {
				t.Fatal("UnpackMLKEM accepted a key with the wrong length")
			}
			if err := s.newPublicKey().UnpackMLKEM(bytes.Repeat([]byte{0xff}, s.publicKeySize)); err == nil {
				t.Fatal("UnpackMLKEM accepted a non-normalized public key")
			}
		})
	}
}

func TestInvalidLengthsPanic(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			seed := testBytes(s.keySeedSize, 0x19)
			pk, sk := s.fromSeed(seed)
			plaintext := testBytes(s.plaintextSize, 0x27)
			encryptionSeed := testBytes(s.encryptionSeedSize, 0x35)
			ciphertext := make([]byte, s.ciphertextSize)

			assertPanics(t, func() { s.fromSeed(seed[:len(seed)-1]) })
			assertPanics(t, func() { s.fromMLKEMSeed(seed[:len(seed)-1]) })
			assertPanics(t, func() { pk.EncryptTo(ciphertext, plaintext[:len(plaintext)-1], encryptionSeed) })
			assertPanics(t, func() { pk.EncryptTo(ciphertext[:len(ciphertext)-1], plaintext, encryptionSeed) })
			assertPanics(t, func() { pk.EncryptTo(ciphertext, plaintext, encryptionSeed[:len(encryptionSeed)-1]) })
			assertPanics(t, func() { sk.DecryptTo(plaintext[:len(plaintext)-1], ciphertext) })
			assertPanics(t, func() { sk.DecryptTo(plaintext, ciphertext[:len(ciphertext)-1]) })
			assertPanics(t, func() { pk.Pack(make([]byte, s.publicKeySize-1)) })
			assertPanics(t, func() { sk.Pack(make([]byte, s.privateKeySize-1)) })
			assertPanics(t, func() { s.newPublicKey().Unpack(make([]byte, s.publicKeySize-1)) })
			assertPanics(t, func() { s.newPrivateKey().Unpack(make([]byte, s.privateKeySize-1)) })
		})
	}
}

func packPublic(pk publicKey, size int) []byte {
	encoded := make([]byte, size)
	pk.Pack(encoded)
	return encoded
}

func packPrivate(sk privateKey, size int) []byte {
	encoded := make([]byte, size)
	sk.Pack(encoded)
	return encoded
}

func testBytes(size int, start byte) []byte {
	result := make([]byte, size)
	for i := range result {
		result[i] = start + byte(i)
	}
	return result
}

func assertPanics(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected function to panic")
		}
	}()
	fn()
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}
