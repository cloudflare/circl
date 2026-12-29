package xmss

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
)

func TestGenerateKeySignVerify(t *testing.T) {
	pk, sk, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(pk.Root) != std.n || len(pk.PubSeed) != std.n {
		t.Fatalf("public key field sizes wrong")
	}

	msg := []byte("the quick brown fox")
	sig, err := sk.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !Verify(pk, msg, sig) {
		t.Fatalf("freshly generated key failed to verify its own signature")
	}
	// Wrong message must not verify.
	if Verify(pk, []byte("tampered"), sig) {
		t.Fatalf("verification accepted a signature over a different message")
	}
	// Round-trips through the wire encoding too.
	enc, err := pk.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	pk2, err := ParsePublicKey(enc)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if !Verify(pk2, msg, sig) {
		t.Fatalf("verify failed under parsed generated public key")
	}
}

func TestGenerateKeyIsRandom(t *testing.T) {
	pk1, _, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk2, _, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pk1.Root, pk2.Root) {
		t.Fatalf("two GenerateKey calls produced identical roots")
	}
}

// shortReader yields fewer bytes than requested, to exercise the error path.
type shortReader struct{ n int }

func (r *shortReader) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, io.EOF // io.ReadFull turns a partial fill into ErrUnexpectedEOF
	}
	k := len(p)
	if k > r.n {
		k = r.n
	}
	r.n -= k
	return k, nil
}

func TestGenerateKeyRNGError(t *testing.T) {
	_, _, err := GenerateKey(&shortReader{n: 3*std.n - 1})
	if err == nil {
		t.Fatalf("expected error when RNG is short, got nil")
	}
}
