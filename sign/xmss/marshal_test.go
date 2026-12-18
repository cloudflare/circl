package xmss

import (
	"bytes"
	"testing"
)

func testKeyPair(t *testing.T) (*PublicKey, *PrivateKey) {
	t.Helper()
	skSeed := bytes.Repeat([]byte{0x11}, std.n)
	skPrf := bytes.Repeat([]byte{0x22}, std.n)
	pubSeed := bytes.Repeat([]byte{0x33}, std.n)
	pk, sk := GenerateKeyFromSeeds(skSeed, skPrf, pubSeed)
	return pk, sk
}

func TestPublicKeyMarshalRoundTrip(t *testing.T) {
	pk, _ := testKeyPair(t)

	enc, err := pk.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if len(enc) != 4+2*std.n {
		t.Fatalf("encoded length = %d, want %d", len(enc), 4+2*std.n)
	}
	// oid prefix must be XMSS-SHA2_10_256 = 0x00000001.
	if enc[0] != 0 || enc[1] != 0 || enc[2] != 0 || enc[3] != 1 {
		t.Fatalf("oid prefix = % x, want 00 00 00 01", enc[:4])
	}

	got, err := ParsePublicKey(enc)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if !bytes.Equal(got.Root, pk.Root) || !bytes.Equal(got.PubSeed, pk.PubSeed) {
		t.Fatalf("round trip mismatch")
	}

	// A parsed key must verify a real signature (end-to-end sanity).
	sig, err := testKeyPair2Sign(t)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !Verify(got, []byte("hello xmss"), sig) {
		t.Fatalf("signature failed to verify under round-tripped public key")
	}
}

func testKeyPair2Sign(t *testing.T) ([]byte, error) {
	t.Helper()
	_, sk := testKeyPair(t)
	return sk.Sign([]byte("hello xmss"))
}

func TestParsePublicKeyRejectsMalformed(t *testing.T) {
	pk, _ := testKeyPair(t)
	good, _ := pk.MarshalBinary()

	cases := map[string][]byte{
		"empty":          {},
		"short oid":      {0, 0, 1},
		"unknown oid":    append([]byte{0xff, 0xff, 0xff, 0xff}, good[4:]...),
		"truncated body": good[:len(good)-1],
		"overlong":       append(append([]byte(nil), good...), 0x00),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			// Must return an error, never panic (slice-bounds safety on untrusted input).
			got, err := ParsePublicKey(in)
			if err == nil {
				t.Fatalf("expected error for %s, got key %+v", name, got)
			}
		})
	}
}
