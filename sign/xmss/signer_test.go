package xmss

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func testKey(t *testing.T) (*PublicKey, *PrivateKey) {
	t.Helper()
	p := paramTable[XMSS_SHA2_10_256]
	n := p.n
	skSeed := make([]byte, n)
	skPrf := make([]byte, n)
	pubSeed := make([]byte, n)
	for i := 0; i < n; i++ {
		skSeed[i] = byte(i)
		skPrf[i] = byte(0x20 + i)
		pubSeed[i] = byte(0x40 + i)
	}
	return generateKeyFromSeeds(p, skSeed, skPrf, pubSeed)
}

func TestSignerMT(t *testing.T) {
	id := XMSSMT_SHA2_20_2_256
	p := mtParamTable[id]
	n := p.n
	skSeed := make([]byte, n)
	skPrf := make([]byte, n)
	pubSeed := make([]byte, n)
	for i := 0; i < n; i++ {
		skSeed[i] = byte(i)
		skPrf[i] = byte(0x20 + i)
		pubSeed[i] = byte(0x40 + i)
	}
	pk, sk, err := GenerateKeyMTFromSeeds(id, skSeed, skPrf, pubSeed)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	store := NewMemoryStore(0, uint64(1)<<uint(p.height))
	signer := NewSignerMT(sk, store)

	seen := map[string]bool{}
	for _, m := range [][]byte{[]byte("a"), []byte("b"), []byte("c")} {
		sig, err := signer.Sign(m)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		if !VerifyMT(pk, m, sig) {
			t.Fatalf("verify failed for %q", m)
		}
		ib := p.indexBytes()
		idx := string(sig[:ib])
		if seen[idx] {
			t.Fatalf("index reuse: %x", sig[:ib])
		}
		seen[idx] = true
	}
}

func TestSignerMemoryStore(t *testing.T) {
	pk, sk := testKey(t)
	store := NewMemoryStore(0, 1<<uint(sk.p.height))
	signer := NewSigner(sk, store)

	msgs := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
	seen := map[string]bool{}
	for _, m := range msgs {
		sig, err := signer.Sign(m)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		if !Verify(pk, m, sig) {
			t.Fatalf("signature did not verify for %q", m)
		}
		// Each signature must use a distinct leaf index (first 4 bytes).
		idx := string(sig[:4])
		if seen[idx] {
			t.Fatalf("index reuse detected: %x", sig[:4])
		}
		seen[idx] = true
	}
}

func TestSignerIndexMatchesStore(t *testing.T) {
	pk, sk := testKey(t)
	store := NewMemoryStore(5, 1<<uint(sk.p.height)) // start at 5
	signer := NewSigner(sk, store)
	sig, err := signer.Sign([]byte("hello"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	// Index in the signature must be exactly the reserved 5.
	wantIdx := []byte{0, 0, 0, 5}
	if !bytes.Equal(sig[:4], wantIdx) {
		t.Fatalf("index = %x, want %x", sig[:4], wantIdx)
	}
	if !Verify(pk, []byte("hello"), sig) {
		t.Fatal("verify failed")
	}
}

func TestFileStoreDurableAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.idx")
	limit := uint64(1) << 10

	// First session: reserve two indices.
	fs1, err := OpenFileStore(path, limit)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	i0, _ := fs1.ReserveNext()
	i1, _ := fs1.ReserveNext()
	if i0 != 0 || i1 != 1 {
		t.Fatalf("got %d,%d want 0,1", i0, i1)
	}

	// Simulate a crash: drop fs1 and reopen from disk. The next index must be
	// strictly greater than any already handed out (no reuse).
	fs2, err := OpenFileStore(path, limit)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	i2, _ := fs2.ReserveNext()
	if i2 != 2 {
		t.Fatalf("after reopen got %d, want 2 (index reuse would be a security bug)", i2)
	}

	// The persisted file must hold the advanced counter (3).
	data, _ := os.ReadFile(path) //nolint:gosec // G304: test temp path
	if string(trimSpace(data)) != "3" {
		t.Fatalf("persisted %q, want \"3\"", string(data))
	}
}

func TestFileStoreSignerReuseSafety(t *testing.T) {
	pk, sk := testKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "key.idx")
	limit := uint64(1) << uint(sk.p.height)

	fs1, _ := OpenFileStore(path, limit)
	s1 := NewSigner(sk, fs1)
	sigA, err := s1.Sign([]byte("A"))
	if err != nil {
		t.Fatalf("sign A: %v", err)
	}

	// "Crash" and reopen the store; a fresh signer must not reuse index 0.
	fs2, _ := OpenFileStore(path, limit)
	s2 := NewSigner(sk, fs2)
	sigB, err := s2.Sign([]byte("B"))
	if err != nil {
		t.Fatalf("sign B: %v", err)
	}
	if bytes.Equal(sigA[:4], sigB[:4]) {
		t.Fatalf("index reuse across reopen: both %x", sigA[:4])
	}
	if !Verify(pk, []byte("A"), sigA) || !Verify(pk, []byte("B"), sigB) {
		t.Fatal("verify failed")
	}
}

func TestPrivateKeyMarshalRoundTrip(t *testing.T) {
	pk, sk := testKey(t)
	sk.idx = 7
	blob, err := sk.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	sk2, err := ParsePrivateKey(blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if sk2.idx != 7 {
		t.Fatalf("idx = %d, want 7", sk2.idx)
	}
	// A signature from the reloaded key must verify under the original pk.
	sig, err := sk2.signAt(7, []byte("reloaded"))
	if err != nil {
		t.Fatalf("signAt: %v", err)
	}
	if !Verify(pk, []byte("reloaded"), sig) {
		t.Fatal("reloaded key signature did not verify")
	}
}

func TestParsePrivateKeyRejectsMalformed(t *testing.T) {
	_, sk := testKey(t)
	good, _ := sk.MarshalBinary()
	cases := map[string][]byte{
		"empty":     {},
		"short":     good[:7],
		"truncated": good[:len(good)-1],
		"overlong":  append(append([]byte(nil), good...), 0),
	}
	for name, data := range cases {
		if _, err := ParsePrivateKey(data); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
	bad := append([]byte(nil), good...)
	bad[0], bad[1], bad[2], bad[3] = 0xff, 0xff, 0xff, 0xff // unknown oid
	if _, err := ParsePrivateKey(bad); err == nil {
		t.Error("unknown oid: expected error, got nil")
	}
}
