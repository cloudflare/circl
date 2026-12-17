package partiallyblindrsa

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"sync"
	"testing"

	"github.com/cloudflare/circl/blindsign/blindrsa/internal/keys"
)

const (
	pbrsaTestVectorOutEnvironmentKey = "PBRSA_TEST_VECTORS_OUT"
	pbrsaTestVectorInEnvironmentKey  = "PBRSA_TEST_VECTORS_IN"
)

func loadStrongRSAKey() *rsa.PrivateKey {
	// https://gist.github.com/chris-wood/b77536febb25a5a11af428afff77820a
	pEnc := "dcd90af1be463632c0d5ea555256a20605af3db667475e190e3af12a34a3324c46a3094062c59fb4b249e0ee6afba8bee14e0276d126c99f4784b23009bf6168ff628ac1486e5ae8e23ce4d362889de4df63109cbd90ef93db5ae64372bfe1c55f832766f21e94ea3322eb2182f10a891546536ba907ad74b8d72469bea396f3"
	qEnc := "f8ba5c89bd068f57234a3cf54a1c89d5b4cd0194f2633ca7c60b91a795a56fa8c8686c0e37b1c4498b851e3420d08bea29f71d195cfbd3671c6ddc49cf4c1db5b478231ea9d91377ffa98fe95685fca20ba4623212b2f2def4da5b281ed0100b651f6db32112e4017d831c0da668768afa7141d45bbc279f1e0f8735d74395b3"
	NEnc := "d6930820f71fe517bf3259d14d40209b02a5c0d3d61991c731dd7da39f8d69821552e2318d6c9ad897e603887a476ea3162c1205da9ac96f02edf31df049bd55f142134c17d4382a0e78e275345f165fbe8e49cdca6cf5c726c599dd39e09e75e0f330a33121e73976e4facba9cfa001c28b7c96f8134f9981db6750b43a41710f51da4240fe03106c12acb1e7bb53d75ec7256da3fddd0718b89c365410fce61bc7c99b115fb4c3c318081fa7e1b65a37774e8e50c96e8ce2b2cc6b3b367982366a2bf9924c4bafdb3ff5e722258ab705c76d43e5f1f121b984814e98ea2b2b8725cd9bc905c0bc3d75c2a8db70a7153213c39ae371b2b5dc1dafcb19d6fae9"
	eEnc := "010001"
	dEnc := "4e21356983722aa1adedb084a483401c1127b781aac89eab103e1cfc52215494981d18dd8028566d9d499469c25476358de23821c78a6ae43005e26b394e3051b5ca206aa9968d68cae23b5affd9cbb4cb16d64ac7754b3cdba241b72ad6ddfc000facdb0f0dd03abd4efcfee1730748fcc47b7621182ef8af2eeb7c985349f62ce96ab373d2689baeaea0e28ea7d45f2d605451920ca4ea1f0c08b0f1f6711eaa4b7cca66d58a6b916f9985480f90aca97210685ac7b12d2ec3e30a1c7b97b65a18d38a93189258aa346bf2bc572cd7e7359605c20221b8909d599ed9d38164c9c4abf396f897b9993c1e805e574d704649985b600fa0ced8e5427071d7049d"

	p := new(big.Int).SetBytes(mustDecodeHex(pEnc))
	q := new(big.Int).SetBytes(mustDecodeHex(qEnc))
	N := new(big.Int).SetBytes(mustDecodeHex(NEnc))
	e := new(big.Int).SetBytes(mustDecodeHex(eEnc))
	d := new(big.Int).SetBytes(mustDecodeHex(dEnc))

	primes := make([]*big.Int, 2)
	primes[0] = p
	primes[1] = q

	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: N,
			E: int(e.Int64()),
		},
		D:      d,
		Primes: primes,
	}

	return key
}

func runPBRSA(signer Signer, verifier Verifier, message, metadata []byte, random io.Reader) ([]byte, error) {
	blindedMsg, state, err := verifier.Blind(random, message, metadata)
	if err != nil {
		return nil, err
	}

	kLen := (signer.sk.Pk.N.BitLen() + 7) / 8
	if len(blindedMsg) != kLen {
		return nil, fmt.Errorf("Protocol message (blind message) length mismatch, expected %d, got %d", kLen, len(blindedMsg))
	}

	blindedSig, err := signer.BlindSign(blindedMsg, metadata)
	if err != nil {
		return nil, err
	}

	if len(blindedSig) != kLen {
		return nil, fmt.Errorf("Protocol message (blind signature) length mismatch, expected %d, got %d", kLen, len(blindedMsg))
	}

	sig, err := state.Finalize(blindedSig)
	if err != nil {
		return nil, err
	}

	err = verifier.Verify(message, metadata, sig)
	if err != nil {
		return nil, err
	}

	return sig, nil
}

func mustDecodeHex(h string) []byte {
	b, err := hex.DecodeString(h)
	if err != nil {
		panic(err)
	}
	return b
}

func TestPBRSARoundTrip(t *testing.T) {
	message := []byte("hello world")
	metadata := []byte("metadata")
	key := loadStrongRSAKey()

	hash := crypto.SHA384
	verifier := NewVerifier(&key.PublicKey, hash)
	signer, err := NewSigner(key, hash)
	if err != nil {
		t.Fatal(err)
	}

	sig, err := runPBRSA(signer, verifier, message, metadata, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if sig == nil {
		t.Fatal("nil signature output")
	}
}

func TestVerifierHashNotShared(t *testing.T) {
	key := loadStrongRSAKey()
	verifier := NewVerifier(&key.PublicKey, crypto.SHA384)

	// Hash must not hand out an instance the Verifier itself writes to, since
	// two holders would then share one digest state.
	first := verifier.Hash()
	first.Write([]byte("absorbed by the first instance"))
	second := verifier.Hash()
	if bytes.Equal(first.Sum(nil), second.Sum(nil)) {
		t.Fatal("Hash returned the same hash instance twice")
	}
}

func TestPBRSAConcurrentBlind(t *testing.T) {
	message := []byte("hello world")
	metadata := []byte("metadata")
	key := loadStrongRSAKey()

	// One Verifier is parameterized only by the Signer public key and the hash
	// function, so callers share it across requests. Blinding writes to a hash,
	// and doing so on a per-Verifier instance raced between these goroutines.
	verifier := NewVerifier(&key.PublicKey, crypto.SHA384)
	signer, err := NewSigner(key, crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}

	errs := make([]error, 4)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_, runErr := runPBRSA(signer, verifier, message, metadata, rand.Reader)
				if runErr != nil {
					errs[i] = runErr
					return
				}
			}
		}(i)
	}
	wg.Wait()

	for i, runErr := range errs {
		if runErr != nil {
			t.Errorf("goroutine %d: %v", i, runErr)
		}
	}
}

type encodedPBRSATestVector struct {
	Message   string `json:"msg"`
	Info      string `json:"info"`
	P         string `json:"p"`
	Q         string `json:"q"`
	D         string `json:"d"`
	E         string `json:"e"`
	N         string `json:"N"`
	Eprime    string `json:"eprime"`
	Blind     string `json:"blind"`
	Salt      string `json:"salt"`
	Request   string `json:"blinded_msg"`
	Response  string `json:"blinded_sig"`
	Signature string `json:"sig"`
}

type rawPBRSATestVector struct {
	privateKey *rsa.PrivateKey
	message    []byte
	info       []byte
	infoKey    []byte
	blind      []byte
	salt       []byte
	request    []byte
	response   []byte
	signature  []byte
}

func mustHex(d []byte) string {
	return hex.EncodeToString(d)
}

func (tv rawPBRSATestVector) MarshalJSON() ([]byte, error) {
	pEnc := mustHex(tv.privateKey.Primes[0].Bytes())
	qEnc := mustHex(tv.privateKey.Primes[1].Bytes())
	nEnc := mustHex(tv.privateKey.N.Bytes())
	e := new(big.Int).SetInt64(int64(tv.privateKey.PublicKey.E))
	eEnc := mustHex(e.Bytes())
	dEnc := mustHex(tv.privateKey.D.Bytes())
	ePrimeEnc := mustHex(tv.infoKey)
	return json.Marshal(encodedPBRSATestVector{
		P:         pEnc,
		Q:         qEnc,
		D:         dEnc,
		E:         eEnc,
		N:         nEnc,
		Eprime:    ePrimeEnc,
		Message:   mustHex(tv.message),
		Info:      mustHex(tv.info),
		Blind:     mustHex(tv.blind),
		Salt:      mustHex(tv.salt),
		Request:   mustHex(tv.request),
		Response:  mustHex(tv.response),
		Signature: mustHex(tv.signature),
	})
}

func generatePBRSATestVector(t *testing.T, msg, metadata []byte) rawPBRSATestVector {
	key := loadStrongRSAKey()

	hash := crypto.SHA384
	verifier := NewVerifier(&key.PublicKey, hash)
	signer, err := NewSigner(key, hash)
	if err != nil {
		t.Fatal(err)
	}

	publicKey := keys.NewBigPublicKey(&key.PublicKey)
	metadataKey, err := derivePublicKey(hash, publicKey, metadata)
	if err != nil {
		t.Fatal(err)
	}

	blindedMsg, state, err := verifier.Blind(rand.Reader, msg, metadata)
	if err != nil {
		t.Fatal(err)
	}

	blindedSig, err := signer.BlindSign(blindedMsg, metadata)
	if err != nil {
		t.Fatal(err)
	}

	sig, err := state.Finalize(blindedSig)
	if err != nil {
		t.Fatal(err)
	}

	err = verifier.Verify(msg, metadata, sig)
	if err != nil {
		t.Fatal(err)
	}

	return rawPBRSATestVector{
		message:    msg,
		info:       metadata,
		privateKey: key,
		infoKey:    metadataKey.Marshal(),
		salt:       state.CopySalt(),
		blind:      state.CopyBlind(),
		request:    blindedMsg,
		response:   blindedSig,
		signature:  sig,
	}
}

func verifyTestVector(t *testing.T, vector rawPBRSATestVector) {
	key := loadStrongRSAKey()

	key.PublicKey.N = vector.privateKey.N
	key.PublicKey.E = vector.privateKey.E
	key.D = vector.privateKey.D
	key.Primes[0] = vector.privateKey.Primes[0]
	key.Primes[1] = vector.privateKey.Primes[1]
	key.Precomputed.Dp = nil // Remove precomputed CRT values

	hash := crypto.SHA384
	signer, err := NewSigner(key, hash)
	if err != nil {
		t.Fatal(err)
	}
	verifier := NewVerifier(&key.PublicKey, crypto.SHA384)

	r := new(big.Int).SetBytes(vector.blind)
	rInv := new(big.Int).ModInverse(r, key.N)
	if r == nil {
		t.Fatal("Failed to compute blind inverse")
	}

	blindedMsg, state, err := verifier.FixedBlind(vector.message, vector.info, vector.salt, r.Bytes(), rInv.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	blindSig, err := signer.BlindSign(blindedMsg, vector.info)
	if err != nil {
		t.Fatal(err)
	}

	sig, err := state.Finalize(blindSig)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(sig, vector.signature) {
		t.Errorf("Signature mismatch: expected %x, got %x", sig, vector.signature)
	}
}

func TestPBRSAGenerateTestVector(t *testing.T) {
	testCases := []struct {
		msg      []byte
		metadata []byte
	}{
		{
			[]byte("hello world"),
			[]byte("metadata"),
		},
		{
			[]byte("hello world"),
			[]byte(""),
		},
		{
			[]byte(""),
			[]byte("metadata"),
		},
		{
			[]byte(""),
			[]byte(""),
		},
	}

	vectors := []rawPBRSATestVector{}
	for _, testCase := range testCases {
		vectors = append(vectors, generatePBRSATestVector(t, testCase.msg, testCase.metadata))
	}

	for _, vector := range vectors {
		verifyTestVector(t, vector)
	}

	// Encode the test vectors
	encoded, err := json.Marshal(vectors)
	if err != nil {
		t.Fatalf("Error producing test vectors: %v", err)
	}

	var outputFile string
	if outputFile = os.Getenv(pbrsaTestVectorOutEnvironmentKey); len(outputFile) > 0 {
		err := os.WriteFile(outputFile, encoded, 0o600) //#nosec G703 -- output path is a test-controlled env var
		if err != nil {
			t.Fatalf("Error writing test vectors: %v", err)
		}
	}
}

func TestNonCanonicalSignatureRejection(t *testing.T) {
	message := []byte("hello world")
	metadata := []byte("metadata")
	key := loadStrongRSAKey()

	hash := crypto.SHA384
	verifier := NewVerifier(&key.PublicKey, hash)
	signer, err := NewSigner(key, hash)
	if err != nil {
		t.Fatal(err)
	}

	sig, err := runPBRSA(signer, verifier, message, metadata, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Compute a non-canonical signature representative: s + N
	s := new(big.Int).SetBytes(sig)
	s.Add(s, key.N)

	kLen := (key.N.BitLen() + 7) / 8
	if s.BitLen() > kLen*8 {
		// s + N overflows the fixed-width encoding, skip this test
		return
	}

	sigPlusN := make([]byte, kLen)
	s.FillBytes(sigPlusN)

	if verifier.Verify(message, metadata, sigPlusN) == nil {
		t.Fatal("expected verification to fail for non-canonical signature s+N")
	}
}

func TestBlindSignRejectsModulus(t *testing.T) {
	key := loadStrongRSAKey()
	signer, err := NewSigner(key, crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}

	// RFC 8017, Section 5.2.1: RSASP1 requires 0 <= m < n, so a blinded
	// message equal to the modulus must be rejected before signing.
	kLen := (key.N.BitLen() + 7) / 8
	blindedMsg := make([]byte, kLen)
	key.N.FillBytes(blindedMsg)

	_, err = signer.BlindSign(blindedMsg, []byte("metadata"))
	if !errors.Is(err, ErrInvalidMessageLength) {
		t.Fatalf("expected ErrInvalidMessageLength, got %v", err)
	}
}

func TestInvalidPublicKeyRejection(t *testing.T) {
	oversizedN := new(big.Int).Lsh(big.NewInt(1), 195599)
	oversizedN.SetBit(oversizedN, 0, 1)
	testCases := []struct {
		name string
		key  *rsa.PublicKey
	}{
		{"nil key", nil},
		{"nil modulus", &rsa.PublicKey{E: 65537}},
		{"zero modulus", &rsa.PublicKey{N: new(big.Int), E: 65537}},
		{"negative modulus", &rsa.PublicKey{N: big.NewInt(-1), E: 65537}},
		{"tiny modulus", &rsa.PublicKey{N: big.NewInt(1), E: 65537}},
		{"oversized modulus", &rsa.PublicKey{N: oversizedN, E: 65537}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			verifier := NewVerifier(testCase.key, crypto.SHA384)
			operations := []struct {
				name string
				run  func() error
			}{
				{"Blind", func() error {
					_, _, err := verifier.Blind(rand.Reader, nil, nil)
					return err
				}},
				{"FixedBlind", func() error {
					_, _, err := verifier.FixedBlind(nil, nil, nil, nil, nil)
					return err
				}},
				{"Verify", func() error { return verifier.Verify(nil, nil, nil) }},
			}

			for _, operation := range operations {
				t.Run(operation.name, func(t *testing.T) {
					if err := operation.run(); !errors.Is(err, ErrInvalidPublicKey) {
						t.Fatalf("expected ErrInvalidPublicKey, got %v", err)
					}
				})
			}
		})
	}
}

func BenchmarkPBRSA(b *testing.B) {
	message := []byte("hello world")
	metadata := []byte("good doggo")
	key := loadStrongRSAKey()

	hash := crypto.SHA384
	verifier := NewVerifier(&key.PublicKey, hash)
	signer, err := NewSigner(key, hash)
	if err != nil {
		b.Fatal(err)
	}

	var blindedMsg []byte
	var state VerifierState
	b.Run("Blind", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			blindedMsg, state, err = verifier.Blind(rand.Reader, message, metadata)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	var blindedSig []byte
	b.Run("BlindSign", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			blindedSig, err = signer.BlindSign(blindedMsg, metadata)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	var sig []byte
	b.Run("Finalize", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			sig, err = state.Finalize(blindedSig)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	err = verifier.Verify(message, metadata, sig)
	if err != nil {
		b.Fatal(err)
	}
}

// seqReader is a deterministic io.Reader: it emits an incrementing byte
// sequence, so two fresh instances produce identical streams.
type seqReader struct{ next byte }

func (r *seqReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.next
		r.next++
	}
	return len(p), nil
}

// TestBlindUsesSuppliedReader pins Blind to its caller supplied source of
// randomness: two calls with identical deterministic readers must produce
// identical blinded messages. It fails if any part of Blind (for example
// the salt) draws from crypto/rand instead of the supplied reader.
func TestBlindUsesSuppliedReader(t *testing.T) {
	key := loadStrongRSAKey()
	verifier := NewVerifier(&key.PublicKey, crypto.SHA384)
	message := []byte("hello world")
	metadata := []byte("metadata")

	blinded1, _, err := verifier.Blind(&seqReader{}, message, metadata)
	if err != nil {
		t.Fatal(err)
	}
	blinded2, _, err := verifier.Blind(&seqReader{}, message, metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(blinded1, blinded2) {
		t.Fatal("Blind with identical deterministic readers produced different blinded messages: some randomness did not come from the supplied reader")
	}
}
