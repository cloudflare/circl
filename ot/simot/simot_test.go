// Reference: https://eprint.iacr.org/2015/267.pdf (1 out of 2 OT case)
// Sender has 2 messages m0, m1
// Receiver receives mc based on the choice bit c

package simot

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/cloudflare/circl/group"
)

const testSimOTCount = 100

func simOT(myGroup group.Group, sender *Sender, receiver *Receiver, m0, m1 []byte, choice, index int) error {
	// Initialization
	A := sender.InitSender(myGroup, m0, m1, index)

	// Round 1
	// Sender sends A to receiver
	B := receiver.Round1Receiver(myGroup, choice, index, A)

	// Round 2
	// Receiver sends B to sender
	e0, e1 := sender.Round2Sender(B)

	// Round 3
	// Sender sends e0 e1 to receiver
	errDec := receiver.Round3Receiver(e0, e1, receiver.c)
	if errDec != nil {
		return errDec
	}

	return nil
}

func testNegativeSimOT(t *testing.T, myGroup group.Group, choice int) {
	var sender Sender
	var receiver Receiver
	m0 := make([]byte, myGroup.Params().ScalarLength)
	m1 := make([]byte, myGroup.Params().ScalarLength)
	_, errRand := rand.Read(m0)
	if errRand != nil {
		panic(errRand)
	}
	_, errRand = rand.Read(m1)
	if errRand != nil {
		panic(errRand)
	}

	// Initialization
	A := sender.InitSender(myGroup, m0, m1, 0)

	// Round 1
	B := receiver.Round1Receiver(myGroup, choice, 0, A)

	// Round 2
	e0, e1 := sender.Round2Sender(B)
	// Round 3

	// Here we pass in the flipped choice bit, to prove the decryption will fail
	// The receiver will not learn anything about m_{1-c}
	errDec := receiver.Round3Receiver(e0, e1, 1-choice)
	if errDec == nil {
		t.Error("SimOT decryption failed", errDec)
	}

	if choice == 0 {
		equal0 := bytes.Compare(sender.m0, receiver.mc)
		if equal0 == 0 {
			t.Error("Receiver decryption should fail")
		}
		equal1 := bytes.Compare(sender.m1, receiver.mc)
		if equal1 == 0 {
			t.Error("Receiver decryption should fail")
		}
	} else {
		equal0 := bytes.Compare(sender.m0, receiver.mc)
		if equal0 == 0 {
			t.Error("Receiver decryption should fail")
		}
		equal1 := bytes.Compare(sender.m1, receiver.mc)
		if equal1 == 0 {
			t.Error("Receiver decryption should fail")
		}
	}
}

func TestRound2SenderPanicsOnReuse(t *testing.T) {
	var sender Sender
	var receiver0, receiver1 Receiver
	myGroup := group.P256
	m0, m1 := []byte("message zero"), []byte("message one")

	A := sender.InitSender(myGroup, m0, m1, 0)
	B0 := receiver0.Round1Receiver(myGroup, 0, 0, A)
	sender.Round2Sender(B0)
	B1 := receiver1.Round1Receiver(myGroup, 1, 0, A)

	defer func() {
		if recover() == nil {
			t.Fatal("second Round2Sender call did not panic")
		}
	}()
	sender.Round2Sender(B1)
}

// Input: myGroup, the group we operate in
func testSimOT(t *testing.T, myGroup group.Group, choice int) {
	var sender Sender
	var receiver Receiver

	m0 := make([]byte, myGroup.Params().ScalarLength)
	m1 := make([]byte, myGroup.Params().ScalarLength)
	_, errRand := rand.Read(m0)
	if errRand != nil {
		panic(errRand)
	}
	_, errRand = rand.Read(m1)
	if errRand != nil {
		panic(errRand)
	}

	errDec := simOT(myGroup, &sender, &receiver, m0, m1, choice, 0)
	if errDec != nil {
		t.Error("AES GCM Decryption failed")
	}

	if choice == 0 {
		equal0 := bytes.Compare(sender.m0, receiver.mc)
		if equal0 != 0 {
			t.Error("Receiver decryption failed")
		}
	} else {
		equal1 := bytes.Compare(sender.m1, receiver.mc)
		if equal1 != 0 {
			t.Error("Receiver decryption failed")
		}
	}
}

func benchmarSimOT(b *testing.B, myGroup group.Group) {
	var sender Sender
	var receiver Receiver
	m0 := make([]byte, myGroup.Params().ScalarLength)
	m1 := make([]byte, myGroup.Params().ScalarLength)
	_, errRand := rand.Read(m0)
	if errRand != nil {
		panic(errRand)
	}
	_, errRand = rand.Read(m1)
	if errRand != nil {
		panic(errRand)
	}

	for iter := 0; iter < b.N; iter++ {
		errDec := simOT(myGroup, &sender, &receiver, m0, m1, iter%2, 0)
		if errDec != nil {
			b.Error("AES GCM Decryption failed")
		}
	}
}

func benchmarkSimOTRound(b *testing.B, myGroup group.Group) {
	var sender Sender
	var receiver Receiver
	m0 := make([]byte, myGroup.Params().ScalarLength)
	m1 := make([]byte, myGroup.Params().ScalarLength)
	_, errRand := rand.Read(m0)
	if errRand != nil {
		panic(errRand)
	}
	_, errRand = rand.Read(m1)
	if errRand != nil {
		panic(errRand)
	}

	b.Run("Sender-Initialization", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			sender.InitSender(myGroup, m0, m1, 0)
		}
	})

	A := sender.InitSender(myGroup, m0, m1, 0)

	b.Run("Receiver-Round1", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			receiver.Round1Receiver(myGroup, 0, 0, A)
		}
	})

	B := receiver.Round1Receiver(myGroup, 0, 0, A)

	b.Run("Sender-Round2", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			A = sender.InitSender(myGroup, m0, m1, 0)
			B = receiver.Round1Receiver(myGroup, 0, 0, A)
			b.StartTimer()
			sender.Round2Sender(B)
		}
	})

	A = sender.InitSender(myGroup, m0, m1, 0)
	B = receiver.Round1Receiver(myGroup, 0, 0, A)
	e0, e1 := sender.Round2Sender(B)

	b.Run("Receiver-Round3", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			errDec := receiver.Round3Receiver(e0, e1, receiver.c)
			if errDec != nil {
				b.Error("Receiver-Round3 decryption failed")
			}
		}
	})

	errDec := receiver.Round3Receiver(e0, e1, receiver.c)
	if errDec != nil {
		b.Error("Receiver-Round3 decryption failed")
	}

	// Confirm
	equal0 := bytes.Compare(sender.m0, receiver.mc)
	if equal0 != 0 {
		b.Error("Receiver decryption failed")
	}
}

// TestReturns exercises the public accessors (Returnmc, Returne0e1, Returnm0m1).
// The existing tests read the private result fields directly, so these accessors
// had 0% coverage; external consumers of this package can only obtain the
// protocol results through these methods.

func TestReturns(t *testing.T) {
	for _, choice := range []int{0, 1} {
		var sender Sender
		var receiver Receiver
		g := group.P256

		// Messages must be equal length: e0 and e1 are checked for
		// matching lengths in Round3Receiver.
		m0 := []byte("hello, i am message zero")
		m1 := []byte("hello, i am message one ")
		if len(m0) != len(m1) {
			t.Fatal("test inputs must be equal length")
		}

		A := sender.InitSender(g, m0, m1, 0)
		B := receiver.Round1Receiver(g, choice, 0, A)
		e0, e1 := sender.Round2Sender(B)
		errDec := receiver.Round3Receiver(e0, e1, receiver.c)
		if errDec != nil {
			t.Fatal(errDec)
		}

		// Obtain the result the same way an external package would.
		mc := receiver.Returnmc()
		want := m1
		if choice == 0 {
			want = m0
		}
		if !bytes.Equal(mc, want) {
			t.Errorf("choice=%d: Returnmc returned the wrong message", choice)
		}

		gotE0, gotE1 := sender.Returne0e1()
		if !bytes.Equal(gotE0, e0) || !bytes.Equal(gotE1, e1) {
			t.Errorf("choice=%d: Returne0e1 returned values differing from Round2Sender output", choice)
		}

		gotM0, gotM1 := sender.Returnm0m1()
		if !bytes.Equal(gotM0, m0) || !bytes.Equal(gotM1, m1) {
			t.Errorf("choice=%d: Returnm0m1 returned values differing from InitSender input", choice)
		}
	}
}

// TestRound3ReceiverRejectsShortCiphertext truncates e0 so the two ciphertexts
// differ in length, exercising the input validation at the top of
// Round3Receiver. A malicious or buggy sender could send ciphertexts of
// unequal length, which would break the constant-time selection logic
// (subtle.ConstantTimeCopy needs equal-length buffers).
func TestRound3ReceiverRejectsShortCiphertext(t *testing.T) {
	var sender Sender
	var receiver Receiver
	g := group.P256

	m0 := []byte("hello, i am message zero")
	m1 := []byte("hello, i am message one ")

	A := sender.InitSender(g, m0, m1, 0)
	B := receiver.Round1Receiver(g, 0, 0, A)
	e0, e1 := sender.Round2Sender(B)

	// Drop one byte from e0 so that len(e0) != len(e1).
	e0short := e0[:len(e0)-1]
	err := receiver.Round3Receiver(e0short, e1, 0)
	if err == nil || !strings.Contains(err.Error(), "different lengths") {
		t.Fatalf("expected ciphertext-length error, got: %v", err)
	}
}

// TestAESDecGCMRejectsShortCiphertext feeds aesDecGCM a ciphertext shorter
// than the GCM nonce size, exercising the early rejection at the top of
// aesDecGCM.

func TestAESDecGCMRejectsShortCiphertext(t *testing.T) {
	key := make([]byte, keyLength)
	if _, errRand := rand.Read(key); errRand != nil {
		t.Fatal(errRand)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}

	// One byte below the nonce size must be rejected before Open runs.
	short := make([]byte, aesgcm.NonceSize()-1)
	plaintext, err := aesDecGCM(key, short)
	if err == nil {
		t.Fatal("aesDecGCM accepted a ciphertext shorter than the nonce size")
	}
	if !strings.Contains(err.Error(), "ciphertext too short") {
		t.Fatalf("expected \"ciphertext too short\" error, got: %v", err)
	}
	if plaintext != nil {
		t.Fatalf("expected nil plaintext, got %d bytes", len(plaintext))
	}
}

func TestSimOT(t *testing.T) {
	t.Run("SimOT", func(t *testing.T) {
		for i := 0; i < testSimOTCount; i++ {
			currGroup := group.P256
			choice := i % 2
			testSimOT(t, currGroup, choice)
		}
	})
	t.Run("SimOTNegative", func(t *testing.T) {
		for i := 0; i < testSimOTCount; i++ {
			currGroup := group.P256
			choice := i % 2
			testNegativeSimOT(t, currGroup, choice)
		}
	})
}

func BenchmarkSimOT(b *testing.B) {
	currGroup := group.P256
	benchmarSimOT(b, currGroup)
}

func BenchmarkSimOTRound(b *testing.B) {
	currGroup := group.P256
	benchmarkSimOTRound(b, currGroup)
}
