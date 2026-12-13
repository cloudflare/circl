package oprf

import (
	"bytes"
	"crypto/rand"
	"encoding"
	"encoding/binary"
	"fmt"
	"math"
	"testing"

	"github.com/cloudflare/circl/group"
	"github.com/cloudflare/circl/internal/test"
)

type commonClient interface {
	blind(inputs [][]byte, blinds []Blind) (*FinalizeData, *EvaluationRequest, error)
	DeterministicBlind(inputs [][]byte, blinds []Blind) (*FinalizeData, *EvaluationRequest, error)
	Blind(inputs [][]byte) (*FinalizeData, *EvaluationRequest, error)
	Finalize(d *FinalizeData, e *Evaluation) ([][]byte, error)
}

type c1 struct {
	PartialObliviousClient
	info []byte
}

func (c *c1) Finalize(f *FinalizeData, e *Evaluation) ([][]byte, error) {
	return c.PartialObliviousClient.Finalize(f, e, c.info)
}

type commonServer interface {
	Evaluate(req *EvaluationRequest) (*Evaluation, error)
	FullEvaluate(input []byte) ([]byte, error)
	VerifyFinalize(input, expectedOutput []byte) bool
	PublicKey() *PublicKey
}

type s1 struct {
	PartialObliviousServer
	info []byte
}

func (s *s1) Evaluate(req *EvaluationRequest) (*Evaluation, error) {
	return s.PartialObliviousServer.Evaluate(req, s.info)
}

func (s *s1) FullEvaluate(input []byte) ([]byte, error) {
	return s.PartialObliviousServer.FullEvaluate(input, s.info)
}

func (s *s1) VerifyFinalize(input, expectedOutput []byte) bool {
	return s.PartialObliviousServer.VerifyFinalize(input, s.info, expectedOutput)
}

type canMarshal interface {
	encoding.BinaryMarshaler
	UnmarshalBinary(id Suite, data []byte) (err error)
}

func testMarshal(t *testing.T, suite Suite, x, y canMarshal, name string) {
	t.Helper()

	wantBytes, err := x.MarshalBinary()
	test.CheckNoErr(t, err, "error on marshaling "+name)

	err = y.UnmarshalBinary(suite, wantBytes)
	test.CheckNoErr(t, err, "error on unmarshaling "+name)

	gotBytes, err := x.MarshalBinary()
	test.CheckNoErr(t, err, "error on marshaling "+name)

	if !bytes.Equal(gotBytes, wantBytes) {
		test.ReportError(t, gotBytes, wantBytes)
	}
}

func elementsMarshalBinary(g group.Group, e []group.Element) ([]byte, error) {
	output := make([]byte, 2, 2+len(e)*int(g.Params().CompressedElementLength))
	binary.BigEndian.PutUint16(output[0:2], uint16(len(e)))

	for i := range e {
		ei, err := e[i].MarshalBinaryCompress()
		if err != nil {
			return nil, err
		}
		output = append(output, ei...)
	}

	return output, nil
}

func testAPI(t *testing.T, server commonServer, client commonClient) {
	t.Helper()

	inputs := [][]byte{{0x00}, {0xFF}}
	finData, evalReq, err := client.Blind(inputs)
	test.CheckNoErr(t, err, "invalid blinding of client")

	blinds := finData.CopyBlinds()
	_, detEvalReq, err := client.DeterministicBlind(inputs, blinds)
	test.CheckNoErr(t, err, "invalid deterministic blinding of client")
	test.CheckOk(len(detEvalReq.Elements) == len(evalReq.Elements), "invalid number of evaluations", t)
	for i := range evalReq.Elements {
		test.CheckOk(evalReq.Elements[i].IsEqual(detEvalReq.Elements[i]), "invalid blinded element mismatch", t)
	}

	eval, err := server.Evaluate(evalReq)
	test.CheckNoErr(t, err, "invalid evaluation of server")
	test.CheckOk(eval != nil, "invalid evaluation of server: no evaluation", t)

	clientOutputs, err := client.Finalize(finData, eval)
	test.CheckNoErr(t, err, "invalid finalize of client")
	test.CheckOk(clientOutputs != nil, "invalid finalize of client: no outputs", t)

	for i := range inputs {
		valid := server.VerifyFinalize(inputs[i], clientOutputs[i])
		test.CheckOk(valid, "invalid verification from the server", t)

		serverOutput, err := server.FullEvaluate(inputs[i])
		test.CheckNoErr(t, err, "FullEvaluate failed")

		if !bytes.Equal(serverOutput, clientOutputs[i]) {
			test.ReportError(t, serverOutput, clientOutputs[i])
		}
	}
}

func TestAPI(t *testing.T) {
	info := []byte("shared info")

	for _, suite := range []Suite{
		SuiteRistretto255,
		SuiteP256,
		SuiteP384,
		SuiteP521,
	} {
		t.Run(suite.(fmt.Stringer).String(), func(t *testing.T) {
			private, err := GenerateKey(suite, rand.Reader)
			test.CheckNoErr(t, err, "failed private key generation")
			testMarshal(t, suite, private, new(PrivateKey), "PrivateKey")
			public := private.Public()
			testMarshal(t, suite, public, new(PublicKey), "PublicKey")

			t.Run("OPRF", func(t *testing.T) {
				s := NewServer(suite, private)
				c := NewClient(suite)
				testAPI(t, s, c)
			})

			t.Run("VOPRF", func(t *testing.T) {
				s := NewVerifiableServer(suite, private)
				c := NewVerifiableClient(suite, s.PublicKey())
				testAPI(t, s, c)
			})

			t.Run("POPRF", func(t *testing.T) {
				s := &s1{NewPartialObliviousServer(suite, private), info}
				c := &c1{NewPartialObliviousClient(suite, s.PublicKey()), info}
				testAPI(t, s, c)
			})
		})
	}
}

func TestErrors(t *testing.T) {
	goodID := SuiteP256
	strErrNil := "must be nil"
	strErrK := "must fail key"
	strErrC := "must fail client"
	strErrS := "must fail server"

	t.Run("badID", func(t *testing.T) {
		var badID Suite

		k, err := GenerateKey(badID, rand.Reader)
		test.CheckIsErr(t, err, strErrK)
		test.CheckOk(k == nil, strErrNil, t)

		k, err = DeriveKey(badID, BaseMode, nil, nil)
		test.CheckIsErr(t, err, strErrK)
		test.CheckOk(k == nil, strErrNil, t)

		err = new(PrivateKey).UnmarshalBinary(badID, nil)
		test.CheckIsErr(t, err, strErrK)

		err = new(PublicKey).UnmarshalBinary(badID, nil)
		test.CheckIsErr(t, err, strErrK)

		err = test.CheckPanic(func() { NewClient(badID) })
		test.CheckNoErr(t, err, strErrC)

		err = test.CheckPanic(func() { NewServer(badID, nil) })
		test.CheckNoErr(t, err, strErrS)

		err = test.CheckPanic(func() { NewVerifiableClient(badID, nil) })
		test.CheckNoErr(t, err, strErrC)

		err = test.CheckPanic(func() { NewVerifiableServer(badID, nil) })
		test.CheckNoErr(t, err, strErrS)

		err = test.CheckPanic(func() { NewPartialObliviousClient(badID, nil) })
		test.CheckNoErr(t, err, strErrC)

		err = test.CheckPanic(func() { NewPartialObliviousServer(badID, nil) })
		test.CheckNoErr(t, err, strErrS)
	})

	t.Run("nilPubKey", func(t *testing.T) {
		err := test.CheckPanic(func() { NewVerifiableClient(goodID, nil) })
		test.CheckNoErr(t, err, strErrC)
	})

	t.Run("nilCalls", func(t *testing.T) {
		c := NewClient(goodID)
		finData, evalReq, err := c.Blind(nil)
		test.CheckIsErr(t, err, strErrC)
		test.CheckOk(finData == nil, strErrNil, t)
		test.CheckOk(evalReq == nil, strErrNil, t)

		var emptyEval Evaluation
		finData, _, _ = c.Blind([][]byte{[]byte("in0"), []byte("in1")})
		out, err := c.Finalize(finData, &emptyEval)
		test.CheckIsErr(t, err, strErrC)
		test.CheckOk(out == nil, strErrNil, t)
	})

	t.Run("invalidProof", func(t *testing.T) {
		key, _ := GenerateKey(goodID, rand.Reader)
		s := NewVerifiableServer(goodID, key)
		c := NewVerifiableClient(goodID, key.Public())

		finData, evalReq, _ := c.Blind([][]byte{[]byte("in0"), []byte("in1")})
		_, _ = s.Evaluate(evalReq)
		_, evalReq, _ = c.Blind([][]byte{[]byte("in0"), []byte("in2")})
		badEV, _ := s.Evaluate(evalReq)
		_, err := c.Finalize(finData, badEV)
		test.CheckIsErr(t, err, strErrC)
	})

	t.Run("badKeyGen", func(t *testing.T) {
		key, err := GenerateKey(goodID, nil)
		test.CheckIsErr(t, err, strErrNil)
		test.CheckOk(key == nil, strErrNil, t)

		key, err = DeriveKey(goodID, Mode(8), nil, nil)
		test.CheckIsErr(t, err, strErrK)
		test.CheckOk(key == nil, strErrNil, t)
	})
}

func TestDeterministicBlindRejectsInvalidBlind(t *testing.T) {
	for _, suite := range []Suite{
		SuiteRistretto255,
		SuiteP256,
		SuiteP384,
		SuiteP521,
	} {
		t.Run(suite.(fmt.Stringer).String(), func(t *testing.T) {
			client := NewClient(suite)
			for _, tc := range []struct {
				name  string
				blind Blind
			}{
				{"nil", nil},
				{"zero", suite.Group().NewScalar()},
			} {
				t.Run(tc.name, func(t *testing.T) {
					finData, evalReq, err := client.DeterministicBlind(
						[][]byte{[]byte("input")}, []Blind{tc.blind})
					if err != ErrInvalidInput || finData != nil || evalReq != nil {
						t.Fatalf("got finalize data %v, request %v, and error %v; want nil, nil, and %v",
							finData, evalReq, err, ErrInvalidInput)
					}
				})
			}
		})
	}
}

func TestRejectsOversizedInput(t *testing.T) {
	// RFC 9497 frames the input and info with I2OSP(len, 2), so a length of
	// 2^16 or more wraps the prefix. Reject those, but keep accepting the
	// maximum admissible length so valid callers are unaffected.
	key, err := GenerateKey(SuiteP256, rand.Reader)
	test.CheckNoErr(t, err, "failed private key generation")

	oversized := make([]byte, math.MaxUint16+1)
	maxSized := make([]byte, math.MaxUint16)

	t.Run("finalize", func(t *testing.T) {
		client := NewClient(SuiteP256)
		server := NewServer(SuiteP256, key)
		finalize := func(input []byte) error {
			finData, evalReq, err := client.Blind([][]byte{input})
			test.CheckNoErr(t, err, "blind failed")
			evaluation, err := server.Evaluate(evalReq)
			test.CheckNoErr(t, err, "evaluate failed")
			_, err = client.Finalize(finData, evaluation)
			return err
		}
		if err := finalize(oversized); err != ErrInvalidInput {
			t.Fatalf("got %v, want %v", err, ErrInvalidInput)
		}
		test.CheckNoErr(t, finalize(maxSized), "max-length input must be accepted")
	})

	t.Run("fullEvaluate", func(t *testing.T) {
		server := NewServer(SuiteP256, key)
		if _, err := server.FullEvaluate(oversized); err != ErrInvalidInput {
			t.Fatalf("got %v, want %v", err, ErrInvalidInput)
		}
		_, err := server.FullEvaluate(maxSized)
		test.CheckNoErr(t, err, "max-length input must be accepted")
	})

	t.Run("deriveKey", func(t *testing.T) {
		if _, err := DeriveKey(SuiteP256, BaseMode, make([]byte, 32), oversized); err != ErrInvalidInfo {
			t.Fatalf("got %v, want %v", err, ErrInvalidInfo)
		}
		_, err := DeriveKey(SuiteP256, BaseMode, make([]byte, 32), maxSized)
		test.CheckNoErr(t, err, "max-length info must be accepted")
	})
}

func TestFinalizeRejectsMalformedState(t *testing.T) {
	key, err := GenerateKey(SuiteP256, rand.Reader)
	test.CheckNoErr(t, err, "failed private key generation")
	info := []byte("shared info")
	clients := []struct {
		name   string
		client commonClient
	}{
		{"OPRF", NewClient(SuiteP256)},
		{"VOPRF", NewVerifiableClient(SuiteP256, key.Public())},
		{"POPRF", &c1{NewPartialObliviousClient(SuiteP256, key.Public()), info}},
	}

	for _, tc := range clients {
		t.Run(tc.name, func(t *testing.T) {
			newFinalizeData := func(t *testing.T) *FinalizeData {
				t.Helper()
				f, _, err := tc.client.Blind([][]byte{[]byte("input")})
				test.CheckNoErr(t, err, "blind failed")
				return f
			}
			goodEvaluation := func() *Evaluation {
				return &Evaluation{Elements: []Evaluated{group.P256.Generator()}}
			}

			tests := []struct {
				name string
				f    func(*FinalizeData)
				e    *Evaluation
			}{
				{"nil evaluation", nil, nil},
				{"nil request", func(f *FinalizeData) { f.evalReq = nil }, goodEvaluation()},
				{"nil blind", func(f *FinalizeData) { f.blinds[0] = nil }, goodEvaluation()},
				{"wrong-group blind", func(f *FinalizeData) { f.blinds[0] = group.P384.NewScalar() }, goodEvaluation()},
				{"nil request element", func(f *FinalizeData) { f.evalReq.Elements[0] = nil }, goodEvaluation()},
				{"identity request element", func(f *FinalizeData) { f.evalReq.Elements[0] = group.P256.Identity() }, goodEvaluation()},
				{"wrong-group request element", func(f *FinalizeData) { f.evalReq.Elements[0] = group.P384.Generator() }, goodEvaluation()},
				{"nil evaluated element", nil, &Evaluation{Elements: []Evaluated{nil}}},
				{"identity evaluated element", nil, &Evaluation{Elements: []Evaluated{group.P256.Identity()}}},
				{"wrong-group evaluated element", nil, &Evaluation{Elements: []Evaluated{group.P384.Generator()}}},
			}
			for _, malformed := range tests {
				t.Run(malformed.name, func(t *testing.T) {
					f := newFinalizeData(t)
					if malformed.f != nil {
						malformed.f(f)
					}
					if out, err := tc.client.Finalize(f, malformed.e); err != ErrInvalidInput || out != nil {
						t.Fatalf("got output %v and error %v, want nil and %v", out, err, ErrInvalidInput)
					}
				})
			}

			if out, err := tc.client.Finalize(nil, goodEvaluation()); err != ErrInvalidInput || out != nil {
				t.Fatalf("nil finalize data: got output %v and error %v, want nil and %v",
					out, err, ErrInvalidInput)
			}
		})
	}
}

// TestIdentityKeyRejection ensures the OPRF parsing boundary rejects the
// identity public key and the zero private key, as required by RFC 9497.
// Accepting them would let an attacker impersonate a verifiable OPRF server
// without a secret key (see ZK-dfh985d3).
func TestIdentityKeyRejection(t *testing.T) {
	suites := []Suite{SuiteRistretto255, SuiteP256, SuiteP384, SuiteP521}
	for _, suite := range suites {
		t.Run(suite.Identifier(), func(t *testing.T) {
			g := suite.Group()

			// Serialized identity element must be rejected as a public key.
			identity, err := g.Identity().MarshalBinaryCompress()
			test.CheckNoErr(t, err, "failed to marshal identity")
			err = new(PublicKey).UnmarshalBinary(suite, identity)
			test.CheckIsErr(t, err, "must reject identity public key")
			if err != ErrInvalidPublicKey {
				t.Fatalf("expected ErrInvalidPublicKey, got %v", err)
			}

			// Serialized zero scalar must be rejected as a private key.
			zero, err := g.NewScalar().MarshalBinary()
			test.CheckNoErr(t, err, "failed to marshal zero scalar")
			err = new(PrivateKey).UnmarshalBinary(suite, zero)
			test.CheckIsErr(t, err, "must reject zero private key")
			if err != ErrInvalidPrivateKey {
				t.Fatalf("expected ErrInvalidPrivateKey, got %v", err)
			}

			// Constructors must reject an identity public key defensively.
			idKey := &PublicKey{suite.(params), g.Identity()}
			err = test.CheckPanic(func() { NewVerifiableClient(suite, idKey) })
			test.CheckNoErr(t, err, "verifiable client must reject identity key")
			err = test.CheckPanic(func() { NewPartialObliviousClient(suite, idKey) })
			test.CheckNoErr(t, err, "partial oblivious client must reject identity key")

			// A valid key must still round-trip and be accepted.
			priv, err := GenerateKey(suite, rand.Reader)
			test.CheckNoErr(t, err, "failed to generate key")
			pubBytes, err := priv.Public().MarshalBinary()
			test.CheckNoErr(t, err, "failed to marshal public key")
			err = new(PublicKey).UnmarshalBinary(suite, pubBytes)
			test.CheckNoErr(t, err, "valid public key must be accepted")
			privBytes, err := priv.MarshalBinary()
			test.CheckNoErr(t, err, "failed to marshal private key")
			err = new(PrivateKey).UnmarshalBinary(suite, privBytes)
			test.CheckNoErr(t, err, "valid private key must be accepted")
		})
	}
}

func Example_oprf() {
	suite := SuiteP256
	//                                  Server(sk, pk, info*)
	private, _ := GenerateKey(suite, rand.Reader)
	server := NewServer(suite, private)
	//   Client(info*)
	client := NewClient(suite)
	//   =================================================================
	//   finData, evalReq = Blind(input)
	inputs := [][]byte{[]byte("first input"), []byte("second input")}
	finData, evalReq, _ := client.Blind(inputs)
	//
	//                               evalReq
	//                             ---------->
	//
	//                               evaluation = Evaluate(evalReq, info*)
	evaluation, _ := server.Evaluate(evalReq)
	//
	//                              evaluation
	//                             <----------
	//
	//   output = Finalize(finData, evaluation, info*)
	outputs, err := client.Finalize(finData, evaluation)
	fmt.Print(err == nil && len(inputs) == len(outputs))
	// Output: true
}

func BenchmarkAPI(b *testing.B) {
	for _, suite := range []Suite{
		SuiteRistretto255,
		SuiteP256,
		SuiteP384,
		SuiteP521,
	} {
		key, err := GenerateKey(suite, rand.Reader)
		test.CheckNoErr(b, err, "failed key generation")

		b.Run("OPRF/"+suite.Identifier(), func(b *testing.B) {
			s := NewServer(suite, key)
			c := NewClient(suite)
			benchAPI(b, s, c)
		})

		b.Run("VOPRF/"+suite.Identifier(), func(b *testing.B) {
			s := NewVerifiableServer(suite, key)
			c := NewVerifiableClient(suite, s.PublicKey())
			benchAPI(b, s, c)
		})

		b.Run("POPRF/"+suite.Identifier(), func(b *testing.B) {
			info := []byte("shared info")
			s := &s1{NewPartialObliviousServer(suite, key), info}
			c := &c1{NewPartialObliviousClient(suite, s.PublicKey()), info}
			benchAPI(b, s, c)
		})
	}
}

func benchAPI(b *testing.B, server commonServer, client commonClient) {
	b.Helper()
	inputs := [][]byte{[]byte("first input"), []byte("second input")}
	finData, evalReq, err := client.Blind(inputs)
	test.CheckNoErr(b, err, "failed client request")

	eval, err := server.Evaluate(evalReq)
	test.CheckNoErr(b, err, "failed server evaluate")

	clientOutputs, err := client.Finalize(finData, eval)
	test.CheckNoErr(b, err, "failed client finalize")

	b.Run("Client/Request", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _, _ = client.Blind(inputs)
		}
	})

	b.Run("Server/Evaluate", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _ = server.Evaluate(evalReq)
		}
	})

	b.Run("Client/Finalize", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _ = client.Finalize(finData, eval)
		}
	})

	b.Run("Server/VerifyFinalize", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			for j := range inputs {
				server.VerifyFinalize(inputs[j], clientOutputs[j])
			}
		}
	})

	b.Run("Server/FullEvaluate", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			for j := range inputs {
				_, _ = server.FullEvaluate(inputs[j])
			}
		}
	})
}

// TestServerEvaluateRejectsInvalidElements ensures the server-side Evaluate
// boundary rejects blinded elements that the client-side validation already
// rejects: nil elements, the group identity, and elements from another
// group. Accepting the identity would return the publicly known value
// identity^k = identity (with a DLEQ proof in verifiable modes), and a nil
// element panics inside Mul. See issue #747.
func TestServerEvaluateRejectsInvalidElements(t *testing.T) {
	key, err := GenerateKey(SuiteP256, rand.Reader)
	test.CheckNoErr(t, err, "failed private key generation")
	info := []byte("shared info")

	servers := []struct {
		name     string
		evaluate func(*EvaluationRequest) (*Evaluation, error)
	}{
		{"OPRF", NewServer(SuiteP256, key).Evaluate},
		{"VOPRF", NewVerifiableServer(SuiteP256, key).Evaluate},
		{"POPRF", func(req *EvaluationRequest) (*Evaluation, error) {
			return NewPartialObliviousServer(SuiteP256, key).Evaluate(req, info)
		}},
	}

	good := group.P256.Generator()
	requests := []struct {
		name string
		req  *EvaluationRequest
	}{
		{"nil request", nil},
		{"empty request", &EvaluationRequest{}},
		{"nil element", &EvaluationRequest{Elements: []Blinded{nil}}},
		{"identity element", &EvaluationRequest{Elements: []Blinded{group.P256.Identity()}}},
		{"wrong-group element", &EvaluationRequest{Elements: []Blinded{group.P384.Generator()}}},
		{"identity after valid element", &EvaluationRequest{Elements: []Blinded{good, group.P256.Identity()}}},
	}

	for _, srv := range servers {
		t.Run(srv.name, func(t *testing.T) {
			for _, tc := range requests {
				t.Run(tc.name, func(t *testing.T) {
					if out, err := srv.evaluate(tc.req); err != ErrInvalidInput || out != nil {
						t.Fatalf("got output %v and error %v, want nil and %v", out, err, ErrInvalidInput)
					}
				})
			}

			// A well-formed request must still be accepted.
			out, err := srv.evaluate(&EvaluationRequest{Elements: []Blinded{good}})
			test.CheckNoErr(t, err, "valid request must be accepted")
			test.CheckOk(out != nil && len(out.Elements) == 1 && !out.Elements[0].IsIdentity(),
				"valid request must produce a non-identity evaluation", t)
		})
	}
}
