package group_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"github.com/cloudflare/circl/group"
	"io"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

func TestGroupAccessorsAndSet(t *testing.T) {
	for _, g := range allGroups {
		name := g.(fmt.Stringer).String()
		t.Run(name, func(t *testing.T) {
			element := g.RandomElement(rand.Reader)
			if got := element.Group().(fmt.Stringer).String(); got != name {
				t.Fatalf("element belongs to %q, want %q", got, name)
			}
			if got := element.(fmt.Stringer).String(); got == "" {
				t.Fatal("element String returned an empty value")
			}

			elementCopy := g.NewElement()
			if got := elementCopy.Set(element); got != elementCopy {
				t.Fatal("Element.Set did not return its receiver")
			}
			wantElement := element.Copy()
			element.Set(g.Identity())
			if !elementCopy.IsEqual(wantElement) {
				t.Fatal("Element.Set did not copy the source value")
			}

			scalar := g.RandomScalar(rand.Reader)
			if got := scalar.Group().(fmt.Stringer).String(); got != name {
				t.Fatalf("scalar belongs to %q, want %q", got, name)
			}
			if got := scalar.(fmt.Stringer).String(); got == "" {
				t.Fatal("scalar String returned an empty value")
			}

			scalarCopy := g.NewScalar()
			if got := scalarCopy.Set(scalar); got != scalarCopy {
				t.Fatal("Scalar.Set did not return its receiver")
			}
			wantScalar := scalar.Copy()
			scalar.Set(g.NewScalar())
			if !scalarCopy.IsEqual(wantScalar) {
				t.Fatal("Scalar.Set did not copy the source value")
			}
		})
	}
}

func TestHashToScalarAndRandomNonZeroScalar(t *testing.T) {
	for _, g := range allGroups {
		name := g.(fmt.Stringer).String()
		t.Run(name, func(t *testing.T) {
			msg := []byte("CIRCL group coverage")
			dst := []byte("CIRCL test")
			first := g.HashToScalar(msg, dst)
			second := g.HashToScalar(msg, dst)
			if !first.IsEqual(second) {
				t.Fatal("HashToScalar is not deterministic")
			}
			if got := first.Group().(fmt.Stringer).String(); got != name {
				t.Fatalf("hashed scalar belongs to %q, want %q", got, name)
			}

			for _, hash := range []struct {
				name string
				fn   func([]byte, []byte) group.Element
			}{
				{name: "uniform", fn: g.HashToElement},
				{name: "non-uniform", fn: g.HashToElementNonUniform},
			} {
				t.Run(hash.name, func(t *testing.T) {
					first := hash.fn(msg, dst)
					second := hash.fn(msg, dst)
					if !first.IsEqual(second) {
						t.Fatal("hash-to-element is not deterministic")
					}
					if got := first.Group().(fmt.Stringer).String(); got != name {
						t.Fatalf("hashed element belongs to %q, want %q", got, name)
					}
				})
			}

			for i := 0; i < 4; i++ {
				s := g.RandomNonZeroScalar(rand.Reader)
				if s.IsZero() {
					t.Fatal("RandomNonZeroScalar returned zero")
				}
			}
		})
	}
}

func TestScalarMarshalling(t *testing.T) {
	for _, g := range allGroups {
		name := g.(fmt.Stringer).String()
		t.Run(name, func(t *testing.T) {
			original := g.RandomScalar(rand.Reader)

			binary, err := original.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if got, want := len(binary), int(g.Params().ScalarLength); got != want {
				t.Fatalf("binary scalar length = %d, want %d", got, want)
			}

			decoded := g.NewScalar()
			if err := decoded.UnmarshalBinary(binary); err != nil {
				t.Fatalf("UnmarshalBinary: %v", err)
			}
			if !decoded.IsEqual(original) {
				t.Fatal("binary scalar round trip changed the value")
			}
			if err := g.NewScalar().UnmarshalBinary(binary[:len(binary)-1]); err == nil {
				t.Fatal("UnmarshalBinary accepted a truncated scalar")
			}

			builder := cryptobyte.NewBuilder(nil)
			if err := original.Marshal(builder); err != nil {
				t.Fatalf("cryptobyte Marshal: %v", err)
			}
			encoded, err := builder.Bytes()
			if err != nil {
				t.Fatalf("cryptobyte Bytes: %v", err)
			}
			if !bytes.Equal(encoded, binary) {
				t.Fatal("cryptobyte and binary encodings differ")
			}

			remaining := cryptobyte.String(encoded)
			decoded = g.NewScalar()
			if !decoded.Unmarshal(&remaining) {
				t.Fatal("cryptobyte Unmarshal rejected a valid scalar")
			}
			if len(remaining) != 0 {
				t.Fatalf("cryptobyte Unmarshal left %d bytes", len(remaining))
			}
			if !decoded.IsEqual(original) {
				t.Fatal("cryptobyte scalar round trip changed the value")
			}

			truncated := cryptobyte.String(encoded[:len(encoded)-1])
			if g.NewScalar().Unmarshal(&truncated) {
				t.Fatal("cryptobyte Unmarshal accepted a truncated scalar")
			}
		})
	}
}

func TestGroupTypeMismatchPanics(t *testing.T) {
	base := allGroups[0]
	for _, other := range []group.Group{allGroups[1], allGroups[3]} {
		name := other.(fmt.Stringer).String()
		t.Run(name, func(t *testing.T) {
			if !panics(func() { base.NewElement().Set(other.NewElement()) }) {
				t.Fatal("Element.Set accepted an element from another group")
			}
			if !panics(func() { base.NewScalar().Set(other.NewScalar()) }) {
				t.Fatal("Scalar.Set accepted a scalar from another group")
			}
		})
	}
}

func TestRandomMethodsRejectReaderErrors(t *testing.T) {
	for _, g := range allGroups[:3] {
		name := g.(fmt.Stringer).String()
		t.Run(name, func(t *testing.T) {
			if !panics(func() { g.RandomElement(failingReader{}) }) {
				t.Fatal("RandomElement did not panic when its reader failed")
			}
			if !panics(func() { g.RandomScalar(failingReader{}) }) {
				t.Fatal("RandomScalar did not panic when its reader failed")
			}
		})
	}
}

func TestWeierstrassElementRejectsInvalidEncodings(t *testing.T) {
	for _, g := range allGroups[:3] {
		name := g.(fmt.Stringer).String()
		t.Run(name, func(t *testing.T) {
			params := g.Params()
			tests := map[string][]byte{
				"invalid length":             make([]byte, int(params.ElementLength)+1),
				"invalid compressed point":   make([]byte, int(params.CompressedElementLength)),
				"invalid uncompressed point": make([]byte, int(params.ElementLength)),
			}
			tests["invalid compressed point"][0] = 0x02
			for i := 1; i < len(tests["invalid compressed point"]); i++ {
				tests["invalid compressed point"][i] = 0xff
			}
			tests["invalid uncompressed point"][0] = 0x04
			for i := 1; i < len(tests["invalid uncompressed point"]); i++ {
				tests["invalid uncompressed point"][i] = 0xff
			}

			for name, encoded := range tests {
				t.Run(name, func(t *testing.T) {
					if err := g.NewElement().UnmarshalBinary(encoded); err == nil {
						t.Fatal("UnmarshalBinary accepted an invalid encoding")
					}
				})
			}
		})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func panics(fn func()) (didPanic bool) {
	defer func() { didPanic = recover() != nil }()
	fn()
	return false
}
