package faest

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"errors"
	"io"
	"strings"

	"github.com/cloudflare/circl/internal/conv"
	"golang.org/x/crypto/cryptobyte"
)

// [ID] identifies the supported parameter sets of FAEST.
// Note that the zero value is not a valid identifier.
type ID byte

//nolint:stylecheck,revive
const (
	FAEST_128s    ID = iota + 1 // FAEST-128s
	FAEST_128f                  // FAEST-128f
	FAEST_192s                  // FAEST-192s
	FAEST_192f                  // FAEST-192f
	FAEST_256s                  // FAEST-256s
	FAEST_256f                  // FAEST-256f
	FAEST_EM_128s               // FAEST-EM-128s
	FAEST_EM_128f               // FAEST-EM-128f
	FAEST_EM_192s               // FAEST-EM-192s
	FAEST_EM_192f               // FAEST-EM-192f
	FAEST_EM_256s               // FAEST-EM-256s
	FAEST_EM_256f               // FAEST-EM-256f
	_MaxParams
)

// ErrParam is the error used for an unknown parameter set.
var ErrParam = errors.New("sign/faest: invalid FAEST parameter set")

// [IDByName] returns the [ID] that corresponds to the given name,
// or an error if no parameter set was found.
// See [ID] documentation for the specific names of each parameter set.
// Names are case insensitive.
//
// Example:
//
//	IDByName("FAEST-EM-128s") // returns (FAEST_EM_128s, nil)
func IDByName(name string) (ID, error) {
	for i, p := range allParams {
		if strings.EqualFold(p.name, name) {
			return ID(i + 1), nil
		}
	}
	return ID(0), ErrParam
}

// IsValid returns true if the parameter set is supported.
func (id ID) IsValid() bool { return 0 < id && id < _MaxParams }

func (id ID) String() string {
	if !id.IsValid() {
		return ErrParam.Error()
	}
	return allParams[id-1].name
}

func (id ID) params() *params {
	if !id.IsValid() {
		panic(ErrParam)
	}
	return allParams[id-1]
}

// PublicKeySize returns the size in bytes of a public key.
func (id ID) PublicKeySize() int {
	p := id.params()
	return p.owfInSize() + p.owfOutSize()
}

// PrivateKeySize returns the size in bytes of a private key.
func (id ID) PrivateKeySize() int {
	p := id.params()
	return p.owfInSize() + p.lambdaBytes()
}

// SignatureSize returns the size in bytes of a signature.
func (id ID) SignatureSize() int { return id.params().sigSize() }

// [PublicKey] stores a public key of the FAEST scheme: an input x and an
// output y of the one-way function.
// It implements the [crypto.PublicKey] interface.
// For serialization, it also implements [cryptobyte.MarshalingValue],
// [encoding.BinaryMarshaler], and [encoding.BinaryUnmarshaler].
type PublicKey struct {
	x, y []byte
	ID
}

// Marshal serializes the key using a [cryptobyte.Builder].
func (k PublicKey) Marshal(b *cryptobyte.Builder) error {
	b.AddBytes(k.x)
	b.AddBytes(k.y)
	return nil
}

// Unmarshal recovers a [PublicKey] from a [cryptobyte.String].
// Caller must specify the public key's [ID] in advance.
// Example:
//
//	key := PublicKey{ID: FAEST_128s}
//	key.Unmarshal(str) // returns true
func (k *PublicKey) Unmarshal(s *cryptobyte.String) bool {
	p := k.ID.params()
	// Read the whole key before changing k, so that a failed read leaves
	// the key as it was.
	n := p.owfInSize()
	b := make([]byte, n+p.owfOutSize())
	if !s.CopyBytes(b) {
		return false
	}
	k.x, k.y = b[:n:n], b[n:]
	return true
}

// UnmarshalBinary recovers a [PublicKey] from a slice of bytes.
// Caller must specify the public key's [ID] in advance.
// Example:
//
//	key := PublicKey{ID: FAEST_128s}
//	key.UnmarshalBinary(bytes) // returns nil
//
// The key is left unchanged if the bytes are not those of a public key.
func (k *PublicKey) UnmarshalBinary(b []byte) error {
	tmp := PublicKey{ID: k.ID}
	if err := conv.UnmarshalBinary(&tmp, b); err != nil {
		return err
	}
	*k = tmp
	return nil
}

func (k PublicKey) MarshalBinary() ([]byte, error) { return conv.MarshalBinary(k) }
func (k PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(PublicKey)
	return ok && k.ID == other.ID && bytes.Equal(k.x, other.x) && bytes.Equal(k.y, other.y)
}

// [PrivateKey] stores a private key of the FAEST scheme: the secret key k of
// the one-way function, together with the public input x.
// It implements the [crypto.Signer] and [crypto.PrivateKey] interfaces.
// For serialization, it also implements [cryptobyte.MarshalingValue],
// [encoding.BinaryMarshaler], and [encoding.BinaryUnmarshaler].
type PrivateKey struct {
	k         []byte
	publicKey PublicKey
	ID
}

// Marshal serializes the key using a [cryptobyte.Builder].
func (k PrivateKey) Marshal(b *cryptobyte.Builder) error {
	b.AddBytes(k.publicKey.x)
	b.AddBytes(k.k)
	return nil
}

// Unmarshal recovers a [PrivateKey] from a [cryptobyte.String].
// Caller must specify the private key's [ID] in advance.
// It returns false if the bytes are not those of a valid key.
// Example:
//
//	key := PrivateKey{ID: FAEST_128s}
//	key.Unmarshal(str) // returns true
func (k *PrivateKey) Unmarshal(s *cryptobyte.String) bool {
	p := k.ID.params()
	x, key := make([]byte, p.owfInSize()), make([]byte, p.lambdaBytes())
	if !s.CopyBytes(x) || !s.CopyBytes(key) || !validKey(key) {
		return false
	}
	k.k = key
	k.publicKey = PublicKey{x: x, y: make([]byte, p.owfOutSize()), ID: k.ID}
	p.owf(k.publicKey.y, key, x)
	return true
}

// UnmarshalBinary recovers a [PrivateKey] from a slice of bytes.
// Caller must specify the private key's [ID] in advance.
// Example:
//
//	key := PrivateKey{ID: FAEST_128s}
//	key.UnmarshalBinary(bytes) // returns nil
//
// The key is left unchanged if the bytes are not those of a private key.
func (k *PrivateKey) UnmarshalBinary(b []byte) error {
	tmp := PrivateKey{ID: k.ID}
	if err := conv.UnmarshalBinary(&tmp, b); err != nil {
		return err
	}
	*k = tmp
	return nil
}

func (k PrivateKey) MarshalBinary() ([]byte, error) { return conv.MarshalBinary(k) }
func (k PrivateKey) Public() crypto.PublicKey       { return k.PublicKey() }
func (k PrivateKey) PublicKey() PublicKey {
	return PublicKey{
		x:  bytes.Clone(k.publicKey.x),
		y:  bytes.Clone(k.publicKey.y),
		ID: k.ID,
	}
}

func (k PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(PrivateKey)
	return ok && k.ID == other.ID &&
		subtle.ConstantTimeCompare(k.k, other.k) == 1 &&
		k.publicKey.Equal(other.publicKey)
}

// [GenerateKey] returns a pair of keys using the parameter set specified.
// It returns an error if it fails reading from the random source.
func GenerateKey(random io.Reader, id ID) (pub PublicKey, priv PrivateKey, err error) {
	if !id.IsValid() {
		return pub, priv, ErrParam
	}
	k, x, y, err := id.params().keyGen(random)
	if err != nil {
		return pub, priv, err
	}
	priv = PrivateKey{k: k, publicKey: PublicKey{x: x, y: y, ID: id}, ID: id}
	return priv.PublicKey(), priv, nil
}

// [SignRandomized] returns a signature of the message.
// It reads fresh randomness from the random source, which is hashed together
// with the private key and the message, and returns an error if this fails.
func SignRandomized(priv *PrivateKey, random io.Reader, message []byte) ([]byte, error) {
	p := priv.ID.params()
	rho := make([]byte, p.lambdaBytes())
	if _, err := io.ReadFull(random, rho); err != nil {
		return nil, err
	}
	return p.sign(message, priv.k, priv.publicKey.x, priv.publicKey.y, rho), nil
}

// [SignDeterministic] returns a signature of the message that only depends
// on the private key and the message.
func SignDeterministic(priv *PrivateKey, message []byte) []byte {
	p := priv.ID.params()
	rho := make([]byte, p.lambdaBytes())
	return p.sign(message, priv.k, priv.publicKey.x, priv.publicKey.y, rho)
}

// [PrivateKey.Sign] returns a randomized signature of the message.
// Any parameter passed in [crypto.SignerOpts] is discarded.
// It returns an error if it fails reading from the random source.
func (k PrivateKey) Sign(
	random io.Reader, message []byte, _ crypto.SignerOpts,
) (signature []byte, err error) {
	return SignRandomized(&k, random, message)
}

// [Verify] returns true if the signature of the message is valid.
func Verify(pub *PublicKey, message, signature []byte) bool {
	p := pub.ID.params()
	if len(signature) != p.sigSize() {
		return false
	}
	return p.verify(message, pub.x, pub.y, signature)
}
