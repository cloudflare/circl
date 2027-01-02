package faest

import (
	"crypto/rand"

	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/sign"
)

// Scheme returns the generic signature interface of the parameter set.
func (id ID) Scheme() sign.Scheme { return scheme{id} }

type scheme struct{ ID }

func (s scheme) Name() string          { return s.String() }
func (s scheme) SeedSize() int         { return s.PrivateKeySize() }
func (s scheme) SupportsContext() bool { return false }

// GenerateKey is similar to [GenerateKey] function, except it always reads
// random bytes from [rand.Reader].
func (s scheme) GenerateKey() (sign.PublicKey, sign.PrivateKey, error) {
	return GenerateKey(rand.Reader, s.ID)
}

// Sign returns a randomized signature of the message.
// It returns an empty slice if the signature generation fails.
//
// Panics if the key is not a [PrivateKey], when the [ID] mismatches, or if
// options has a context.
func (s scheme) Sign(
	priv sign.PrivateKey, message []byte, options *sign.SignatureOpts,
) []byte {
	k, ok := priv.(PrivateKey)
	if !ok || s.ID != k.ID {
		panic(sign.ErrTypeMismatch)
	}
	if options != nil && options.Context != "" {
		panic(sign.ErrContextNotSupported)
	}

	sig, err := SignRandomized(&k, rand.Reader, message)
	if err != nil {
		return nil
	}
	return sig
}

// Verify returns true if the signature of the message is valid.
//
// Panics if the key is not a [PublicKey], when the [ID] mismatches, or if
// options has a context.
func (s scheme) Verify(
	pub sign.PublicKey, message, signature []byte, options *sign.SignatureOpts,
) bool {
	k, ok := pub.(PublicKey)
	if !ok || s.ID != k.ID {
		panic(sign.ErrTypeMismatch)
	}
	if options != nil && options.Context != "" {
		panic(sign.ErrContextNotSupported)
	}

	return Verify(&k, message, signature)
}

// DeriveKey deterministically generates a pair of keys from a seed: key
// generation runs on the output of SHAKE256 on the seed.
//
// Panics if seed is not of length [sign.Scheme.SeedSize].
func (s scheme) DeriveKey(seed []byte) (sign.PublicKey, sign.PrivateKey) {
	if len(seed) != s.SeedSize() {
		panic(sign.ErrSeedSize)
	}

	h := sha3.NewShake256()
	_, _ = h.Write(seed)
	// Reading from SHAKE does not fail.
	pub, priv, _ := GenerateKey(&h, s.ID)
	return pub, priv
}

func (s scheme) UnmarshalBinaryPublicKey(b []byte) (sign.PublicKey, error) {
	k := PublicKey{ID: s.ID}
	err := k.UnmarshalBinary(b)
	if err != nil {
		return nil, err
	}

	return k, nil
}

func (s scheme) UnmarshalBinaryPrivateKey(b []byte) (sign.PrivateKey, error) {
	k := PrivateKey{ID: s.ID}
	err := k.UnmarshalBinary(b)
	if err != nil {
		return nil, err
	}

	return k, nil
}
