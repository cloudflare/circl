package xmss

// This file wires single-tree XMSS into CIRCL's github.com/cloudflare/circl/sign
// Scheme interface.
//
// XMSS is a STATEFUL hash-based signature scheme: every signature consumes a
// one-time key and reusing a leaf index destroys security. sign.Scheme, like
// Go's crypto.Signer, models STATELESS signing — Sign(sk, msg) with no place to
// durably advance and persist the index — so these two models cannot be
// reconciled safely. The Scheme therefore supports only the half that IS safe
// through a stateless interface: Verify, key unmarshaling, key generation and
// derivation, sizes and names. Sign PANICS and directs callers to the
// Store-backed [Signer], which reserves and persists the index before a
// signature exists and is the only reuse-safe way to produce an XMSS signature.
// This mirrors RFC 8391 / NIST SP 800-208: key-management state is the
// implementer's responsibility and must not be lost.

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"io"

	"github.com/cloudflare/circl/sign"
)

// scheme implements sign.Scheme for one single-tree XMSS parameter set.
type scheme struct{ id ParamID }

// Scheme returns the sign.Scheme for the given single-tree XMSS parameter set,
// or nil if the id is not a supported single-tree set.
func Scheme(id ParamID) sign.Scheme {
	if !id.Valid() {
		return nil
	}
	return &scheme{id: id}
}

func (s *scheme) Name() string          { return s.id.Name() }
func (s *scheme) PublicKeySize() int    { return s.id.PublicKeySize() }
func (s *scheme) PrivateKeySize() int   { return s.id.PrivateKeySize() }
func (s *scheme) SignatureSize() int    { return s.id.SignatureSize() }
func (s *scheme) SeedSize() int         { return s.id.SeedSize() }
func (s *scheme) SupportsContext() bool { return false }

func (s *scheme) GenerateKey() (sign.PublicKey, sign.PrivateKey, error) {
	pk, sk, err := GenerateKeyForParam(s.id, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return pk, &schemePrivKey{sk}, nil
}

func (s *scheme) DeriveKey(seed []byte) (sign.PublicKey, sign.PrivateKey) {
	if len(seed) != s.SeedSize() {
		panic(sign.ErrSeedSize)
	}
	pk, sk, err := DeriveKeyForParam(s.id, seed)
	if err != nil {
		panic(err)
	}
	return pk, &schemePrivKey{sk}
}

// Sign is unsupported: XMSS is stateful and cannot be signed safely through a
// stateless interface. Use a Store-backed [Signer] instead.
func (s *scheme) Sign(sign.PrivateKey, []byte, *sign.SignatureOpts) []byte {
	panic("sign/xmss: XMSS is stateful; use a Store-backed xmss.Signer, not sign.Scheme.Sign")
}

func (s *scheme) Verify(pk sign.PublicKey, message, signature []byte, opts *sign.SignatureOpts) bool {
	if opts != nil && opts.Context != "" {
		panic(sign.ErrContextNotSupported)
	}
	pub, ok := pk.(*PublicKey)
	if !ok || pub.ParamID() != s.id {
		panic(sign.ErrTypeMismatch)
	}
	return Verify(pub, message, signature)
}

func (s *scheme) UnmarshalBinaryPublicKey(buf []byte) (sign.PublicKey, error) {
	pk, err := ParsePublicKey(buf)
	if err != nil {
		return nil, err
	}
	if pk.ParamID() != s.id {
		return nil, sign.ErrTypeMismatch
	}
	return pk, nil
}

func (s *scheme) UnmarshalBinaryPrivateKey(buf []byte) (sign.PrivateKey, error) {
	sk, err := ParsePrivateKey(buf)
	if err != nil {
		return nil, err
	}
	if sk.ParamID() != s.id {
		return nil, sign.ErrTypeMismatch
	}
	return &schemePrivKey{sk}, nil
}

// --- core key types satisfy sign.PublicKey directly ---

// Scheme returns the sign.Scheme of this public key's parameter set.
func (pk *PublicKey) Scheme() sign.Scheme { return Scheme(pk.ParamID()) }

// Equal reports whether x is an XMSS public key equal to pk.
func (pk *PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*PublicKey)
	if !ok {
		return false
	}
	a, err1 := pk.MarshalBinary()
	b, err2 := o.MarshalBinary()
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// schemePrivKey adapts the stateful *PrivateKey to sign.PrivateKey. It is a
// distinct type (not *PrivateKey) because sign.PrivateKey embeds crypto.Signer,
// whose Sign(rand, digest, opts) signature would collide with the stateful
// PrivateKey.Sign(msg). The explicit Sign below shadows the promoted one and
// panics, steering callers to a Store-backed Signer.
type schemePrivKey struct{ *PrivateKey }

func (p *schemePrivKey) Scheme() sign.Scheme { return Scheme(p.PrivateKey.ParamID()) }

func (p *schemePrivKey) Public() crypto.PublicKey { return p.PrivateKey.PublicKey() }

func (p *schemePrivKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*schemePrivKey)
	if !ok {
		return false
	}
	a, err1 := p.MarshalBinary()
	b, err2 := o.MarshalBinary()
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// Sign satisfies crypto.Signer but is intentionally unsupported: XMSS is
// stateful. Use a Store-backed [Signer] instead.
func (p *schemePrivKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	panic("sign/xmss: XMSS is stateful; use a Store-backed xmss.Signer, not crypto.Signer.Sign")
}
