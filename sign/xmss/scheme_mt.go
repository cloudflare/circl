package xmss

// This file wires XMSS^MT into sign.Scheme, exactly as scheme.go does for
// single-tree XMSS: the stateless half (verification, key unmarshaling, sizes,
// names, key generation and derivation) works, while Sign PANICS and directs
// callers to the Store-backed [SignerMT], the only reuse-safe way to produce an
// XMSS^MT signature.

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"io"

	"github.com/cloudflare/circl/sign"
)

// schemeMT implements sign.Scheme for one XMSS^MT parameter set.
type schemeMT struct{ id ParamID }

// SchemeMT returns the sign.Scheme for the given XMSS^MT parameter set, or nil
// if the id is not a supported MT set.
func SchemeMT(id ParamID) sign.Scheme {
	if !MTValid(id) {
		return nil
	}
	return &schemeMT{id: id}
}

func (s *schemeMT) Name() string          { return MTName(s.id) }
func (s *schemeMT) PublicKeySize() int    { return MTPublicKeySize(s.id) }
func (s *schemeMT) PrivateKeySize() int   { return MTPrivateKeySize(s.id) }
func (s *schemeMT) SignatureSize() int    { return MTSignatureSize(s.id) }
func (s *schemeMT) SeedSize() int         { return MTSeedSize(s.id) }
func (s *schemeMT) SupportsContext() bool { return false }

func (s *schemeMT) GenerateKey() (sign.PublicKey, sign.PrivateKey, error) {
	pk, sk, err := GenerateKeyMTForParam(s.id, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return pk, &schemePrivKeyMT{sk}, nil
}

func (s *schemeMT) DeriveKey(seed []byte) (sign.PublicKey, sign.PrivateKey) {
	if len(seed) != s.SeedSize() {
		panic(sign.ErrSeedSize)
	}
	pk, sk, err := DeriveKeyMTForParam(s.id, seed)
	if err != nil {
		panic(err)
	}
	return pk, &schemePrivKeyMT{sk}
}

// Sign is unsupported: XMSS^MT is stateful. Use a Store-backed [SignerMT].
func (s *schemeMT) Sign(sign.PrivateKey, []byte, *sign.SignatureOpts) []byte {
	panic("sign/xmss: XMSS^MT is stateful; use a Store-backed xmss.SignerMT, not sign.Scheme.Sign")
}

func (s *schemeMT) Verify(pk sign.PublicKey, message, signature []byte, opts *sign.SignatureOpts) bool {
	if opts != nil && opts.Context != "" {
		panic(sign.ErrContextNotSupported)
	}
	pub, ok := pk.(*PublicKeyMT)
	if !ok || pub.ParamID() != s.id {
		panic(sign.ErrTypeMismatch)
	}
	return VerifyMT(pub, message, signature)
}

func (s *schemeMT) UnmarshalBinaryPublicKey(buf []byte) (sign.PublicKey, error) {
	pk, err := ParsePublicKeyMT(buf)
	if err != nil {
		return nil, err
	}
	if pk.ParamID() != s.id {
		return nil, sign.ErrTypeMismatch
	}
	return pk, nil
}

func (s *schemeMT) UnmarshalBinaryPrivateKey(buf []byte) (sign.PrivateKey, error) {
	sk, err := ParsePrivateKeyMT(buf)
	if err != nil {
		return nil, err
	}
	if sk.ParamID() != s.id {
		return nil, sign.ErrTypeMismatch
	}
	return &schemePrivKeyMT{sk}, nil
}

// --- core MT key types satisfy sign.PublicKey directly ---

// Scheme returns the sign.Scheme of this public key's parameter set.
func (pk *PublicKeyMT) Scheme() sign.Scheme { return SchemeMT(pk.ParamID()) }

// Equal reports whether x is an XMSS^MT public key equal to pk.
func (pk *PublicKeyMT) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*PublicKeyMT)
	if !ok {
		return false
	}
	a, err1 := pk.MarshalBinary()
	b, err2 := o.MarshalBinary()
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// schemePrivKeyMT adapts the stateful *PrivateKeyMT to sign.PrivateKey; see
// schemePrivKey for why the private key is wrapped rather than used directly.
type schemePrivKeyMT struct{ *PrivateKeyMT }

func (p *schemePrivKeyMT) Scheme() sign.Scheme { return SchemeMT(p.PrivateKeyMT.ParamID()) }

func (p *schemePrivKeyMT) Public() crypto.PublicKey { return p.PrivateKeyMT.PublicKey() }

func (p *schemePrivKeyMT) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*schemePrivKeyMT)
	if !ok {
		return false
	}
	a, err1 := p.MarshalBinary()
	b, err2 := o.MarshalBinary()
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// Sign satisfies crypto.Signer but is intentionally unsupported: use a
// Store-backed [SignerMT].
func (p *schemePrivKeyMT) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	panic("sign/xmss: XMSS^MT is stateful; use a Store-backed xmss.SignerMT, not crypto.Signer.Sign")
}
