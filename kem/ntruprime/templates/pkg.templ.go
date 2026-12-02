// +build ignore
// The previous line (and this one up to the warning below) is removed by the
// template generator.

// Code generated from pkg.templ.go. DO NOT EDIT.

// Package {{.Name}} implements the IND-CCA2 secure key encapsulation mechanism
// {{.Name}} ({{if .LPR}}NTRU LPRime{{else}}Streamlined NTRU Prime{{end}}) as submitted to round 3 of the NIST PQC
// competition (https://ntruprime.cr.yp.to/nist/ntruprime-20201007.pdf).
//
// GenerateKeyPair, EncapsulateTo and DecapsulateTo are byte-compatible with
// the round-3 reference implementation.
{{- if .LPR}}
//
// Encapsulation runs AES-256-CTR (crypto/aes) keyed by a hash of the secret
// input. Decapsulation decrypts the received, possibly attacker-chosen,
// ciphertext and then does the same with the result. crypto/aes is
// constant-time only when Go uses hardware AES (amd64 AES-NI, arm64 ARMv8
// Crypto Extensions, ppc64x, s390x). It is table-based, and leaks its key
// through cache timing, on other CPUs, under GOOS=js GOARCH=wasm, and in any
// build with -tags purego. In decapsulation, that leak acts as a
// chosen-ciphertext decryption oracle that can lead to private-key recovery.
// Do not use ntrulpr where an attacker can submit ciphertexts and measure
// timing unless hardware AES is guaranteed.
//
// In encapsulation, the same leak reveals the secret input and therefore the
// shared key. The caveat applies wherever an attacker can measure the timing
// of encapsulation or decapsulation. Disabling hardware AES via
// GODEBUG=cpu.aes=off has the same effect as lacking it.
{{- end}}
package {{.Name}}

import (
	cryptoRand "crypto/rand"
	"io"

	"github.com/cloudflare/circl/internal/sha3"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/ntruprime/{{.Name}}/internal"
)

const (
	// KeySeedSize is the size of the seed for NewKeyFromSeed. The seed is
	// expanded with SHAKE256; see NewKeyFromSeed.
	KeySeedSize = 32

	// EncapsulationSeedSize is the size of the seed for EncapsulateTo.
{{- if .LPR}}
	// The seed is the 32-byte encoding of the 256-bit input r: bit i of r is
	// bit i%8 of byte i/8.
{{- else}}
	// The seed is read as {{.P}} little-endian uint32 words, which are fed to
	// Short_fromlist to obtain the short polynomial r.
{{- end}}
	EncapsulationSeedSize = internal.EncapsulationSeedSize

	// SharedKeySize is the size of the established shared key.
	SharedKeySize = internal.SharedKeySize

	// CiphertextSize is the size of the encapsulated shared key.
	CiphertextSize = internal.CiphertextSize

	// PublicKeySize is the size of a packed public key.
	PublicKeySize = internal.PublicKeySize

	// PrivateKeySize is the size of a packed private key.
	PrivateKeySize = internal.PrivateKeySize
)

// PublicKey is the type of {{.Name}} public key.
type PublicKey internal.PublicKey

// PrivateKey is the type of {{.Name}} private key.
type PrivateKey internal.PrivateKey

// NewKeyFromSeed derives a public/private key pair deterministically from
// the given seed.
//
// The seed is expanded with SHAKE256, after absorbing the scheme name
// "{{.Name}}" and a zero byte, into the randomness stream consumed by
// GenerateKeyPair. The name separates the parameter sets, so that the same
// seed yields unrelated keys under each of them. This derivation is
// specific to CIRCL and is not part of the NTRU Prime specification.
{{- if not .LPR}}
//
// Key generation draws candidates for g until one is invertible modulo 3,
// as in the reference, so its running time depends on the seed. The timing
// reveals only how many candidates were discarded: the key is computed from
// later SHAKE256 output, independent of them.
{{- end}}
//
// Panics if seed is not of length KeySeedSize.
func NewKeyFromSeed(seed []byte) (*PublicKey, *PrivateKey) {
	if len(seed) != KeySeedSize {
		panic("seed must be of length KeySeedSize")
	}

	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("{{.Name}}\x00"))
	_, _ = xof.Write(seed)
	pk, sk, err := internal.GenerateKeyPair(&xof)
	if err != nil {
		panic(err) // unreachable: SHAKE256 output never runs out
	}
	return (*PublicKey)(pk), (*PrivateKey)(sk)
}

// GenerateKeyPair generates public and private keys using entropy from rand.
// If rand is nil, crypto/rand.Reader will be used.
//
// The reads from rand follow the randombytes calls of the reference
// implementation, except that {{.P}} consecutive 4-byte reads are one read
// of 4*{{.P}} bytes.
//
// Errors from io.ReadFull(rand, …) are returned unchanged.
func GenerateKeyPair(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	if rand == nil {
		rand = cryptoRand.Reader
	}
	pk, sk, err := internal.GenerateKeyPair(rand)
	if err != nil {
		return nil, nil, err
	}
	return (*PublicKey)(pk), (*PrivateKey)(sk), nil
}

// EncapsulateTo generates a shared key and ciphertext that contains it
// for the public key using randomness from seed and writes the shared key
// to ss and ciphertext to ct.
//
// Panics if ss, ct or seed are not of length SharedKeySize, CiphertextSize
// and EncapsulationSeedSize respectively.
//
// seed may be nil, in which case crypto/rand.Reader is used to generate one.
func (pk *PublicKey) EncapsulateTo(ct, ss, seed []byte) {
	if seed == nil {
		seed = make([]byte, EncapsulationSeedSize)
		if _, err := cryptoRand.Read(seed); err != nil {
			panic(err)
		}
	} else if len(seed) != EncapsulationSeedSize {
		panic("seed must be of length EncapsulationSeedSize")
	}

	if len(ct) != CiphertextSize {
		panic("ct must be of length CiphertextSize")
	}

	if len(ss) != SharedKeySize {
		panic("ss must be of length SharedKeySize")
	}

	(*internal.PublicKey)(pk).EncapsulateTo(
		(*[CiphertextSize]byte)(ct),
		(*[SharedKeySize]byte)(ss),
		(*[EncapsulationSeedSize]byte)(seed),
	)
}

// DecapsulateTo computes the shared key which is encapsulated in ct
// for the private key.
//
// Panics if ct or ss are not of length CiphertextSize and SharedKeySize
// respectively.
func (sk *PrivateKey) DecapsulateTo(ss, ct []byte) {
	if len(ct) != CiphertextSize {
		panic("ct must be of length CiphertextSize")
	}

	if len(ss) != SharedKeySize {
		panic("ss must be of length SharedKeySize")
	}

	(*internal.PrivateKey)(sk).DecapsulateTo(
		(*[SharedKeySize]byte)(ss),
		(*[CiphertextSize]byte)(ct),
	)
}

// Pack packs sk to buf.
//
// Panics if buf is not of size PrivateKeySize.
func (sk *PrivateKey) Pack(buf []byte) {
	if len(buf) != PrivateKeySize {
		panic("buf must be of length PrivateKeySize")
	}
	(*internal.PrivateKey)(sk).Pack((*[PrivateKeySize]byte)(buf))
}

// Unpack unpacks sk from buf.
//
// Returns kem.ErrPrivKeySize if buf is not of size PrivateKeySize, and
// kem.ErrPrivKey if buf is not a valid private key.
func (sk *PrivateKey) Unpack(buf []byte) error {
	if len(buf) != PrivateKeySize {
		return kem.ErrPrivKeySize
	}
	return (*internal.PrivateKey)(sk).Unpack((*[PrivateKeySize]byte)(buf))
}

// Pack packs pk to buf.
//
// Panics if buf is not of size PublicKeySize.
func (pk *PublicKey) Pack(buf []byte) {
	if len(buf) != PublicKeySize {
		panic("buf must be of length PublicKeySize")
	}
	(*internal.PublicKey)(pk).Pack((*[PublicKeySize]byte)(buf))
}

// Unpack unpacks pk from buf.
//
// Returns kem.ErrPubKeySize if buf is not of size PublicKeySize, and
// kem.ErrPubKey if buf is not the canonical encoding of a public key.
func (pk *PublicKey) Unpack(buf []byte) error {
	if len(buf) != PublicKeySize {
		return kem.ErrPubKeySize
	}
	return (*internal.PublicKey)(pk).Unpack((*[PublicKeySize]byte)(buf))
}

// Boilerplate down below for the KEM scheme API.

type scheme struct{}

var sch kem.Scheme = &scheme{}

// Scheme returns a KEM interface.
func Scheme() kem.Scheme { return sch }

func (*scheme) Name() string               { return "{{.Name}}" }
func (*scheme) PublicKeySize() int         { return PublicKeySize }
func (*scheme) PrivateKeySize() int        { return PrivateKeySize }
func (*scheme) SeedSize() int              { return KeySeedSize }
func (*scheme) SharedKeySize() int         { return SharedKeySize }
func (*scheme) CiphertextSize() int        { return CiphertextSize }
func (*scheme) EncapsulationSeedSize() int { return EncapsulationSeedSize }

// Scheme returns the KEM scheme of the private key.
func (sk *PrivateKey) Scheme() kem.Scheme { return sch }

// Scheme returns the KEM scheme of the public key.
func (pk *PublicKey) Scheme() kem.Scheme { return sch }

// MarshalBinary returns the packed private key.
func (sk *PrivateKey) MarshalBinary() ([]byte, error) {
	var ret [PrivateKeySize]byte
	sk.Pack(ret[:])
	return ret[:], nil
}

// Equal reports whether sk and other are the same private key.
func (sk *PrivateKey) Equal(other kem.PrivateKey) bool {
	oth, ok := other.(*PrivateKey)
	if !ok {
		return false
	}
	return (*internal.PrivateKey)(sk).Equal((*internal.PrivateKey)(oth))
}

// Equal reports whether pk and other are the same public key.
func (pk *PublicKey) Equal(other kem.PublicKey) bool {
	oth, ok := other.(*PublicKey)
	if !ok {
		return false
	}
	return (*internal.PublicKey)(pk).Equal((*internal.PublicKey)(oth))
}

// Public returns the public key corresponding to sk.
func (sk *PrivateKey) Public() kem.PublicKey {
	return (*PublicKey)((*internal.PrivateKey)(sk).Public())
}

// MarshalBinary returns the packed public key.
func (pk *PublicKey) MarshalBinary() ([]byte, error) {
	var ret [PublicKeySize]byte
	pk.Pack(ret[:])
	return ret[:], nil
}

func (*scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	return GenerateKeyPair(cryptoRand.Reader)
}

func (*scheme) DeriveKeyPair(seed []byte) (kem.PublicKey, kem.PrivateKey) {
	if len(seed) != KeySeedSize {
		panic(kem.ErrSeedSize)
	}
	return NewKeyFromSeed(seed)
}

func (*scheme) Encapsulate(pk kem.PublicKey) (ct, ss []byte, err error) {
	ct = make([]byte, CiphertextSize)
	ss = make([]byte, SharedKeySize)

	pub, ok := pk.(*PublicKey)
	if !ok {
		return nil, nil, kem.ErrTypeMismatch
	}
	pub.EncapsulateTo(ct, ss, nil)
	return
}

func (*scheme) EncapsulateDeterministically(pk kem.PublicKey, seed []byte) (
	ct, ss []byte, err error) {
	if len(seed) != EncapsulationSeedSize {
		return nil, nil, kem.ErrSeedSize
	}

	ct = make([]byte, CiphertextSize)
	ss = make([]byte, SharedKeySize)

	pub, ok := pk.(*PublicKey)
	if !ok {
		return nil, nil, kem.ErrTypeMismatch
	}
	pub.EncapsulateTo(ct, ss, seed)
	return
}

func (*scheme) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	if len(ct) != CiphertextSize {
		return nil, kem.ErrCiphertextSize
	}

	priv, ok := sk.(*PrivateKey)
	if !ok {
		return nil, kem.ErrTypeMismatch
	}
	ss := make([]byte, SharedKeySize)
	priv.DecapsulateTo(ss, ct)
	return ss, nil
}

func (*scheme) UnmarshalBinaryPublicKey(buf []byte) (kem.PublicKey, error) {
	var ret PublicKey
	if err := ret.Unpack(buf); err != nil {
		return nil, err
	}
	return &ret, nil
}

func (*scheme) UnmarshalBinaryPrivateKey(buf []byte) (kem.PrivateKey, error) {
	var ret PrivateKey
	if err := ret.Unpack(buf); err != nil {
		return nil, err
	}
	return &ret, nil
}
