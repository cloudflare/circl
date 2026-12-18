package xmss

import "io"

// This file exposes the parameter-aware public surface used by callers and by
// the optional CIRCL sign.Scheme adapter (see the sign/ subpackage). The core
// signing/verification/tree code stays in the other files and depends only on
// the Go standard library.

// paramNames maps each supported parameter-set id to its SP 800-208 / RFC 8391
// name. Kept here (not in the table) so the table stays data-only.
var paramNames = map[ParamID]string{
	XMSS_SHA2_10_256:     "XMSS-SHA2_10_256",
	XMSS_SHA2_16_256:     "XMSS-SHA2_16_256",
	XMSS_SHA2_20_256:     "XMSS-SHA2_20_256",
	XMSS_SHA2_10_192:     "XMSS-SHA2_10_192",
	XMSS_SHA2_16_192:     "XMSS-SHA2_16_192",
	XMSS_SHA2_20_192:     "XMSS-SHA2_20_192",
	XMSS_SHAKE256_10_256: "XMSS-SHAKE256_10_256",
	XMSS_SHAKE256_16_256: "XMSS-SHAKE256_16_256",
	XMSS_SHAKE256_20_256: "XMSS-SHAKE256_20_256",
	XMSS_SHAKE256_10_192: "XMSS-SHAKE256_10_192",
	XMSS_SHAKE256_16_192: "XMSS-SHAKE256_16_192",
	XMSS_SHAKE256_20_192: "XMSS-SHAKE256_20_192",
}

// Name returns the standard name of the parameter set, or "" if unknown.
func (id ParamID) Name() string { return paramNames[id] }

// Valid reports whether the parameter set is supported by this build.
func (id ParamID) Valid() bool { _, ok := paramTable[id]; return ok }

// SeedSize is the number of random bytes DeriveKey consumes: 3n (skSeed, skPrf,
// pubSeed). Returns 0 for an unknown id.
func (id ParamID) SeedSize() int {
	if p, ok := paramTable[id]; ok {
		return 3 * p.n
	}
	return 0
}

// PublicKeySize is the serialized public-key length (oid + root + seed).
func (id ParamID) PublicKeySize() int {
	if p, ok := paramTable[id]; ok {
		return 4 + 2*p.n
	}
	return 0
}

// PrivateKeySize is the serialized private-key length (oid + idx + 3 seeds).
func (id ParamID) PrivateKeySize() int {
	if p, ok := paramTable[id]; ok {
		return privKeyMarshalSize(p)
	}
	return 0
}

// SignatureSize is the serialized signature length for the parameter set.
func (id ParamID) SignatureSize() int {
	if p, ok := paramTable[id]; ok {
		return p.sigSize()
	}
	return 0
}

// Height is the single-tree Merkle height (number of signatures = 2^Height).
func (id ParamID) Height() int {
	if p, ok := paramTable[id]; ok {
		return p.height
	}
	return 0
}

// ParamID returns the parameter-set id of the key.
func (pk *PublicKey) ParamID() ParamID {
	if pk.p == nil {
		return std.id
	}
	return pk.p.id
}

// ParamID returns the parameter-set id of the key.
func (sk *PrivateKey) ParamID() ParamID { return sk.p.id }

// PublicKey returns the verifying key corresponding to this private key.
func (sk *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{
		Root:    append([]byte(nil), sk.root...),
		PubSeed: append([]byte(nil), sk.pubSeed...),
		p:       sk.p,
	}
}

// GenerateKeyForParam creates a fresh key pair for the given parameter set,
// drawing SeedSize() random bytes from rand. Returns ErrWrongParamSet for an
// unknown id.
func GenerateKeyForParam(id ParamID, rand io.Reader) (*PublicKey, *PrivateKey, error) {
	p, ok := paramTable[id]
	if !ok {
		return nil, nil, ErrWrongParamSet
	}
	seed := make([]byte, 3*p.n)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, nil, err
	}
	pk, sk := deriveFromSeed(p, seed)
	return pk, sk, nil
}

// DeriveKeyForParam deterministically derives a key pair from a seed of exactly
// id.SeedSize() bytes (split into skSeed ‖ skPrf ‖ pubSeed). Returns an error
// for an unknown id or wrong seed length.
func DeriveKeyForParam(id ParamID, seed []byte) (*PublicKey, *PrivateKey, error) {
	p, ok := paramTable[id]
	if !ok {
		return nil, nil, ErrWrongParamSet
	}
	if len(seed) != 3*p.n {
		return nil, nil, ErrWrongSize
	}
	pk, sk := deriveFromSeed(p, seed)
	return pk, sk, nil
}

func deriveFromSeed(p *params, seed []byte) (*PublicKey, *PrivateKey) {
	n := p.n
	return generateKeyFromSeeds(p, seed[:n], seed[n:2*n], seed[2*n:3*n])
}
