package xmss

import (
	"encoding/binary"
	"io"
)

// This file exposes the parameter-aware public surface for XMSS^MT, mirroring
// the single-tree surface in api.go. XMSS^MT parameter ids share numeric oid
// space with single-tree XMSS (see xmssmt.go) and are therefore resolved ONLY
// through mtParamTable here — never through paramTable — so the two families
// never alias. The CIRCL sign.Scheme adapter in sign/ consumes this surface.

// mtParamNames maps each supported XMSS^MT id to its RFC 8391 section 5.3 /
// SP 800-208 name (the "H/d" form, e.g. XMSSMT-SHA2_20/2_256).
var mtParamNames = map[ParamID]string{
	XMSSMT_SHA2_20_2_256:     "XMSSMT-SHA2_20/2_256",
	XMSSMT_SHA2_20_4_256:     "XMSSMT-SHA2_20/4_256",
	XMSSMT_SHA2_40_4_256:     "XMSSMT-SHA2_40/4_256",
	XMSSMT_SHA2_20_2_192:     "XMSSMT-SHA2_20/2_192",
	XMSSMT_SHAKE256_20_2_256: "XMSSMT-SHAKE256_20/2_256",
}

// mtParams resolves an id to its XMSS^MT parameters, or nil if the id is not a
// supported MT set.
func mtParams(id ParamID) *params {
	if p, ok := mtParamTable[id]; ok {
		return p
	}
	return nil
}

// MTValid reports whether id names an XMSS^MT parameter set this build supports.
func MTValid(id ParamID) bool { _, ok := mtParamTable[id]; return ok }

// MTName returns the standard name of an XMSS^MT parameter set, or "" if the id
// is not a supported MT set.
func MTName(id ParamID) string { return mtParamNames[id] }

// MTSeedSize is the number of random bytes an MT DeriveKey consumes: 3n
// (skSeed, skPrf, pubSeed). Returns 0 for a non-MT id.
func MTSeedSize(id ParamID) int {
	if p := mtParams(id); p != nil {
		return 3 * p.n
	}
	return 0
}

// MTPublicKeySize is the serialized MT public-key length (oid + root + seed).
func MTPublicKeySize(id ParamID) int {
	if p := mtParams(id); p != nil {
		return 4 + 2*p.n
	}
	return 0
}

// MTPrivateKeySize is the serialized MT private-key length (oid + idx + 3 seeds).
func MTPrivateKeySize(id ParamID) int {
	if p := mtParams(id); p != nil {
		return privKeyMarshalSizeMT(p)
	}
	return 0
}

// MTSignatureSize is the serialized MT signature length for the parameter set.
func MTSignatureSize(id ParamID) int {
	if p := mtParams(id); p != nil {
		return p.sigSizeMT()
	}
	return 0
}

// MTHeight is the total hypertree height H (number of signatures = 2^H).
func MTHeight(id ParamID) int {
	if p := mtParams(id); p != nil {
		return p.height
	}
	return 0
}

// MTLayers is the number of hypertree layers d.
func MTLayers(id ParamID) int {
	if p := mtParams(id); p != nil {
		return p.d
	}
	return 0
}

// ParamID returns the parameter-set id of the key.
func (pk *PublicKeyMT) ParamID() ParamID { return pk.p.id }

// PublicKey returns the verifying key corresponding to this private key.
func (sk *PrivateKeyMT) PublicKey() *PublicKeyMT {
	return &PublicKeyMT{
		Root:    append([]byte(nil), sk.root...),
		PubSeed: append([]byte(nil), sk.pubSeed...),
		p:       sk.p,
	}
}

// GenerateKeyMTForParam creates a fresh XMSS^MT key pair for the given parameter
// set, drawing MTSeedSize(id) random bytes from rand. Returns ErrWrongParamSet
// for a non-MT id.
func GenerateKeyMTForParam(id ParamID, rand io.Reader) (*PublicKeyMT, *PrivateKeyMT, error) {
	p, ok := mtParamByID(id)
	if !ok {
		return nil, nil, ErrWrongParamSet
	}
	seed := make([]byte, 3*p.n)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, nil, err
	}
	return GenerateKeyMTFromSeeds(id, seed[:p.n], seed[p.n:2*p.n], seed[2*p.n:3*p.n])
}

// DeriveKeyMTForParam deterministically derives an XMSS^MT key pair from a seed
// of exactly MTSeedSize(id) bytes (split into skSeed ‖ skPrf ‖ pubSeed).
func DeriveKeyMTForParam(id ParamID, seed []byte) (*PublicKeyMT, *PrivateKeyMT, error) {
	p, ok := mtParamByID(id)
	if !ok {
		return nil, nil, ErrWrongParamSet
	}
	if len(seed) != 3*p.n {
		return nil, nil, ErrWrongSize
	}
	return GenerateKeyMTFromSeeds(id, seed[:p.n], seed[p.n:2*p.n], seed[2*p.n:3*p.n])
}

// privKeyMarshalSizeMT is the serialized length of an XMSS^MT private key:
// oid(4) + idx(8) + skSeed(n) + skPrf(n) + pubSeed(n). The index is 8 bytes
// (vs 4 for single-tree) because the hypertree sequence number can exceed 2^32.
func privKeyMarshalSizeMT(p *params) int { return 4 + 8 + 3*p.n }

// MarshalBinary serializes the minimal XMSS^MT private-key state (oid, current
// sequence number, and the three seeds). The hypertree is NOT stored — it is
// rebuilt from the seeds on parse. Implements encoding.BinaryMarshaler.
//
// SECURITY: this contains secret key material AND the one-time-key index. The
// index must be kept in sync with actual signing; prefer a Store-backed
// SignerMT for durable reuse protection (see signer.go).
func (sk *PrivateKeyMT) MarshalBinary() ([]byte, error) {
	p := sk.p
	if len(sk.skSeed) != p.n || len(sk.skPrf) != p.n || len(sk.pubSeed) != p.n {
		return nil, ErrWrongSize
	}
	out := make([]byte, privKeyMarshalSizeMT(p))
	binary.BigEndian.PutUint32(out[:4], uint32(p.id))
	binary.BigEndian.PutUint64(out[4:12], sk.idx)
	o := 12
	o += copy(out[o:], sk.skSeed)
	o += copy(out[o:], sk.skPrf)
	copy(out[o:], sk.pubSeed)
	return out, nil
}

// ParsePrivateKeyMT parses the encoding produced by PrivateKeyMT.MarshalBinary,
// validating the parameter-set id and length before use. It rebuilds the
// hypertree's top-layer root from the seeds and restores the stored index.
func ParsePrivateKeyMT(data []byte) (*PrivateKeyMT, error) {
	if len(data) < 12 {
		return nil, ErrWrongSize
	}
	id := ParamID(binary.BigEndian.Uint32(data[:4]))
	p, ok := mtParamByID(id)
	if !ok {
		return nil, ErrWrongParamSet
	}
	if len(data) != privKeyMarshalSizeMT(p) {
		return nil, ErrWrongSize
	}
	idx := binary.BigEndian.Uint64(data[4:12])
	o := 12
	skSeed := data[o : o+p.n]
	skPrf := data[o+p.n : o+2*p.n]
	pubSeed := data[o+2*p.n : o+3*p.n]
	_, sk, err := GenerateKeyMTFromSeeds(id, skSeed, skPrf, pubSeed)
	if err != nil {
		return nil, err
	}
	sk.idx = idx
	return sk, nil
}
