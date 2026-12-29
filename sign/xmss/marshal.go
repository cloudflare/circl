package xmss

import (
	"encoding/binary"
	"errors"
)

var (
	// ErrWrongParamSet is returned when a serialized key names a parameter set
	// this build does not implement.
	ErrWrongParamSet = errors.New("xmss: unknown or unsupported parameter set")
	// ErrWrongSize is returned when a serialized key has the wrong length.
	ErrWrongSize = errors.New("xmss: wrong serialized length")
)

// MarshalBinary serializes the public key as RFC 8391 appendix B.3:
//
//	unsigned int  oid        // 4 bytes, big-endian parameter-set id
//	byte          root[n]
//	byte          seed[n]    // the public seed
//
// It implements encoding.BinaryMarshaler.
func (pk *PublicKey) MarshalBinary() ([]byte, error) {
	p := pk.p
	if p == nil {
		p = std
	}
	if len(pk.Root) != p.n || len(pk.PubSeed) != p.n {
		return nil, ErrWrongSize
	}
	out := make([]byte, 4+2*p.n)
	binary.BigEndian.PutUint32(out[:4], uint32(p.id))
	copy(out[4:4+p.n], pk.Root)
	copy(out[4+p.n:], pk.PubSeed)
	return out, nil
}

// ParsePublicKey parses the RFC 8391 appendix B.3 public-key encoding produced
// by PublicKey.MarshalBinary. It validates the parameter-set id and length
// before copying, so malformed input returns an error rather than panicking.
func ParsePublicKey(data []byte) (*PublicKey, error) {
	if len(data) < 4 {
		return nil, ErrWrongSize
	}
	id := ParamID(binary.BigEndian.Uint32(data[:4]))
	p, ok := paramByID(id)
	if !ok {
		return nil, ErrWrongParamSet
	}
	if len(data) != 4+2*p.n {
		return nil, ErrWrongSize
	}
	pk := &PublicKey{
		Root:    append([]byte(nil), data[4:4+p.n]...),
		PubSeed: append([]byte(nil), data[4+p.n:]...),
		p:       p,
	}
	return pk, nil
}

// privKeyMarshalSize is the serialized length of a private key:
// oid(4) + idx(4) + skSeed(n) + skPrf(n) + pubSeed(n).
func privKeyMarshalSize(p *params) int { return 4 + 4 + 3*p.n }

// MarshalBinary serializes the minimal private-key state (oid, current index,
// and the three seeds). The Merkle tree is NOT stored — it is rebuilt from the
// seeds on parse. It implements encoding.BinaryMarshaler.
//
// SECURITY: this contains secret key material AND the one-time-key index. The
// index must be kept in sync with actual signing; prefer a Store-backed Signer
// for durable reuse protection (see signer.go).
func (sk *PrivateKey) MarshalBinary() ([]byte, error) {
	p := sk.p
	if len(sk.skSeed) != p.n || len(sk.skPrf) != p.n || len(sk.pubSeed) != p.n {
		return nil, ErrWrongSize
	}
	out := make([]byte, privKeyMarshalSize(p))
	binary.BigEndian.PutUint32(out[:4], uint32(p.id))
	binary.BigEndian.PutUint32(out[4:8], uint32(sk.idx))
	o := 8
	o += copy(out[o:], sk.skSeed)
	o += copy(out[o:], sk.skPrf)
	copy(out[o:], sk.pubSeed)
	return out, nil
}

// ParsePrivateKey parses the encoding produced by PrivateKey.MarshalBinary,
// validating the parameter-set id and length before use. It rebuilds the Merkle
// tree from the seeds (an O(2^h) operation) and restores the stored index.
func ParsePrivateKey(data []byte) (*PrivateKey, error) {
	if len(data) < 8 {
		return nil, ErrWrongSize
	}
	id := ParamID(binary.BigEndian.Uint32(data[:4]))
	p, ok := paramByID(id)
	if !ok {
		return nil, ErrWrongParamSet
	}
	if len(data) != privKeyMarshalSize(p) {
		return nil, ErrWrongSize
	}
	idx := uint64(binary.BigEndian.Uint32(data[4:8]))
	o := 8
	skSeed := data[o : o+p.n]
	skPrf := data[o+p.n : o+2*p.n]
	pubSeed := data[o+2*p.n : o+3*p.n]
	_, sk := generateKeyFromSeeds(p, skSeed, skPrf, pubSeed)
	sk.idx = idx
	return sk, nil
}
