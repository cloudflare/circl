package xmss

import (
	"crypto/subtle"
	"encoding/binary"
)

// XMSS^MT (RFC 8391 section 4.2 / NIST SP 800-208) is a hypertree of d layers.
// Every layer is an ordinary XMSS tree of height h' = H/d whose leaves are
// L-tree-compressed WOTS+ public keys. Layer 0's WOTS+ keys sign the message
// digest; each higher layer's WOTS+ keys sign the root of the tree directly
// below. A single randomizer R and the overall (top-layer) root are used to
// hash the message, exactly as in single-tree XMSS — so prfIndex and hashMsg
// are reused unchanged.
//
// Per-operation cost is only d trees of 2^h' leaves (not 2^H): XMSS^MT is how
// one gets a very tall effective tree without ever materializing it.

// MT parameter-set identifiers (RFC 8391 section 5.3 / SP 800-208). These share
// numeric oid space with single-tree XMSS and are disambiguated by context, so
// MT keys/signatures are only ever looked up in mtParamTable.
const (
	XMSSMT_SHA2_20_2_256     ParamID = 0x00000001 // H=20, d=2, h'=10
	XMSSMT_SHA2_20_4_256     ParamID = 0x00000002 // H=20, d=4, h'=5
	XMSSMT_SHA2_40_4_256     ParamID = 0x00000004 // H=40, d=4, h'=10
	XMSSMT_SHA2_20_2_192     ParamID = 0x00000021 // H=20, d=2, h'=10, n=24 (NIST prefix)
	XMSSMT_SHAKE256_20_2_256 ParamID = 0x00000029 // H=20, d=2, h'=10, SHAKE256
)

var mtParamTable = map[ParamID]*params{
	XMSSMT_SHA2_20_2_256:     {XMSSMT_SHA2_20_2_256, 32, 20, hashSHA2, 2},
	XMSSMT_SHA2_20_4_256:     {XMSSMT_SHA2_20_4_256, 32, 20, hashSHA2, 4},
	XMSSMT_SHA2_40_4_256:     {XMSSMT_SHA2_40_4_256, 32, 40, hashSHA2, 4},
	XMSSMT_SHA2_20_2_192:     {XMSSMT_SHA2_20_2_192, 24, 20, hashSHA2, 2},
	XMSSMT_SHAKE256_20_2_256: {XMSSMT_SHAKE256_20_2_256, 32, 20, hashSHAKE256, 2},
}

func mtParamByID(id ParamID) (*params, bool) {
	p, ok := mtParamTable[id]
	return p, ok
}

// PublicKeyMT is an XMSS^MT public key: the hypertree root and the public seed.
type PublicKeyMT struct {
	Root    []byte
	PubSeed []byte
	p       *params
}

// PrivateKeyMT is a STATEFUL XMSS^MT private key. As with single-tree XMSS, the
// advanced index must be persisted before a signature is released; use a
// Store-backed SignerMT for durable reuse protection.
type PrivateKeyMT struct {
	skSeed  []byte
	skPrf   []byte
	pubSeed []byte
	root    []byte
	idx     uint64
	p       *params
}

// sigSizeMT is the serialized XMSS^MT signature length:
// idx(indexBytes) + R(n) + d*(WOTS+(wotsLen*n) + authPath(h'*n)).
func (p *params) sigSizeMT() int {
	perLayer := p.wotsLen()*p.n + p.layerHeight()*p.n
	return p.indexBytes() + p.n + p.d*perLayer
}

// GenerateKeyMTFromSeeds builds an XMSS^MT key pair from explicit seeds. The
// hypertree root is the root of the top layer's single tree (tree address 0).
func GenerateKeyMTFromSeeds(id ParamID, skSeed, skPrf, pubSeed []byte) (*PublicKeyMT, *PrivateKeyMT, error) {
	p, ok := mtParamByID(id)
	if !ok {
		return nil, nil, ErrWrongParamSet
	}
	if len(skSeed) != p.n || len(skPrf) != p.n || len(pubSeed) != p.n {
		return nil, nil, ErrWrongSize
	}
	topLevels := p.buildTreeAt(skSeed, pubSeed, uint32(p.d-1), 0)
	root := treeRoot(topLevels)
	pk := &PublicKeyMT{Root: root, PubSeed: append([]byte(nil), pubSeed...), p: p}
	sk := &PrivateKeyMT{
		skSeed:  append([]byte(nil), skSeed...),
		skPrf:   append([]byte(nil), skPrf...),
		pubSeed: append([]byte(nil), pubSeed...),
		root:    root,
		p:       p,
	}
	return pk, sk, nil
}

// Root exposes the hypertree root.
func (sk *PrivateKeyMT) Root() []byte { return sk.root }

// ParamID returns the parameter-set id.
func (sk *PrivateKeyMT) ParamID() ParamID { return sk.p.id }

// Sign produces an XMSS^MT signature at the current index and advances it. The
// in-memory advance is NOT crash-safe; use a Store-backed SignerMT for durable
// reuse protection.
func (sk *PrivateKeyMT) Sign(msg []byte) ([]byte, error) {
	sig, err := sk.signAt(sk.idx, msg)
	if err != nil {
		return nil, err
	}
	sk.idx++
	return sig, nil
}

// signAt produces the XMSS^MT signature for a specific index without touching
// sk.idx. The caller (or a Store) must ensure no index is ever reused.
func (sk *PrivateKeyMT) signAt(idx uint64, msg []byte) ([]byte, error) {
	p := sk.p
	if idx >= uint64(1)<<uint(p.height) {
		return nil, ErrKeyExhausted
	}
	h := uint(p.layerHeight())
	mask := uint64(1)<<h - 1

	r := p.prfIndex(sk.skPrf, idx)
	digest := p.hashMsg(r, sk.root, idx, msg)

	sig := make([]byte, 0, p.sigSizeMT())
	sig = append(sig, toByte(idx, p.indexBytes())...)
	sig = append(sig, r...)

	toSign := digest
	for layer := 0; layer < p.d; layer++ {
		treeAddr := idx >> (uint(layer+1) * h)
		leaf := uint32((idx >> (uint(layer) * h)) & mask)

		levels := p.buildTreeAt(sk.skSeed, sk.pubSeed, uint32(layer), treeAddr)

		var ota adrs
		ota.setLayer(uint32(layer))
		ota.setTree(treeAddr)
		ota.setType(typeOTS)
		ota.setOTS(leaf)
		wsig := p.wotsSign(toSign, sk.skSeed, sk.pubSeed, ota)
		ap := p.authPath(levels, leaf)

		sig = append(sig, wsig...)
		sig = append(sig, ap...)

		toSign = treeRoot(levels) // the next layer up signs this tree's root
	}
	return sig, nil
}

// VerifyMT checks an XMSS^MT signature. Stateless.
func (p *params) verifyMT(pk *PublicKeyMT, msg, sig []byte) bool {
	n := p.n
	if len(sig) != p.sigSizeMT() {
		return false
	}
	h := uint(p.layerHeight())
	mask := uint64(1)<<h - 1
	ib := p.indexBytes()

	var idx uint64
	for i := 0; i < ib; i++ {
		idx = idx<<8 | uint64(sig[i])
	}
	off := ib
	r := sig[off : off+n]
	off += n

	digest := p.hashMsg(r, pk.Root, idx, msg)
	wotsBytes := p.wotsLen() * n
	apBytes := p.layerHeight() * n

	node := digest
	for layer := 0; layer < p.d; layer++ {
		treeAddr := idx >> (uint(layer+1) * h)
		leaf := uint32((idx >> (uint(layer) * h)) & mask)

		if off+wotsBytes+apBytes > len(sig) {
			return false
		}
		wsig := sig[off : off+wotsBytes]
		off += wotsBytes
		ap := sig[off : off+apBytes]
		off += apBytes

		var ota adrs
		ota.setLayer(uint32(layer))
		ota.setTree(treeAddr)
		ota.setType(typeOTS)
		ota.setOTS(leaf)
		wotsPk := p.wotsPkFromSig(wsig, node, pk.PubSeed, ota)

		var lta adrs
		lta.setLayer(uint32(layer))
		lta.setTree(treeAddr)
		lta.setType(typeLTree)
		lta.setLTree(leaf)
		leafNode := p.lTree(wotsPk, pk.PubSeed, lta)

		var nodeAddr adrs
		nodeAddr.setLayer(uint32(layer))
		nodeAddr.setTree(treeAddr)
		nodeAddr.setType(typeHashTree)
		node = p.rootFromAuthPath(leafNode, ap, pk.PubSeed, leaf, nodeAddr)
	}
	return subtle.ConstantTimeCompare(node, pk.Root) == 1
}

// VerifyMT checks an XMSS^MT signature under pk.
func VerifyMT(pk *PublicKeyMT, msg, sig []byte) bool {
	if pk == nil || pk.p == nil {
		return false
	}
	return pk.p.verifyMT(pk, msg, sig)
}

// MarshalBinary serializes the XMSS^MT public key as oid(4) ‖ root ‖ seed.
func (pk *PublicKeyMT) MarshalBinary() ([]byte, error) {
	p := pk.p
	if len(pk.Root) != p.n || len(pk.PubSeed) != p.n {
		return nil, ErrWrongSize
	}
	out := make([]byte, 4+2*p.n)
	binary.BigEndian.PutUint32(out[:4], uint32(p.id))
	copy(out[4:4+p.n], pk.Root)
	copy(out[4+p.n:], pk.PubSeed)
	return out, nil
}

// ParsePublicKeyMT parses the encoding produced by PublicKeyMT.MarshalBinary.
func ParsePublicKeyMT(data []byte) (*PublicKeyMT, error) {
	if len(data) < 4 {
		return nil, ErrWrongSize
	}
	id := ParamID(binary.BigEndian.Uint32(data[:4]))
	p, ok := mtParamByID(id)
	if !ok {
		return nil, ErrWrongParamSet
	}
	if len(data) != 4+2*p.n {
		return nil, ErrWrongSize
	}
	return &PublicKeyMT{
		Root:    append([]byte(nil), data[4:4+p.n]...),
		PubSeed: append([]byte(nil), data[4+p.n:]...),
		p:       p,
	}, nil
}
