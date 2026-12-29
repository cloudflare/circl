package xmss

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// ErrKeyExhausted is returned when every one-time key in the tree has been
// used. Signing past this point would reuse a WOTS+ leaf and destroy security.
var ErrKeyExhausted = errors.New("xmss: private key exhausted")

// PublicKey is the stateless XMSS public key: Merkle root and public seed.
type PublicKey struct {
	Root    []byte // n bytes
	PubSeed []byte // n bytes
	p       *params
}

// PrivateKey is a STATEFUL XMSS private key. Sign advances idx; the new state
// MUST be persisted before the signature is released, or a crash can reuse a
// one-time key. See the design note in CIRCL-XMSS-DESIGN.md (Option B).
type PrivateKey struct {
	skSeed  []byte
	skPrf   []byte
	pubSeed []byte
	root    []byte
	idx     uint64
	levels  [][][]byte // cached Merkle tree
	p       *params
}

// GenerateKeyFromSeeds builds an XMSS-SHA2_10_256 key pair from explicit
// skSeed/skPrf/pubSeed (each n bytes). A seed-derived variant (SP 800-208
// DeriveKey) and other parameter sets layer on top.
func GenerateKeyFromSeeds(skSeed, skPrf, pubSeed []byte) (*PublicKey, *PrivateKey) {
	return generateKeyFromSeeds(std, skSeed, skPrf, pubSeed)
}

func generateKeyFromSeeds(p *params, skSeed, skPrf, pubSeed []byte) (*PublicKey, *PrivateKey) {
	levels := p.buildTree(skSeed, pubSeed)
	root := treeRoot(levels)
	sk := &PrivateKey{
		skSeed:  append([]byte(nil), skSeed...),
		skPrf:   append([]byte(nil), skPrf...),
		pubSeed: append([]byte(nil), pubSeed...),
		root:    root,
		levels:  levels,
		p:       p,
	}
	pk := &PublicKey{Root: root, PubSeed: append([]byte(nil), pubSeed...), p: p}
	return pk, sk
}

// Root exposes the computed Merkle root (for tests / public-key assembly).
func (sk *PrivateKey) Root() []byte { return sk.root }

// prfIndex computes R = PRF(skPrf, toByte(idx, 32)) (RFC 8391 randomizer). The
// index message is 32 bytes (PRF's 256-bit input) regardless of n; only the
// leading domain-separation prefix uses prefixLen.
func (p *params) prfIndex(skPrf []byte, idx uint64) []byte {
	return p.coreHash(toByte(prefixPRF, p.prefixLen()), skPrf, toByte(idx, 32))
}

// Sign produces an XMSS signature and advances the one-time-key index. It is
// the caller's responsibility to persist the advanced state before using the
// returned signature. Returns ErrKeyExhausted when no leaf remains.
//
// WARNING: this in-memory index advance is NOT crash-safe on its own. For
// durable reuse protection use a Signer backed by a Store, which reserves and
// persists the index BEFORE the signature is produced (see signer.go).
func (sk *PrivateKey) Sign(msg []byte) ([]byte, error) {
	sig, err := sk.signAt(sk.idx, msg)
	if err != nil {
		return nil, err
	}
	sk.idx++ // advance state (caller persists before releasing sig)
	return sig, nil
}

// signAt produces the XMSS signature for a specific one-time-key index without
// touching sk.idx. It is the stateless core shared by Sign and by a Store-backed
// Signer; the caller (or the Store) is responsible for never reusing an index.
func (sk *PrivateKey) signAt(idx uint64, msg []byte) ([]byte, error) {
	p := sk.p
	if idx >= uint64(1)<<uint(p.height) {
		return nil, ErrKeyExhausted
	}
	r := p.prfIndex(sk.skPrf, idx)
	digest := p.hashMsg(r, sk.root, idx, msg)

	var ota adrs
	ota.setType(typeOTS)
	ota.setOTS(uint32(idx))
	wsig := p.wotsSign(digest, sk.skSeed, sk.pubSeed, ota)
	ap := p.authPath(sk.levels, uint32(idx))

	sig := make([]byte, 0, p.sigSize())
	sig = append(sig, toByte(idx, 4)...)
	sig = append(sig, r...)
	sig = append(sig, wsig...)
	sig = append(sig, ap...)
	return sig, nil
}

// Verify checks an XMSS signature. Stateless; safe to register in sign/schemes.
func Verify(pk *PublicKey, msg, sig []byte) bool {
	p := pk.p
	if p == nil {
		p = std
	}
	n := p.n
	if len(sig) != p.sigSize() {
		return false
	}
	idx := uint64(binary.BigEndian.Uint32(sig[:4]))
	r := sig[4 : 4+n]
	wsig := sig[4+n : 4+n+p.wotsLen()*n]
	ap := sig[4+n+p.wotsLen()*n:]

	digest := p.hashMsg(r, pk.Root, idx, msg)

	var ota adrs
	ota.setType(typeOTS)
	ota.setOTS(uint32(idx))
	wotsPk := p.wotsPkFromSig(wsig, digest, pk.PubSeed, ota)

	var lta adrs
	lta.setType(typeLTree)
	lta.setLTree(uint32(idx))
	leafNode := p.lTree(wotsPk, pk.PubSeed, lta)

	var nodeAddr adrs
	nodeAddr.setType(typeHashTree)
	node := p.rootFromAuthPath(leafNode, ap, pk.PubSeed, uint32(idx), nodeAddr)
	return subtle.ConstantTimeCompare(node, pk.Root) == 1
}
