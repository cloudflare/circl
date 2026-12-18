package xmss

import "encoding/binary"

// Hash-address types, per RFC 8391 section 2.5.
const (
	typeOTS      uint32 = 0
	typeLTree    uint32 = 1
	typeHashTree uint32 = 2
)

// adrs is the 32-byte hash address (eight big-endian words) used to
// domain-separate every call to F, H and PRF. See RFC 8391 section 2.5.
type adrs [8]uint32

func (a *adrs) setLayer(x uint32)      { a[0] = x }
func (a *adrs) setTree(x uint64)       { a[1] = uint32(x >> 32); a[2] = uint32(x) }
func (a *adrs) setType(x uint32)       { a[3] = x }
func (a *adrs) setKeyAndMask(x uint32) { a[7] = x }

// OTS-address fields (type 0).
func (a *adrs) setOTS(x uint32)   { a[4] = x }
func (a *adrs) setChain(x uint32) { a[5] = x }
func (a *adrs) setHash(x uint32)  { a[6] = x }

// L-tree-address field (type 1); heights/indices below are shared with hashtree.
func (a *adrs) setLTree(x uint32) { a[4] = x }

// L-tree and hash-tree shared fields (types 1 and 2).
func (a *adrs) setTreeHeight(x uint32) { a[5] = x }
func (a *adrs) setTreeIndex(x uint32)  { a[6] = x }

// bytes serializes the address as 32 big-endian bytes.
func (a adrs) bytes() []byte {
	b := make([]byte, 32)
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint32(b[i*4:], a[i])
	}
	return b
}
