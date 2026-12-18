package xmss

// Merkle-tree construction for single-tree XMSS (RFC 8391 section 4.1.3):
// L-tree compression of each WOTS+ public key into a leaf, then a binary hash
// tree up to the root. Parameterized by n/height via the *params receiver.

// lTree compresses a wotsLen*n-byte WOTS+ public key into a single n-byte leaf.
// a must be an L-tree address with the leaf index already set via setLTree;
// lTree drives the height/index fields itself.
func (p *params) lTree(wotsPk, pubSeed []byte, a adrs) []byte {
	wotsLen := p.wotsLen()
	nodes := make([][]byte, wotsLen)
	for i := 0; i < wotsLen; i++ {
		nodes[i] = make([]byte, p.n)
		copy(nodes[i], wotsPk[i*p.n:(i+1)*p.n])
	}
	l := uint32(wotsLen)
	var height uint32
	for l > 1 {
		a.setTreeHeight(height)
		parents := l >> 1
		for i := uint32(0); i < parents; i++ {
			a.setTreeIndex(i)
			nodes[i] = p.h(nodes[2*i], nodes[2*i+1], pubSeed, a)
		}
		if l&1 == 1 {
			nodes[l>>1] = nodes[l-1] // carry the unpaired node up
			l = (l >> 1) + 1
		} else {
			l >>= 1
		}
		height++
	}
	return nodes[0]
}

// genLeaf builds the leaf at index leafIdx in the single-tree (layer 0, tree 0).
func (p *params) genLeaf(skSeed, pubSeed []byte, leafIdx uint32) []byte {
	return p.genLeafAt(skSeed, pubSeed, leafIdx, 0, 0)
}

// genLeafAt builds the leaf at leafIdx within the tree identified by the
// hypertree (layer, treeAddr): a WOTS+ public key compressed by an L-tree. For
// single-tree XMSS layer and treeAddr are 0, which zeroes the ADRS layer/tree
// words and reproduces the KAT-verified single-tree behavior exactly.
func (p *params) genLeafAt(skSeed, pubSeed []byte, leafIdx uint32, layer uint32, treeAddr uint64) []byte {
	var ota adrs
	ota.setLayer(layer)
	ota.setTree(treeAddr)
	ota.setType(typeOTS)
	ota.setOTS(leafIdx)
	var lta adrs
	lta.setLayer(layer)
	lta.setTree(treeAddr)
	lta.setType(typeLTree)
	lta.setLTree(leafIdx)
	return p.lTree(p.wotsPkGen(skSeed, pubSeed, ota), pubSeed, lta)
}

// buildTree builds the single-tree (layer 0, tree 0); see buildTreeAt.
func (p *params) buildTree(skSeed, pubSeed []byte) [][][]byte {
	return p.buildTreeAt(skSeed, pubSeed, 0, 0)
}

// buildTreeAt returns all levels of the layerHeight()-tall tree identified by
// (layer, treeAddr): levels[0] are the 2^layerHeight leaves, levels[top][0] is
// the tree root. This is a full-tree build (height-general and KAT-verified
// through h=16; see kat_h16_test.go), matching how the go-xmssmt reference
// builds a single XMSS subtree. For single-tree XMSS (layer=0, treeAddr=0) the
// ADRS layer/tree words are zero. A streaming/BDS traversal to make tall trees
// memory-bounded is a performance optimization left as future work.
func (p *params) buildTreeAt(skSeed, pubSeed []byte, layer uint32, treeAddr uint64) [][][]byte {
	treeHeight := uint32(p.layerHeight())
	levels := make([][][]byte, treeHeight+1)
	nLeaves := uint32(1) << treeHeight
	levels[0] = make([][]byte, nLeaves)
	for i := uint32(0); i < nLeaves; i++ {
		levels[0][i] = p.genLeafAt(skSeed, pubSeed, i, layer, treeAddr)
	}
	var nodeAddr adrs
	nodeAddr.setLayer(layer)
	nodeAddr.setTree(treeAddr)
	nodeAddr.setType(typeHashTree)
	for hgt := uint32(1); hgt <= treeHeight; hgt++ {
		cnt := uint32(1) << (treeHeight - hgt)
		levels[hgt] = make([][]byte, cnt)
		nodeAddr.setTreeHeight(hgt - 1)
		for i := uint32(0); i < cnt; i++ {
			nodeAddr.setTreeIndex(i)
			levels[hgt][i] = p.h(levels[hgt-1][2*i], levels[hgt-1][2*i+1], pubSeed, nodeAddr)
		}
	}
	return levels
}

func treeRoot(levels [][][]byte) []byte { return levels[len(levels)-1][0] }

// authPath returns the layerHeight sibling nodes authenticating the given leaf.
func (p *params) authPath(levels [][][]byte, leaf uint32) []byte {
	treeHeight := uint32(p.layerHeight())
	ap := make([]byte, 0, treeHeight*uint32(p.n))
	node := leaf
	for i := uint32(0); i < treeHeight; i++ {
		ap = append(ap, levels[i][node^1]...)
		node >>= 1
	}
	return ap
}

// rootFromAuthPath climbs an auth path from a leaf node to the tree root,
// hashing with the hash-tree ADRS nodeAddr (whose layer/tree/type the caller has
// already set). leaf is the leaf index within the tree; ap is layerHeight*n
// sibling nodes. Shared by single-tree Verify and XMSS^MT verification.
func (p *params) rootFromAuthPath(leafNode, ap, pubSeed []byte, leaf uint32, nodeAddr adrs) []byte {
	n := uint32(p.n)
	node := leafNode
	idx := leaf
	for hgt := uint32(0); hgt < uint32(p.layerHeight()); hgt++ {
		nodeAddr.setTreeHeight(hgt)
		nodeAddr.setTreeIndex(idx >> 1)
		sibling := ap[hgt*n : (hgt+1)*n]
		if idx&1 == 0 {
			node = p.h(node, sibling, pubSeed, nodeAddr)
		} else {
			node = p.h(sibling, node, pubSeed, nodeAddr)
		}
		idx >>= 1
	}
	return node
}
