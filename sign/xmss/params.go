package xmss

import (
	"crypto/sha256"

	"github.com/cloudflare/circl/internal/sha3"
)

// hashAlg selects the underlying hash primitive of a parameter set.
type hashAlg uint8

const (
	hashSHA2     hashAlg = iota // SHA-256, output truncated to n bytes (SP 800-208 SHA2 sets)
	hashSHAKE256                // SHAKE256 with n-byte output (SP 800-208 SHAKE256 sets)
)

// params is a fully-resolved XMSS parameter set. The Winternitz parameter is
// fixed at w=16 for every SP 800-208 set, so only n (security parameter, in
// bytes), the single-tree height and the hash primitive vary here. XMSS^MT
// layering (d>1) will add a layer count on top of this.
type params struct {
	id     ParamID
	n      int     // security parameter / hash output length in bytes (32 or 24)
	height int     // TOTAL Merkle height (10/16/20); for XMSS^MT this is split across d layers
	alg    hashAlg // underlying hash primitive
	d      int     // number of hypertree layers: 1 = single-tree XMSS, >1 = XMSS^MT
}

// layerHeight is the height of each individual tree in the hypertree:
// height for single-tree XMSS (d=1), height/d for XMSS^MT.
func (p *params) layerHeight() int { return p.height / p.d }

// indexBytes is the serialized width of the signature's leaf/sequence index:
// 4 bytes for single-tree XMSS, ceil(height/8) for XMSS^MT (RFC 8391).
func (p *params) indexBytes() int {
	if p.d == 1 {
		return 4
	}
	return (p.height + 7) / 8
}

// wotsW / wotsLogW are fixed for all SP 800-208 sets.
const (
	wotsW    = 16
	wotsLogW = 4
)

// len1 = ceil(8n / log2(w)) = 2n for w=16. len2 = 3 for every SP 800-208 set
// (w=16, n in {24,32}); kept as a method so an exotic n would still be correct
// if the table is ever extended.
func (p *params) len1() int { return 8 * p.n / wotsLogW }

func (p *params) len2() int {
	// floor( log2(len1*(w-1)) / log2(w) ) + 1, computed with integer bit math
	// since w is a power of two (log2(w)=wotsLogW).
	max := p.len1() * (wotsW - 1)
	bits := 0
	for (1 << bits) <= max {
		bits++
	}
	// bits = floor(log2(max))+1 ; divide by log2(w) and add 1
	return (bits-1)/wotsLogW + 1
}
func (p *params) wotsLen() int { return p.len1() + p.len2() }

// prefixLen is the length (in bytes) of the toByte() domain-separation prefix
// that precedes every keyed hash (F, H, H_msg, PRF, PRF_keygen).
//
// RFC 8391 uses an n-byte prefix. SP 800-208 (section 5) redefines the n=24
// (192-bit) parameter sets — SHA2_*_192 and SHAKE256_*_192 — to use a fixed
// 4-byte prefix instead (the "NIST" PRF construction). The n=32 sets keep the
// RFC n-byte prefix. This matches bwesterb/go-xmssmt (prefixLen = 4 when
// Prf==NIST, which for the standardized sets is exactly the n==24 sets).
func (p *params) prefixLen() int {
	if p.n == 24 {
		return 4
	}
	return p.n
}

// sigSize is the serialized single-tree XMSS signature length:
// idx(4) + R(n) + WOTS+(wotsLen*n) + auth path(height*n).
func (p *params) sigSize() int { return 4 + p.n + p.wotsLen()*p.n + p.height*p.n }

// coreHash is the raw keyed hash: SHA-256 truncated to n, or SHAKE256 read to n.
// For n=32 the SHA2 branch is exactly SHA-256 (byte-identical to the original
// single-set implementation, which the go-xmssmt KATs pin).
func (p *params) coreHash(chunks ...[]byte) []byte {
	switch p.alg {
	case hashSHAKE256:
		sh := sha3.NewShake256()
		for _, c := range chunks {
			_, _ = sh.Write(c)
		}
		out := make([]byte, p.n)
		_, _ = sh.Read(out)
		return out
	default: // hashSHA2
		h := sha256.New()
		for _, c := range chunks {
			h.Write(c)
		}
		return h.Sum(nil)[:p.n]
	}
}

// ParamID is the SP 800-208 / RFC 8391 numeric identifier ("oid") of a
// parameter set, serialized big-endian as the 4-byte public-key prefix.
type ParamID uint32

// RFC 8391 (§5.3) + SP 800-208 (§5.3, Table) XMSS parameter-set identifiers.
//
// VERIFICATION STATUS: all four height-10 sets — XMSS_SHA2_10_256,
// XMSS_SHA2_10_192, XMSS_SHAKE256_10_256 and XMSS_SHAKE256_10_192 — are
// KAT-verified byte-for-byte against bwesterb/go-xmssmt (primitives PRF/F/H and
// the end-to-end Merkle root); see kat_sp800208_test.go. This pins the SP
// 800-208 wire format, including the 4-byte domain prefix of the n=24 sets vs.
// the n-byte prefix of the n=32 sets (see params.prefixLen()).
//
// Height-generality is additionally pinned at h=16: XMSS_SHA2_16_256 is
// KAT-verified against go-xmssmt for the root and for full signatures (R +
// WOTS+ + auth path) at both the first and a deep interior leaf; see
// kat_h16_test.go. The full-tree build and auth-path logic are height-general,
// so the h=20 sets use the identical, verified code path — they are
// constructible, just memory- and time-heavy (~2^20 leaf hashes and a ~64 MiB
// tree). A streaming/BDS traversal would make tall-tree key generation and
// signing memory-bounded; that is a performance optimization, not a
// correctness prerequisite (bwesterb/go-xmssmt likewise builds the full subtree
// for single-tree XMSS), and is left as future work.
const (
	XMSS_SHA2_10_256     ParamID = 0x00000001
	XMSS_SHA2_16_256     ParamID = 0x00000002
	XMSS_SHA2_20_256     ParamID = 0x00000003
	XMSS_SHA2_10_192     ParamID = 0x0000000d
	XMSS_SHA2_16_192     ParamID = 0x0000000e
	XMSS_SHA2_20_192     ParamID = 0x0000000f
	XMSS_SHAKE256_10_256 ParamID = 0x00000010
	XMSS_SHAKE256_16_256 ParamID = 0x00000011
	XMSS_SHAKE256_20_256 ParamID = 0x00000012
	XMSS_SHAKE256_10_192 ParamID = 0x00000013
	XMSS_SHAKE256_16_192 ParamID = 0x00000014
	XMSS_SHAKE256_20_192 ParamID = 0x00000015
)

var paramTable = map[ParamID]*params{
	XMSS_SHA2_10_256:     {XMSS_SHA2_10_256, 32, 10, hashSHA2, 1},
	XMSS_SHA2_16_256:     {XMSS_SHA2_16_256, 32, 16, hashSHA2, 1},
	XMSS_SHA2_20_256:     {XMSS_SHA2_20_256, 32, 20, hashSHA2, 1},
	XMSS_SHA2_10_192:     {XMSS_SHA2_10_192, 24, 10, hashSHA2, 1},
	XMSS_SHA2_16_192:     {XMSS_SHA2_16_192, 24, 16, hashSHA2, 1},
	XMSS_SHA2_20_192:     {XMSS_SHA2_20_192, 24, 20, hashSHA2, 1},
	XMSS_SHAKE256_10_256: {XMSS_SHAKE256_10_256, 32, 10, hashSHAKE256, 1},
	XMSS_SHAKE256_16_256: {XMSS_SHAKE256_16_256, 32, 16, hashSHAKE256, 1},
	XMSS_SHAKE256_20_256: {XMSS_SHAKE256_20_256, 32, 20, hashSHAKE256, 1},
	XMSS_SHAKE256_10_192: {XMSS_SHAKE256_10_192, 24, 10, hashSHAKE256, 1},
	XMSS_SHAKE256_16_192: {XMSS_SHAKE256_16_192, 24, 16, hashSHAKE256, 1},
	XMSS_SHAKE256_20_192: {XMSS_SHAKE256_20_192, 24, 20, hashSHAKE256, 1},
}

// paramByID returns the parameter set for an id, or (nil,false) if unknown.
func paramByID(id ParamID) (*params, bool) {
	p, ok := paramTable[id]
	return p, ok
}

// std is the default, KAT-verified single-tree set used by the public API.
var std = paramTable[XMSS_SHA2_10_256]
