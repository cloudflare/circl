package xmss

import (
	"encoding/hex"
	"testing"
)

// KATs cross-checked against bwesterb/go-xmssmt (the reference XMSS[MT]
// implementation) for the four height-10 single-tree sets. Inputs are fixed:
//
//	pubSeed[i] = i+1 ; skSeed[i] = 0x40+i ; skPrf[i] = 0x80+i
//	f/h input in[i] = i ; h right[i] = 0xf0+i ; ADRS = type OTS, all else 0.
//
// The go-xmssmt Derive() argument order is (pubSeed, skSeed, skPrf); our
// generateKeyFromSeeds() takes (skSeed, skPrf, pubSeed) — matched by role.
// These pin the SP 800-208 wire format, including the 4-byte domain prefix of
// the n=24 (192-bit) sets vs. the n-byte prefix of the n=32 (256-bit) sets.
type sp800208KAT struct {
	id            ParamID
	prf, f, h     string
	root, pubSeed string
}

var sp800208KATs = []sp800208KAT{
	{
		id:      XMSS_SHA2_10_256,
		prf:     "9e89216ec6d96aea7508d5beb56f689d229b9f3ed0e86d0f4a63292b7cd58aea",
		f:       "fc886b33b2c0afeff44612c53f0d01b28ee4dd0c506647ac4fd31575dbb68908",
		h:       "d4b164413dd90e0cec91127a06da07952e5b09a0b1fafcc2247ae3d4d50d2aac",
		root:    "4af9f1d3df840ba4409215d9cc212aca2e54d250a83cf7ebb81231ed7d7bb5e7",
		pubSeed: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
	},
	{
		id:      XMSS_SHA2_10_192,
		prf:     "2c1c521f53d25a43a1540e3a7c0551b09610952dcfcaadb6",
		f:       "fe902ce2a221e77b2f1bd2a9da01a3be454b9e85755b5132",
		h:       "69cb1097a3914937af420fc9e9ebd0f7ea2c152e5d768961",
		root:    "864b97898e5f2a97e3423d7aabc59be03b2245f8f129205d",
		pubSeed: "0102030405060708090a0b0c0d0e0f101112131415161718",
	},
	{
		id:      XMSS_SHAKE256_10_256,
		prf:     "7f1406152b8595bd55a05e7603e832f3e6304b2ed14b38c621251c12422bc7eb",
		f:       "46614db4cbba2ebcb4c752611d1bf4133c269ef1e42ec0a94c46c5df82bc62e2",
		h:       "72625685f71feb268f59aef2cc0eb549fe038b1028a1d43c54303f8421318c90",
		root:    "c56ef20df354d7633951c0ae81a8274f0825759a4a22ac2adf363482b54a82be",
		pubSeed: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
	},
	{
		id:      XMSS_SHAKE256_10_192,
		prf:     "c5943c65fc4d843a64fb8e9c2c01f0719408eb1b34a6542d",
		f:       "22269413702b60a492b15d3aaf8c89a59f7d25db3bf322fb",
		h:       "798094f1290ac5b4ec24557f57e107d637ccf81c38d0fb67",
		root:    "8a7f45fe0e7fe0c0bff336f2eaccbf6f2388e80c42c284fc",
		pubSeed: "0102030405060708090a0b0c0d0e0f101112131415161718",
	},
}

func TestSP800208KATvsGoXmssmt(t *testing.T) {
	for _, kat := range sp800208KATs {
		p, ok := paramByID(kat.id)
		if !ok {
			t.Fatalf("unknown param id %#x", kat.id)
		}
		n := p.n
		pubSeed := make([]byte, n)
		skSeed := make([]byte, n)
		skPrf := make([]byte, n)
		in := make([]byte, n)
		right := make([]byte, n)
		for i := 0; i < n; i++ {
			pubSeed[i] = byte(i + 1)
			skSeed[i] = byte(0x40 + i)
			skPrf[i] = byte(0x80 + i)
			in[i] = byte(i)
			right[i] = byte(0xf0 + i)
		}

		var a adrs
		a.setType(typeOTS)

		gotPRF := hex.EncodeToString(p.prf(pubSeed, a))
		gotF := hex.EncodeToString(p.f(in, pubSeed, a))
		gotH := hex.EncodeToString(p.h(in, right, pubSeed, a))

		pk, _ := generateKeyFromSeeds(p, skSeed, skPrf, pubSeed)
		gotRoot := hex.EncodeToString(pk.Root)
		gotPubSeed := hex.EncodeToString(pk.PubSeed)

		name := idName(kat.id)
		if gotPRF != kat.prf {
			t.Errorf("%s PRF:\n got %s\nwant %s", name, gotPRF, kat.prf)
		}
		if gotF != kat.f {
			t.Errorf("%s F:\n got %s\nwant %s", name, gotF, kat.f)
		}
		if gotH != kat.h {
			t.Errorf("%s H:\n got %s\nwant %s", name, gotH, kat.h)
		}
		if gotRoot != kat.root {
			t.Errorf("%s root:\n got %s\nwant %s", name, gotRoot, kat.root)
		}
		if gotPubSeed != kat.pubSeed {
			t.Errorf("%s pubSeed:\n got %s\nwant %s", name, gotPubSeed, kat.pubSeed)
		}
	}
}
