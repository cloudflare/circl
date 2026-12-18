package xmss

import "io"

// GenerateKey creates a fresh XMSS-SHA2_10_256 key pair, drawing the three
// n-byte secret/public seeds (skSeed, skPrf, pubSeed) from rand. Per SP 800-208
// the seeds must come from an approved RBG; pass crypto/rand.Reader in
// production.
//
// The returned private key is STATEFUL: each Sign advances its one-time-key
// index and the advanced state MUST be persisted before the signature is
// released (see PrivateKey and CIRCL-XMSS-DESIGN.md). GenerateKey itself only
// produces the in-memory key; durable state handling is the Store layer's job.
func GenerateKey(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	n := std.n
	seeds := make([]byte, 3*n)
	if _, err := io.ReadFull(rand, seeds); err != nil {
		return nil, nil, err
	}
	skSeed := seeds[:n]
	skPrf := seeds[n : 2*n]
	pubSeed := seeds[2*n : 3*n]
	pk, sk := GenerateKeyFromSeeds(skSeed, skPrf, pubSeed)
	return pk, sk, nil
}
