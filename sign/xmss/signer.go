package xmss

// Signer is the safe, stateful XMSS signing API. It couples a PrivateKey with a
// Store so that the one-time-key index is reserved and durably persisted BEFORE
// each signature is produced. This is the reuse-safe counterpart to the bare
// PrivateKey.Sign (whose in-memory advance is not crash-safe) and to the
// stateless sign.Scheme.Sign (which cannot be made safe and therefore panics).
//
// Typical use:
//
//	store, _ := xmss.OpenFileStore("key.idx", uint64(1)<<height)
//	signer := xmss.NewSigner(sk, store)
//	sig, err := signer.Sign(msg) // index is on disk before sig exists
type Signer struct {
	sk    *PrivateKey
	store Store
}

// NewSigner binds a private key to a Store. The Store is the single source of
// truth for which leaf index is used next; the PrivateKey's own idx field is
// not consulted by Signer.Sign.
func NewSigner(sk *PrivateKey, store Store) *Signer {
	return &Signer{sk: sk, store: store}
}

// Sign reserves (and durably persists, if the Store is durable) the next unused
// leaf index, then produces the signature at that index. Because the reservation
// happens first, a crash between reservation and signing can only waste an index,
// never reuse one. Returns the Store's error (e.g. ErrStoreExhausted) or
// ErrKeyExhausted if the reserved index is outside the key's tree.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	idx, err := s.store.ReserveNext()
	if err != nil {
		return nil, err
	}
	return s.sk.signAt(idx, msg)
}

// PublicKey returns the verifying key for this signer.
func (s *Signer) PublicKey() *PublicKey {
	return &PublicKey{
		Root:    append([]byte(nil), s.sk.root...),
		PubSeed: append([]byte(nil), s.sk.pubSeed...),
		p:       s.sk.p,
	}
}

// SignerMT is the reuse-safe, stateful XMSS^MT signing API, the hypertree
// counterpart of Signer. The Store reserves and durably persists the sequence
// number before each signature is produced.
type SignerMT struct {
	sk    *PrivateKeyMT
	store Store
}

// NewSignerMT binds an XMSS^MT private key to a Store.
func NewSignerMT(sk *PrivateKeyMT, store Store) *SignerMT {
	return &SignerMT{sk: sk, store: store}
}

// Sign reserves (and durably persists, for a durable Store) the next unused
// sequence number, then produces the hypertree signature at that index.
func (s *SignerMT) Sign(msg []byte) ([]byte, error) {
	idx, err := s.store.ReserveNext()
	if err != nil {
		return nil, err
	}
	return s.sk.signAt(idx, msg)
}

// PublicKey returns the verifying key for this signer.
func (s *SignerMT) PublicKey() *PublicKeyMT {
	return &PublicKeyMT{
		Root:    append([]byte(nil), s.sk.root...),
		PubSeed: append([]byte(nil), s.sk.pubSeed...),
		p:       s.sk.p,
	}
}
