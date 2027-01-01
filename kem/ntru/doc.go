//go:generate go run gen.go

// Package ntru implements the NTRU IND-CCA2 secure key encapsulation
// mechanism (KEM) specified in draft-fluhrer-cfrg-ntru-04, which adds the
// ntruhps40961229 and ntruhrss1373 parameter sets to the round-3 NTRU
// submission:
//
//	https://datatracker.ietf.org/doc/draft-fluhrer-cfrg-ntru/ (draft-04)
//	https://info.isl.ntt.co.jp/crypt/ntru/
//
// The implementation is byte-compatible with the PQClean round-3 reference
// code. Each parameter set lives in its own subpackage:
//
//	ntruhps2048677, ntruhps4096821, ntruhps40961229, ntruhrss701, ntruhrss1373
//
// # Deviations from draft-fluhrer-cfrg-ntru-04
//
// Packed public keys and ciphertexts consist of log2(q)*(n-1) bits, so for
// some parameter sets (ntruhps2048677 and ntruhrss701) the final byte has
// unused padding bits. Draft-04 ignores these bits when unpacking and does
// not check them during decapsulation. Because the shared key does not
// depend on the ciphertext bytes themselves, flipping a padding bit would
// then yield a distinct ciphertext that decapsulates to the same shared key,
// breaking IND-CCA2 security. Following PQClean's owcpa_check_ciphertext,
// this package implicitly rejects ciphertexts with non-zero padding bits:
// decapsulation returns the pseudorandom rejection key, as for any other
// invalid ciphertext.
//
// The following checks are specific to CIRCL and stricter than both PQClean
// and draft-04, so keys accepted by other implementations may be rejected
// here:
//
//   - public keys with non-zero padding bits are rejected with
//     kem.ErrPubKey; and
//   - private keys are rejected with kem.ErrPrivKey unless the ternary
//     encodings of f and f^-1 mod 3 are canonical with f*f^-1 = 1
//     modulo (3, Phi_N); the packed inverse of h has zero padding bits
//     and is invertible modulo (q, Phi_N); and f matches the public key
//     h recomputed from it: every coefficient of f*h is 0 or +-3 modulo q,
//     which for NTRU-HPS means f*h = 3*g with g ternary. For NTRU-HRSS,
//     coefficients +-6 are also accepted. This bounds the differences of
//     consecutive coefficients of g in f*h = 3*(x-1)*g, but does not
//     ensure that g itself is ternary.
//
// # Seeds
//
// DeriveKeyPair and NewKeyFromSeed take a 32-byte seed and expand it with
// SHAKE256 into the randomness consumed by GenerateKeyPair. The XOF absorbs
// the name of the parameter set (e.g. "NTRU-HPS-2048-677") and a zero byte
// before the seed, so one seed yields unrelated keys under different
// parameter sets. This derivation is specific to CIRCL and is not part of
// the NTRU specification, so other implementations derive different keys
// from the same seed.
//
// GenerateKeyPair reads from its io.Reader the two byte strings PQClean's key
// generation draws from randombytes: the input of the key generation sampler
// followed by the 32-byte PRF key used for implicit rejection. It reads both
// with a single io.ReadFull, whereas PQClean calls randombytes once for each,
// so a reader whose output depends on how it is requested, such as the NIST
// DRBG, must split the read to reproduce PQClean's keys.
//
// EncapsulateDeterministically and EncapsulateTo take the encapsulation
// randomness, the input of the sampler of r and m, directly.
package ntru
