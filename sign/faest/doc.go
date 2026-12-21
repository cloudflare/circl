// Package faest implements the FAEST digital signature scheme, version 3.0
// of its specification [FAEST].
//
// FAEST is a candidate in the third round of the NIST call for additional
// post-quantum signature schemes. It is not standardized and its
// specification may still change, so this package is experimental: do not
// rely on it for long-term compatibility.
//
// # Design
//
// A FAEST key pair is an AES key k and a pair (x, y) such that encrypting x
// under k gives y. A signature is a non-interactive zero-knowledge proof of
// knowledge of k, bound to the message. The proof uses the QuickSilver
// protocol on top of VOLE correlations, which the signer builds "in the
// head" from seeds committed with a tree of pseudo-random generators.
//
// The security of FAEST only relies on symmetric primitives: the hardness of
// recovering an AES key from one plaintext and ciphertext pair, and SHAKE
// modeled as a random oracle. It relies on no number-theoretic assumption
// and on no structured hardness assumption: not on lattices, codes,
// isogenies or multivariate systems, not on a noisy linear-algebra problem
// such as learning with errors or syndrome decoding, and not on a ring or
// cyclic structure. This makes it an alternative to ML-DSA whose security
// would be unaffected by progress in lattice cryptanalysis.
//
// The price is in size and speed. Keys are small, but signatures take
// between 3.5 and 21 kilobytes, and signing and verifying need tens of
// thousands of AES and field operations.
//
// # Parameter sets
//
// There are twelve parameter sets. The security levels 128, 192 and 256
// match NIST categories 1, 3 and 5. The "s" sets have smaller signatures and
// the "f" sets are faster. In the Even-Mansour (EM) sets the one-way function
// is E_x(k) + k, with the public x as the cipher key: this gives smaller
// signatures, from a less standard use of the cipher (Rijndael with blocks of
// 192 and 256 bits at the higher levels).
//
//	Name            Public key  Private key  Signature
//	FAEST-128s          32          32          4066
//	FAEST-128f          32          32          5170
//	FAEST-192s          48          40          9410
//	FAEST-192f          48          40         11738
//	FAEST-256s          48          48         16626
//	FAEST-256f          48          48         20856
//	FAEST-EM-128s       32          32          3466
//	FAEST-EM-128f       32          32          4170
//	FAEST-EM-192s       48          48          7874
//	FAEST-EM-192f       48          48          9818
//	FAEST-EM-256s       64          64         14554
//	FAEST-EM-256f       64          64         18084
//
// Sizes are in bytes.
//
// # Implementation
//
// This is a pure Go implementation. It produces the same signatures as the
// reference implementation [REF] when given the same randomness.
//
// Operations on secret data avoid secret-dependent branches, memory accesses
// and loop bounds: the binary fields use carry-less multiplication without
// tables, and the AES and Rijndael circuits of the one-way function compute
// the S-box by inversion. The pseudo-random generator is AES in counter mode
// from the standard library, keyed with secret seeds; it runs in constant
// time on platforms where crypto/aes uses hardware support (amd64, arm64 and
// others), and may not elsewhere.
//
// Signing is randomized, and hedged: the randomness of a signature is derived
// from the private key, the message and fresh random bytes, so a weak random
// number generator at signing time does not expose the key.
//
// The tables of the CRT-based multiplication (Section 6.2 of the
// specification) are derived when a parameter set is first used, which takes
// a few milliseconds.
//
// # References
//
//   - [FAEST]: FAEST v3: Algorithm Specifications, version 3.0, September
//     2026. https://faest.info/faest-spec-v3.0.pdf
//   - [REF]: reference implementation, https://github.com/faest-sign/faest-ref
//   - VOLE-in-the-head: Baum, Braun, Delpech de Saint Guilhem, Klooß, Orsini,
//     Roy and Scholl, "Publicly Verifiable Zero-Knowledge and Post-Quantum
//     Signatures From VOLE-in-the-Head", CRYPTO 2023. https://ia.cr/2023/996
//   - QuickSilver: Yang, Sarkar, Weng and Wang, "QuickSilver: Efficient and
//     Affordable Zero-Knowledge Proofs for Circuits and Polynomials over Any
//     Field", CCS 2021. https://ia.cr/2021/076
package faest
