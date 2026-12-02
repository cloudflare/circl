//go:generate go run gen.go

// Package ntruprime implements the NTRU Prime key encapsulation mechanisms as
// submitted to round 3 of the NIST PQC competition and described in
//
//	https://ntruprime.cr.yp.to/nist/ntruprime-20201007.pdf
//
// Each parameter set is in its own subpackage: Streamlined NTRU Prime
// (sntrup653, sntrup761, sntrup857, sntrup953, sntrup1013, sntrup1277) and
// NTRU LPRime (ntrulpr653, ntrulpr761, ntrulpr857, ntrulpr953, ntrulpr1013,
// ntrulpr1277). Key generation, encapsulation and decapsulation are
// byte-compatible with the round-3 reference implementation.
//
// # Seeds
//
// DeriveKeyPair and NewKeyFromSeed take a 32-byte seed and expand it with
// SHAKE256 into the randomness stream consumed by GenerateKeyPair. The XOF
// absorbs the name of the parameter set (e.g. "sntrup761") and a zero byte
// before the seed, so one seed yields unrelated keys under different
// parameter sets. This derivation is specific to CIRCL and is not part of
// the NTRU Prime specification, so other implementations derive different
// keys from the same seed.
//
// EncapsulateDeterministically and EncapsulateTo take the encapsulation
// randomness directly. For sntrup it is 4*p bytes, read as p little-endian
// uint32 words that are fed to Short_fromlist. For ntrulpr it is the 32-byte
// encoding of the 256-bit input.
//
// # Timing caveat for ntrulpr
//
// Encapsulation runs AES-256-CTR (crypto/aes) keyed by a hash of the secret
// input. Decapsulation decrypts the received, possibly attacker-chosen,
// ciphertext and then does the same with the result. crypto/aes is
// constant-time only when Go uses hardware AES (amd64 AES-NI, arm64 ARMv8
// Crypto Extensions, ppc64x, s390x). It is table-based, and leaks its key
// through cache timing, on other CPUs, under GOOS=js GOARCH=wasm, and in any
// build with -tags purego. In decapsulation, that leak acts as a
// chosen-ciphertext decryption oracle that can lead to private-key recovery.
// Do not use ntrulpr where an attacker can submit ciphertexts and measure
// timing unless hardware AES is guaranteed.
//
// In encapsulation, the same leak reveals the secret input and therefore the
// shared key. The caveat applies wherever an attacker can measure the timing
// of encapsulation or decapsulation. Disabling hardware AES via
// GODEBUG=cpu.aes=off has the same effect as lacking it.
package ntruprime
